use std::{fs, io::Read, sync::Arc};

use rustls::{
    RootCertStore,
    crypto::CryptoProvider,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use xrustcore_proto::xray::transport::internet::tls::{Certificate, certificate::Usage};

use crate::TransportError;

pub(super) fn invalid(error: impl std::fmt::Display) -> TransportError {
    TransportError::Certificate(error.to_string())
}

// The schema builder normally supplies bytes even for relative file names.
// Only path-only protobufs need to read from the filesystem here.
fn material(mut bytes: Vec<u8>, path: &str) -> Result<Vec<u8>, TransportError> {
    const LIMIT: usize = 4 * 1024 * 1024;
    if bytes.is_empty() && !path.is_empty() {
        let metadata = fs::metadata(path).map_err(invalid)?;
        if !metadata.is_file() || metadata.len() > LIMIT as u64 {
            return Err(invalid("expected a regular file of at most 4 MiB"));
        }
        fs::File::open(path)
            .map_err(invalid)?
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(invalid)?;
    }
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err(invalid("missing, empty or oversized certificate/key"));
    }
    Ok(bytes)
}

fn chain(bytes: Vec<u8>) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let certs = if bytes.first() == Some(&0x30) {
        vec![CertificateDer::from(bytes)]
    } else {
        CertificateDer::pem_slice_iter(&bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("invalid certificate PEM"))?
    };
    if certs.is_empty() {
        return Err(invalid("missing CERTIFICATE block"));
    }
    for certificate in &certs {
        if !matches!(parse_x509_certificate(certificate), Ok(([], _))) {
            return Err(invalid("invalid X.509 certificate"));
        }
    }
    Ok(certs)
}

fn private_key(bytes: Vec<u8>) -> Result<PrivateKeyDer<'static>, TransportError> {
    if bytes.first() == Some(&0x30) {
        return PrivateKeyDer::try_from(bytes).map_err(invalid);
    }
    let key =
        PrivateKeyDer::from_pem_slice(&bytes).map_err(|_| invalid("invalid private key PEM"))?;
    // Go common/protocol/tls/cert.ToPEM labels even PKCS#8 EC keys RSA PRIVATE KEY.
    // Determine the actual encoding from DER, just like tls.X509KeyPair.
    Ok(PrivateKeyDer::try_from(key.secret_der())
        .map_err(invalid)?
        .clone_key())
}

pub(super) struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

pub(super) struct Certificates {
    pub identities: Vec<Identity>,
    pub roots: RootCertStore,
}

pub(super) fn load(
    entries: Vec<Certificate>,
    server: bool,
) -> Result<Certificates, TransportError> {
    let mut identities = Vec::new();
    let mut roots = RootCertStore::empty();
    for entry in entries {
        let usage =
            Usage::try_from(entry.usage).map_err(|_| invalid("unknown certificate usage"))?;
        if usage == Usage::AuthorityIssue {
            return Err(TransportError::UnsupportedSetting("TLS CA issuance"));
        }
        if entry.ocsp_stapling != 0 {
            return Err(TransportError::UnsupportedSetting("TLS OCSP stapling"));
        }
        let chain = chain(material(entry.certificate, &entry.certificate_path)?)?;
        // Xray clients also accept a trust certificate with the default usage.
        // Never add a client identity to the trust anchors.
        if usage == Usage::AuthorityVerify
            || (!server && entry.key.is_empty() && entry.key_path.is_empty())
        {
            for certificate in chain {
                roots.add(certificate).map_err(invalid)?;
            }
        } else {
            let key = private_key(material(entry.key, &entry.key_path)?)?;
            identities.push(Identity { chain, key });
        }
    }
    Ok(Certificates { identities, roots })
}

#[derive(Debug)]
struct NamedKey {
    names: Vec<String>,
    key: Arc<CertifiedKey>,
}

#[derive(Debug)]
pub(super) struct ServerKeys {
    keys: Vec<NamedKey>,
    reject_unknown: bool,
}

impl ServerKeys {
    pub(super) fn new(
        identities: Vec<Identity>,
        reject_unknown: bool,
        provider: &CryptoProvider,
    ) -> Result<Self, TransportError> {
        if identities.is_empty() {
            return Err(invalid("TLS server needs a certificate and private key"));
        }
        let mut keys = Vec::with_capacity(identities.len());
        for Identity { chain, key } in identities {
            let key = CertifiedKey::from_der(chain, key, provider).map_err(invalid)?;
            let (_, cert) = parse_x509_certificate(key.end_entity_cert().map_err(invalid)?)
                .map_err(|_| invalid("invalid server certificate"))?;
            let mut names: Vec<_> = cert
                .subject()
                .iter_common_name()
                .filter_map(|cn| cn.as_str().ok())
                .map(str::to_owned)
                .collect();
            if let Some(san) = cert.subject_alternative_name().map_err(invalid)? {
                for name in &san.value.general_names {
                    if let GeneralName::DNSName(name) = name {
                        names.push((*name).to_owned());
                    }
                }
            }
            keys.push(NamedKey {
                names,
                key: Arc::new(key),
            });
        }
        Ok(Self {
            keys,
            reject_unknown,
        })
    }
}

impl ResolvesServerCert for ServerKeys {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.for_name(hello.server_name())
    }
}

impl ServerKeys {
    pub(super) fn for_name(&self, name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = name {
            let suffix = sni.split_once('.').map(|(_, suffix)| suffix);
            for entry in &self.keys {
                if entry.names.iter().any(|name| {
                    name.eq_ignore_ascii_case(sni)
                        || name
                            .strip_prefix("*.")
                            .zip(suffix)
                            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                }) {
                    return Some(entry.key.clone());
                }
            }
        }
        if self.reject_unknown {
            return None;
        }
        self.keys.first().map(|entry| entry.key.clone())
    }
}
