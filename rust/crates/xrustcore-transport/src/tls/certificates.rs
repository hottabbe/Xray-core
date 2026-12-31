use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};

use rcgen::{CertificateParams, Issuer, KeyPair};
use rustls::{
    RootCertStore,
    crypto::CryptoProvider,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use xrustcore_proto::xray::transport::internet::tls::{Certificate, certificate::Usage};
use xrustcore_util::input::{TLS_MATERIAL_LIMIT, read_limited_file};

use crate::TransportError;

pub(super) fn invalid(error: impl std::fmt::Display) -> TransportError {
    TransportError::Certificate(error.to_string())
}

// The schema builder normally supplies bytes even for relative file names.
// Only path-only protobufs need to read from the filesystem here.
fn material(mut bytes: Vec<u8>, path: &str) -> Result<Vec<u8>, TransportError> {
    if bytes.is_empty() && !path.is_empty() {
        bytes = read_limited_file(path, TLS_MATERIAL_LIMIT).map_err(invalid)?;
    }
    if bytes.is_empty() || bytes.len() > TLS_MATERIAL_LIMIT {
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
    pub ocsp: Option<Vec<u8>>,
}

pub(super) struct Certificates {
    pub identities: Vec<Identity>,
    pub authorities: Vec<Authority>,
    pub roots: RootCertStore,
}

/// A configured `AUTHORITY_ISSUE` CA. The key is retained as raw material
/// and parsed only when a previously unseen SNI needs a leaf certificate.
pub(super) struct Authority {
    chain: Vec<CertificateDer<'static>>,
    key_material: Vec<u8>,
    build_chain: bool,
}

fn parsed_private_key(bytes: &[u8]) -> Result<KeyPair, TransportError> {
    let key = if bytes.first() == Some(&0x30) {
        PrivateKeyDer::try_from(bytes.to_vec()).map_err(invalid)?
    } else {
        PrivateKeyDer::from_pem_slice(bytes).map_err(|_| invalid("invalid CA private key PEM"))?
    };
    KeyPair::try_from(&key).map_err(|_| invalid("unsupported CA private key"))
}

impl Authority {
    fn issue(
        &self,
        domain: &str,
        provider: &CryptoProvider,
    ) -> Result<CertifiedKey, TransportError> {
        let ca_cert = self
            .chain
            .first()
            .ok_or_else(|| invalid("TLS authority has no certificate"))?;
        let ca_key = parsed_private_key(&self.key_material)?;
        let issuer = Issuer::from_ca_cert_der(ca_cert, &ca_key)
            .map_err(|_| invalid("invalid TLS authority certificate"))?;
        let leaf_key = KeyPair::generate().map_err(|_| invalid("failed to generate leaf key"))?;
        let params =
            CertificateParams::new(vec![domain.to_owned()]).map_err(|_| invalid("invalid SNI"))?;
        let certificate = params
            .signed_by(&leaf_key, &issuer)
            .map_err(|_| invalid("failed to issue TLS certificate"))?;
        let mut chain = vec![certificate.der().clone()];
        if self.build_chain {
            chain.extend(self.chain.iter().cloned());
        }
        let key: PrivateKeyDer<'static> = leaf_key.into();
        CertifiedKey::from_der(chain, key, provider).map_err(invalid)
    }
}

pub(super) fn load(
    entries: Vec<Certificate>,
    server: bool,
) -> Result<Certificates, TransportError> {
    let mut identities = Vec::new();
    let mut authorities = Vec::new();
    let mut roots = RootCertStore::empty();
    for entry in entries {
        let usage =
            Usage::try_from(entry.usage).map_err(|_| invalid("unknown certificate usage"))?;
        // Go's setupOcspTicker returns immediately for one-time-loaded
        // entries, so they never fetch or staple OCSP. It also refreshes the
        // file-backed certificate and OCSP response every ocsp_stapling
        // seconds; XRustCore loads one snapshot per listener configuration.
        let staple_ocsp = server && entry.ocsp_stapling != 0 && !entry.one_time_loading;
        let chain = chain(material(entry.certificate, &entry.certificate_path)?)?;
        if usage == Usage::AuthorityIssue {
            let key_material = material(entry.key, &entry.key_path)?;
            // Validate the key at load time; ensure the CA certificate itself
            // has a usable issuing distinguished name and key identifier.
            let key = parsed_private_key(&key_material)?;
            Issuer::from_ca_cert_der(
                chain
                    .first()
                    .ok_or_else(|| invalid("TLS authority has no certificate"))?,
                &key,
            )
            .map_err(|_| invalid("invalid TLS authority certificate"))?;
            authorities.push(Authority {
                chain,
                key_material,
                build_chain: entry.build_chain,
            });
            continue;
        }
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
            let ocsp = if staple_ocsp {
                match super::ocsp::fetch(&chain) {
                    Ok(response) if !response.is_empty() => Some(response),
                    Ok(_) => None,
                    Err(error) => {
                        tracing::warn!(%error, "ignoring invalid OCSP");
                        None
                    }
                }
            } else {
                None
            };
            identities.push(Identity { chain, key, ocsp });
        }
    }
    Ok(Certificates {
        identities,
        authorities,
        roots,
    })
}

#[derive(Debug)]
struct NamedKey {
    names: Vec<String>,
    key: Arc<CertifiedKey>,
}

pub(super) struct ServerKeys {
    keys: Vec<NamedKey>,
    authorities: Vec<Authority>,
    issued: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    reject_unknown: bool,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for ServerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerKeys")
            .field("keys", &self.keys)
            .field("authorities", &self.authorities.len())
            .field("issued", &self.issued)
            .field("reject_unknown", &self.reject_unknown)
            .finish()
    }
}

impl ServerKeys {
    pub(super) fn new(
        identities: Vec<Identity>,
        authorities: Vec<Authority>,
        reject_unknown: bool,
        provider: &CryptoProvider,
    ) -> Result<Self, TransportError> {
        if identities.is_empty() && authorities.is_empty() {
            return Err(invalid("TLS server needs a certificate and private key"));
        }
        let mut keys = Vec::with_capacity(identities.len());
        for Identity { chain, key, ocsp } in identities {
            let mut key = CertifiedKey::from_der(chain, key, provider).map_err(invalid)?;
            key.ocsp = ocsp;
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
            authorities,
            issued: Mutex::new(HashMap::new()),
            reject_unknown,
            provider: Arc::new(provider.clone()),
        })
    }

    fn issue_or_cached(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        if sni.is_empty() || self.authorities.is_empty() {
            return None;
        }
        let name = sni.to_ascii_lowercase();
        if let Some(key) = self
            .issued
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&name)
        {
            return Some(key.clone());
        }
        for authority in &self.authorities {
            if let Ok(key) = authority.issue(sni, &self.provider) {
                let key = Arc::new(key);
                self.issued
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(name, key.clone());
                return Some(key);
            }
        }
        None
    }
}

impl ResolvesServerCert for ServerKeys {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(key) = self.match_name(hello.server_name()) {
            return Some(key);
        }
        if !self.authorities.is_empty() {
            let sni = hello.server_name().unwrap_or_default();
            return self.issue_or_cached(sni);
        }
        if self.reject_unknown {
            return None;
        }
        self.keys.first().map(|entry| entry.key.clone())
    }
}

impl ServerKeys {
    fn match_name(&self, name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        let sni = name?;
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
        None
    }

    pub(super) fn for_name(&self, name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        if let Some(key) = self.match_name(name) {
            return Some(key);
        }
        if !self.authorities.is_empty() {
            return self.issue_or_cached(name.unwrap_or_default());
        }
        if self.reject_unknown {
            return None;
        }
        self.keys.first().map(|entry| entry.key.clone())
    }
}
