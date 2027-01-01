use std::{
    collections::HashMap,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use rcgen::{CertificateParams, DnType, Issuer, KeyPair, PublicKeyData};
use ring::digest::{SHA256, digest};
use rustls::{
    RootCertStore,
    crypto::CryptoProvider,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use time::OffsetDateTime;
use tokio::{sync::watch, time::MissedTickBehavior};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use xrustcore_proto::xray::transport::internet::tls::{Certificate, certificate::Usage};
use xrustcore_session::CancellationToken;
use xrustcore_util::input::{TLS_MATERIAL_LIMIT, read_limited_file};
use xrustcore_util::platform::{PlatformEnv, executable_dir};

use crate::TransportError;

pub(super) fn invalid(error: impl std::fmt::Display) -> TransportError {
    TransportError::Certificate(error.to_string())
}

fn cert_path(path: &str) -> PathBuf {
    PlatformEnv::from_process_env().cert_path(&executable_dir(), Path::new(path))
}

fn material(mut bytes: Vec<u8>, path: &str) -> Result<Vec<u8>, TransportError> {
    if bytes.is_empty() && !path.is_empty() {
        bytes = read_limited_file(cert_path(path), TLS_MATERIAL_LIMIT).map_err(invalid)?;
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
    refresh: Option<Refresh>,
}

pub(super) struct Certificates {
    pub identities: Vec<Identity>,
    pub authorities: Vec<(Authority, Option<Refresh>)>,
    pub roots: RootCertStore,
}

pub(super) struct Authority {
    chain: Vec<CertificateDer<'static>>,
    issuer: Issuer<'static, KeyPair>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    build_chain: bool,
}

impl Authority {
    fn new(
        chain: Vec<CertificateDer<'static>>,
        key: Vec<u8>,
        build_chain: bool,
    ) -> Result<Self, TransportError> {
        let ca = chain
            .first()
            .ok_or_else(|| invalid("TLS authority has no certificate"))?;
        let key = KeyPair::try_from(&private_key(key)?)
            .map_err(|_| invalid("unsupported CA private key"))?;
        let (_, cert) =
            parse_x509_certificate(ca).map_err(|_| invalid("invalid TLS authority certificate"))?;
        if key.subject_public_key_info() != cert.public_key().raw {
            return Err(invalid(
                "TLS authority certificate and private key do not match",
            ));
        }
        let not_before = cert.validity().not_before.to_datetime();
        let not_after = cert.validity().not_after.to_datetime();
        let issuer = Issuer::from_ca_cert_der(ca, key)
            .map_err(|_| invalid("invalid TLS authority certificate"))?;
        Ok(Self {
            chain,
            issuer,
            not_before,
            not_after,
            build_chain,
        })
    }

    fn issue(
        &self,
        domain: &str,
        provider: &CryptoProvider,
        now: OffsetDateTime,
    ) -> Result<Issued, TransportError> {
        let leaf_key = KeyPair::generate().map_err(|_| invalid("failed to generate leaf key"))?;
        let mut params =
            CertificateParams::new(vec![domain.to_owned()]).map_err(|_| invalid("invalid SNI"))?;
        params.distinguished_name.push(DnType::CommonName, domain);
        // common/protocol/tls/cert.Generate bounds both ends by the CA.
        params.not_before = self.not_before.max(now - time::Duration::HOUR);
        params.not_after = self.not_after.min(now + time::Duration::HOUR);
        let expires = params.not_after;
        let certificate = params
            .signed_by(&leaf_key, &self.issuer)
            .map_err(|_| invalid("failed to issue TLS certificate"))?;
        let mut chain = vec![certificate.der().clone()];
        if self.build_chain {
            chain.extend(self.chain.iter().cloned());
        }
        let key: PrivateKeyDer<'static> = leaf_key.into();
        let key = CertifiedKey::from_der(chain, key, provider).map_err(invalid)?;
        Ok(Issued {
            key: Arc::new(key),
            expires,
        })
    }
}

struct Issued {
    key: Arc<CertifiedKey>,
    expires: OffsetDateTime,
}

pub(super) fn load(
    entries: Vec<Certificate>,
    server: bool,
) -> Result<Certificates, TransportError> {
    let mut identities = Vec::new();
    let mut authorities = Vec::new();
    let mut roots = RootCertStore::empty();
    // Go GetTLSConfig installs getGetCertificateFunc *instead of* calling
    // BuildCertificates when an issuing CA is present.
    let issue = server
        && entries
            .iter()
            .any(|entry| entry.usage() == Usage::AuthorityIssue);
    for mut entry in entries {
        let usage =
            Usage::try_from(entry.usage).map_err(|_| invalid("unknown certificate usage"))?;
        if issue && usage == Usage::Encipherment {
            continue;
        }
        entry.certificate = material(entry.certificate, &entry.certificate_path)?;
        // Xray clients also accept a trust certificate with the default usage.
        // Never add a client identity to the trust anchors.
        if usage == Usage::AuthorityVerify
            || (!server
                && usage == Usage::Encipherment
                && entry.key.is_empty()
                && entry.key_path.is_empty())
        {
            for certificate in chain(entry.certificate)? {
                roots.add(certificate).map_err(invalid)?;
            }
            continue;
        }
        entry.key = material(entry.key, &entry.key_path)?;
        let refresh = Refresh::new(&entry, server, usage);
        let chain = chain(entry.certificate)?;
        if usage == Usage::AuthorityIssue {
            authorities.push((
                Authority::new(chain, entry.key, entry.build_chain)?,
                refresh,
            ));
        } else {
            let key = private_key(entry.key)?;
            identities.push(Identity {
                chain,
                key,
                refresh,
            });
        }
    }
    Ok(Certificates {
        identities,
        authorities,
        roots,
    })
}

type Pair = (Vec<u8>, Vec<u8>);

struct Files {
    certificate: PathBuf,
    key: PathBuf,
    // Compare the file contents, not mtime/inode. Avoid retaining a second
    // plaintext private key for the lifetime of the listener.
    previous: [ring::digest::Digest; 2],
}

impl Files {
    fn read(mut self) -> Option<(Self, Option<Pair>)> {
        let certificate = read_limited_file(&self.certificate, TLS_MATERIAL_LIMIT)
            .inspect_err(|error| tracing::error!(%error, path = ?self.certificate, "failed to parse certificate"))
            .ok()?;
        let key = read_limited_file(&self.key, TLS_MATERIAL_LIMIT)
            .inspect_err(|error| tracing::error!(%error, path = ?self.key, "failed to parse key"))
            .ok()?;
        let current = [digest(&SHA256, &certificate), digest(&SHA256, &key)];
        let changed =
            current.each_ref().map(AsRef::as_ref) != self.previous.each_ref().map(AsRef::as_ref);
        self.previous = current;
        Some((self, changed.then_some((certificate, key))))
    }
}

pub(super) struct Refresh {
    files: Option<Files>,
    period: Duration,
    staple: bool,
}

impl Refresh {
    fn new(entry: &Certificate, server: bool, usage: Usage) -> Option<Self> {
        if !server || entry.one_time_loading {
            return None;
        }
        let files =
            (!entry.certificate_path.is_empty() && !entry.key_path.is_empty()).then(|| Files {
                certificate: cert_path(&entry.certificate_path),
                key: cert_path(&entry.key_path),
                previous: [
                    digest(&SHA256, &entry.certificate),
                    digest(&SHA256, &entry.key),
                ],
            });
        let staple = usage == Usage::Encipherment && entry.ocsp_stapling != 0;
        let seconds = match entry.ocsp_stapling {
            0 => 3600,
            n => n.min(i64::MAX as u64 / 1_000_000_000),
        };
        (files.is_some() || staple).then_some(Self {
            files,
            period: Duration::from_secs(seconds),
            staple,
        })
    }

    // A single writer publishes a whole immutable identity. Neither file
    // reads nor OCSP I/O hold a lock used by a handshake. Losing the last
    // resolver or cancelling the listener interrupts even an in-flight fetch.
    fn watch<T, F, Fut>(
        refresh: Option<Self>,
        initial: T,
        cancel: &CancellationToken,
        update: F,
    ) -> watch::Receiver<Arc<T>>
    where
        T: Send + Sync + 'static,
        F: Fn(Arc<T>, Option<Pair>, bool) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<T>, TransportError>> + Send + 'static,
    {
        let (tx, rx) = watch::channel(Arc::new(initial));
        if let Some(mut refresh) = refresh {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let run = async {
                    let mut ticker = tokio::time::interval(refresh.period);
                    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
                    loop {
                        ticker.tick().await; // Go also runs the callback immediately.
                        let pair = if let Some(files) = refresh.files.take() {
                            let Ok(Some((files, pair))) =
                                tokio::task::spawn_blocking(move || files.read()).await
                            else {
                                return; // A read error permanently stops just this entry.
                            };
                            refresh.files = Some(files);
                            pair
                        } else {
                            None
                        };
                        if pair.is_none() && !refresh.staple {
                            continue;
                        }
                        let previous = tx.borrow().clone();
                        match update(previous, pair, refresh.staple).await {
                            Ok(Some(next)) => {
                                tx.send_replace(Arc::new(next));
                            }
                            Ok(None) => {}
                            Err(error) => tracing::warn!(%error, "ignoring invalid X509 key pair"),
                        }
                    }
                };
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {}
                    () = tx.closed() => {}
                    () = run => {}
                }
            });
        }
        rx
    }
}

struct NamedKey {
    names: Vec<String>,
    key: Arc<CertifiedKey>,
}

impl NamedKey {
    fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        provider: &CryptoProvider,
    ) -> Result<Self, TransportError> {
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
        Ok(Self {
            names,
            key: Arc::new(key),
        })
    }

    async fn update(
        previous: Arc<Self>,
        pair: Option<Pair>,
        staple: bool,
        provider: Arc<CryptoProvider>,
    ) -> Result<Option<Self>, TransportError> {
        let mut next = match pair {
            Some((cert, key)) => Some(Self::new(chain(cert)?, private_key(key)?, &provider)?),
            None => None,
        };
        if staple {
            let current = next.as_ref().unwrap_or(&previous);
            match super::ocsp::fetch(&current.key.cert).await {
                Ok(response) if current.key.ocsp.as_deref().unwrap_or_default() != response => {
                    let entry = next.get_or_insert_with(|| Self {
                        names: previous.names.clone(),
                        key: previous.key.clone(),
                    });
                    Arc::make_mut(&mut entry.key).ocsp = (!response.is_empty()).then_some(response);
                }
                Ok(_) => {}
                // A failed refresh retains the old response only for the
                // same identity. Never transfer it to a replacement leaf.
                Err(error) => tracing::warn!(%error, "ignoring invalid OCSP"),
            }
        }
        Ok(next)
    }
}

pub(super) struct ServerKeys {
    keys: Vec<watch::Receiver<Arc<NamedKey>>>,
    authorities: Vec<watch::Receiver<Arc<Authority>>>,
    issued: Mutex<HashMap<String, Issued>>,
    reject_unknown: bool,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for ServerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerKeys")
            .field("keys", &self.keys.len())
            .field("authorities", &self.authorities.len())
            .field("reject_unknown", &self.reject_unknown)
            .finish()
    }
}

impl ServerKeys {
    pub(super) fn new(
        identities: Vec<Identity>,
        authorities: Vec<(Authority, Option<Refresh>)>,
        reject_unknown: bool,
        provider: Arc<CryptoProvider>,
        cancel: &CancellationToken,
    ) -> Result<Self, TransportError> {
        if identities.is_empty() && authorities.is_empty() {
            return Err(invalid("TLS server needs a certificate and private key"));
        }
        let mut keys = Vec::with_capacity(identities.len());
        for Identity {
            chain,
            key,
            refresh,
        } in identities
        {
            let key = NamedKey::new(chain, key, &provider)?;
            let provider = provider.clone();
            keys.push(Refresh::watch(
                refresh,
                key,
                cancel,
                move |old, pair, staple| NamedKey::update(old, pair, staple, provider.clone()),
            ));
        }
        let authorities = authorities
            .into_iter()
            .map(|(authority, refresh)| {
                Refresh::watch(refresh, authority, cancel, |old, pair, _| async move {
                    pair.map(|(cert, key)| Authority::new(chain(cert)?, key, old.build_chain))
                        .transpose()
                })
            })
            .collect();
        Ok(Self {
            keys,
            authorities,
            issued: Mutex::new(HashMap::new()),
            reject_unknown,
            provider,
        })
    }

    fn issue_or_cached(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        if sni.is_empty() || self.authorities.is_empty() {
            return None;
        }
        let name = sni.to_ascii_lowercase();
        let now = OffsetDateTime::now_utc();
        let cutoff = now + time::Duration::minutes(2);
        {
            let mut cache = self.issued.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(issued) = cache.get(&name) {
                if issued.expires >= cutoff {
                    return Some(issued.key.clone());
                }
                cache.retain(|name, issued| {
                    if issued.expires < cutoff {
                        tracing::info!(%name, expires = %issued.expires, "old certificate discarded");
                        return false;
                    }
                    true
                });
            }
        }
        for authority in &self.authorities {
            let authority = authority.borrow().clone();
            if let Ok(issued) = authority.issue(sni, &self.provider, now).inspect_err(
                |error| tracing::info!(%error, %sni, "failed to issue new certificate"),
            ) {
                let key = issued.key.clone();
                tracing::info!(%sni, expires = %issued.expires, "new certificate issued");
                self.issued
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(name, issued);
                return Some(key);
            }
        }
        None
    }
}

impl ResolvesServerCert for ServerKeys {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.for_name(hello.server_name())
    }
}

impl ServerKeys {
    fn match_name(&self, name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        // Xray's getNewGetCertificateFunc lowercases the offered SNI,
        // then compares the stored CN/SAN strings literally. A single
        // label has "*" as its wildcard candidate.
        let sni = name.filter(|name| !name.is_empty())?.to_ascii_lowercase();
        let suffix = sni.split_once('.').map(|(_, suffix)| suffix);
        for entry in &self.keys {
            let entry = entry.borrow();
            if entry.names.iter().any(|name| {
                name == &sni
                    || match suffix {
                        Some(suffix) => name.strip_prefix("*.") == Some(suffix),
                        None => name == "*",
                    }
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
        self.keys.first().map(|entry| entry.borrow().key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, IsCa};
    use std::fs;

    fn ca() -> Certificate {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Certificate {
            certificate: cert.der().to_vec(),
            key: key.serialize_der(),
            usage: Usage::AuthorityIssue.into(),
            build_chain: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn ca_reload_preserves_unexpired_leaves_and_reissues_near_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert");
        let key = dir.path().join("key");
        let mut first = ca();
        first.certificate_path = cert.to_string_lossy().into_owned();
        first.key_path = key.to_string_lossy().into_owned();
        let second = ca();
        fs::write(&key, &second.key).unwrap();
        fs::write(&cert, &second.certificate).unwrap();
        let mut loaded = load(vec![first.clone()], true).unwrap();
        let refresh = loaded.authorities[0].1.as_mut().unwrap();
        assert_eq!(refresh.period, Duration::from_secs(3600));
        assert!(!refresh.staple);
        refresh.period = Duration::from_millis(25);
        let keys = ServerKeys::new(
            loaded.identities,
            loaded.authorities,
            true,
            super::super::config::provider(),
            &CancellationToken::new(),
        )
        .unwrap();
        let mut authority = keys.authorities[0].clone();
        let old = keys.for_name(Some("old.test")).unwrap();
        assert_eq!(old.cert[1].as_ref(), first.certificate);
        let (_, leaf) = parse_x509_certificate(&old.cert[0]).unwrap();
        assert!((3500..=3600).contains(
            &(leaf.validity().not_after.timestamp() - OffsetDateTime::now_utc().unix_timestamp())
        ));
        tokio::time::timeout(Duration::from_secs(2), authority.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            keys.for_name(Some("new.test")).unwrap().cert[1].as_ref(),
            second.certificate
        );
        assert!(Arc::ptr_eq(&old, &keys.for_name(Some("old.test")).unwrap()));
        keys.issued
            .lock()
            .unwrap()
            .get_mut("old.test")
            .unwrap()
            .expires = OffsetDateTime::now_utc() + time::Duration::MINUTE;
        assert_eq!(
            keys.for_name(Some("old.test")).unwrap().cert[1].as_ref(),
            second.certificate
        );
        fs::remove_file(key).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), authority.changed())
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            keys.for_name(Some("after-error.test")).unwrap().cert[1].as_ref(),
            second.certificate
        );
    }
}
