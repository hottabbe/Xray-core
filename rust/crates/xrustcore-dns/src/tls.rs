use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::{
    ClientConfig, RootCertStore, SupportedProtocolVersion,
    crypto::CryptoProvider,
    version::{TLS12, TLS13},
};
use rustls_pki_types::{CertificateDer, ServerName};
use xrustcore_net::Address;

use crate::DnsError;

const QUIC_IDLE_TIMEOUT_MS: u32 = 30_000;
const QUIC_MAX_BIDI_STREAMS: u32 = 64;
const VERSIONS_BOTH: &[&SupportedProtocolVersion] = &[&TLS13, &TLS12];
const VERSIONS_TLS13: &[&SupportedProtocolVersion] = &[&TLS13];

fn provider() -> Arc<CryptoProvider> {
    // Explicit provider: no process-global defaults or provider ambiguity.
    #[allow(
        deprecated,
        reason = "uses the workspace ring provider; post-quantum profiles are out of scope"
    )]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn roots() -> RootCertStore {
    let mut store = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = store.add_parsable_certificates(native.certs);
    if added == 0 {
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    store
}

fn client_config(
    roots: &RootCertStore,
    versions: &'static [&'static SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Result<ClientConfig, DnsError> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .map_err(|error| DnsError::Tls(format!("invalid TLS protocol versions: {error}")))?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(config)
}

/// Shared rustls clients for encrypted DNS transports.
pub(crate) struct TlsContext {
    pub(crate) dot: Arc<ClientConfig>,
    pub(crate) doh: Arc<ClientConfig>,
    pub(crate) doq: quinn::ClientConfig,
}

impl TlsContext {
    pub(crate) fn new(extra_roots: &[Vec<u8>]) -> Result<Self, DnsError> {
        let mut roots = roots();
        // Go's application DoQ resolver uses the bundled public CA set,
        // independent of SSL_CERT_FILE and the operating system trust store.
        let mut doq_roots = RootCertStore::empty();
        doq_roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for (index, bytes) in extra_roots.iter().enumerate() {
            if bytes.is_empty() {
                return Err(DnsError::Tls(format!("extra TLS root #{index} is empty")));
            }
            let cert = CertificateDer::from(bytes.as_slice());
            for store in [&mut roots, &mut doq_roots] {
                store.add(cert.clone()).map_err(|error| {
                    DnsError::Tls(format!("invalid extra TLS root #{index}: {error}"))
                })?;
            }
        }
        let dot = Arc::new(client_config(&roots, VERSIONS_BOTH, &[])?);
        let doh = Arc::new(client_config(&roots, VERSIONS_BOTH, &[b"h2", b"http/1.1"])?);
        let mut quic_tls = client_config(&doq_roots, VERSIONS_TLS13, &[b"doq"])?;
        // QUIC has no TLS 1.2 fallback; keep the config explicitly TLS 1.3 only.
        quic_tls.enable_early_data = false;
        let crypto = QuicClientConfig::try_from(quic_tls)
            .map_err(|error| DnsError::Tls(format!("invalid QUIC TLS config: {error}")))?;
        let mut doq = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(quinn::VarInt::from_u32(QUIC_IDLE_TIMEOUT_MS).into()));
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(QUIC_MAX_BIDI_STREAMS));
        doq.transport_config(Arc::new(transport));
        Ok(Self { dot, doh, doq })
    }
}

/// TLS server name for certificate verification and SNI.
pub(crate) fn server_name(address: &Address) -> Result<ServerName<'static>, DnsError> {
    match address {
        Address::Ipv4(ip) => Ok(ServerName::from(*ip)),
        Address::Ipv6(ip) => Ok(ServerName::from(*ip)),
        Address::Domain(host) => {
            ServerName::try_from(host.clone()).map_err(|_| DnsError::InvalidNameServer)
        }
        Address::Unix(_) => Err(DnsError::InvalidNameServer),
    }
}

/// Host string passed to quinn for certificate verification and SNI.
pub(crate) fn server_name_text(address: &Address) -> Result<String, DnsError> {
    match address {
        Address::Ipv4(ip) => Ok(ip.to_string()),
        Address::Ipv6(ip) => Ok(ip.to_string()),
        Address::Domain(host) => Ok(host.clone()),
        Address::Unix(_) => Err(DnsError::InvalidNameServer),
    }
}
