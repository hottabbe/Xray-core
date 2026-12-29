//! Independent peer with unmodified Quinn transport parameters.
use std::{net::SocketAddr, sync::Arc};

use xrustcore_proto::xray::transport::internet::tls;
use xrustcore_transport::MemoryStreamConfig;

pub(super) async fn quic(
    addr: SocketAddr,
    client: &MemoryStreamConfig,
) -> (quinn::Endpoint, quinn::Connection) {
    let mut roots = rustls::RootCertStore::empty();
    let settings: tls::Config = client.security_settings.as_ref().unwrap().unpack().unwrap();
    let der = settings.certificate[0].certificate.clone();
    roots.add(der.into()).unwrap();
    #[allow(deprecated)]
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(quinn::ClientConfig::new(Arc::new(cfg)), addr, "loop.test")
        .unwrap()
        .await
        .unwrap();
    (endpoint, conn)
}
