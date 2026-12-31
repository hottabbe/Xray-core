use std::sync::Arc;
use tokio::net::TcpStream;

/// A real TLS 1.3 Target. The mirror closes after the first flight rather
/// than relaying the REALITY client Finished or any application traffic.
pub(super) async fn target(socket: TcpStream) {
    let pair = rcgen::generate_simple_self_signed(vec![
        "target.test".into(),
        format!("{}.test", "a".repeat(60)),
    ])
    .unwrap();
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    assert!(acceptor.accept(socket).await.is_err());
}
