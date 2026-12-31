#[path = "reality/fallback.rs"]
mod fallback;
#[path = "reality/go.rs"]
mod go;
#[path = "reality/session.rs"]
mod session;
#[path = "reality/target.rs"]
mod target;

use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use xrustcore_tls::{RealityClientConfig, RealityServerConfig};

const SID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const NAME: &str = "entry.test";
const LOCAL: &str = "127.0.0.1:0";
const SIZE: usize = 131_079;

fn configs(name: &str, pq: bool) -> (RealityClientConfig, RealityServerConfig) {
    let mut server =
        RealityServerConfig::new("127.0.0.1:1".into(), vec![name.into()], [11; 32], vec![SID]);
    if pq {
        server.mldsa65_seed = Some([77; 32].into());
    }
    server.max_time_diff = 60_000;
    let client = RealityClientConfig::new(name.into(), server.public_key(), SID);
    (client, server)
}

fn payload(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

async fn bounded(f: impl Future<Output = ()>) {
    timeout(Duration::from_secs(30), f)
        .await
        .expect("loopback timed out");
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, dial: bool) {
    let data = payload(SIZE);
    if dial {
        io.write_all(&data).await.unwrap();
        io.flush().await.unwrap();
    }
    let mut received = vec![0; SIZE];
    io.read_exact(&mut received).await.unwrap();
    assert!(data == received);
    if !dial {
        io.write_all(&received).await.unwrap();
        io.flush().await.unwrap();
    }
}

fn standard_tls() -> (TlsConnector, TlsAcceptor) {
    let pair = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pair.cert.der().clone()).unwrap();
    // The local PKI target deliberately negotiates classical X25519.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let provider = Arc::new(provider);
    let client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
        )
        .unwrap();
    (
        TlsConnector::from(Arc::new(client)),
        TlsAcceptor::from(Arc::new(server)),
    )
}

async fn tls_echo(listener: TcpListener, tls: TlsAcceptor) {
    let (io, _) = listener.accept().await.unwrap();
    let mut io = tls.accept(io).await.unwrap();
    exchange(&mut io, false).await;
    io.shutdown().await.unwrap();
}
