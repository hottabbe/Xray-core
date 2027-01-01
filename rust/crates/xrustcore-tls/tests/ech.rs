use std::sync::Arc;

use rustls::{
    ClientConfig, HandshakeKind, RootCertStore,
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    sign::CertifiedKey,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex},
    time::{Duration, timeout},
};
use tokio_rustls::TlsConnector;
use xrustcore_tls::{CipherSuite, P256, RealityServerConfig, ServerOptions, ech};

const OUTER: &str = "public.test";
const NAME: &str = "inner.test";

fn ring_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(ring::default_provider())
}

fn vector(out: &mut Vec<u8>, value: &[u8]) {
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value);
}

struct Material {
    list: Vec<u8>,
    keys: Vec<u8>,
}

fn material(aead: u8) -> Material {
    let mut sk = [0; 32];
    getrandom::fill(&mut sk).unwrap();
    let pk = RealityServerConfig::new(String::new(), vec![], sk, vec![]).public_key();
    let mut body = vec![42, 0, 32];
    vector(&mut body, &pk);
    vector(&mut body, &[0, 1, 0, aead]);
    body.extend([32, OUTER.len() as u8]);
    body.extend(OUTER.as_bytes());
    body.extend([0, 0]);
    let mut config = vec![0xfe, 0x0d];
    vector(&mut config, &body);
    let mut list = Vec::new();
    vector(&mut list, &config);
    let mut keys = Vec::new();
    vector(&mut keys, &sk);
    vector(&mut keys, &config);
    Material { list, keys }
}

fn self_signed(
    name: &str,
    provider: &Arc<CryptoProvider>,
) -> (CertifiedKey, CertificateDer<'static>) {
    let pair = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    let leaf = pair.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()));
    (
        CertifiedKey::from_der(vec![leaf.clone()], key, provider).unwrap(),
        leaf,
    )
}

async fn exchange<C, S>(client: &mut C, server: &mut S)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let mut data = [0; 4];
    server.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"ping");
    server.write_all(b"pong").await.unwrap();
    server.flush().await.unwrap();
    client.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"pong");
}

fn ech_client(provider: Arc<CryptoProvider>, list: &[u8], roots: RootCertStore) -> ClientConfig {
    let ech = ech::client_config(list).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_ech(ech.into())
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

// A trusted frontend can forward an unencrypted inner marker to the
// backend. Exercise the exact same TLS 1.2 transcript with Go and rustls.
async fn split_tls12<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    roots: RootCertStore,
    keys: &ech::ServerKeys,
) -> xrustcore_tls::browser::ClientStream<S> {
    use xrustcore_utls::{
        ClientHelloParams, ClientHelloSpec, build_client_hello, parse_client_hello,
    };
    let spec = ClientHelloSpec::Chrome155;
    let params = ClientHelloParams::new(spec, NAME).unwrap();
    let raw = build_client_hello(spec, &params).unwrap();
    let hello = parse_client_hello(&raw).unwrap();
    let mut body = raw[4..38].to_vec();
    body.push(hello.session_id.len() as u8);
    body.extend(hello.session_id);
    vector(&mut body, hello.cipher_suites);
    body.extend([1, 0]);
    let mut exts = Vec::new();
    for (id, value) in hello.extensions {
        exts.extend(id.to_be_bytes());
        vector(
            &mut exts,
            match id {
                43 => &[2, 3, 3],
                0xfe0d => &[1],
                _ => value,
            },
        );
    }
    vector(&mut body, &exts);
    let mut raw = vec![1, 0];
    vector(&mut raw, &body);
    assert!(
        keys.prepare_split(&mut Vec::new(), &raw, true)
            .await
            .unwrap()
            .is_none()
    );
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        ring_provider(),
    )
    .build()
    .unwrap();
    let client = xrustcore_tls::browser::Client::new(NAME.try_into().unwrap(), verifier);
    let (stream, _) = client.connect(io, &raw, None, None).await.unwrap();
    assert!(!stream.negotiated().is_tls13());
    stream
}

#[tokio::test]
async fn trusted_split_backend_delegates_tls12() {
    let pair = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(pair.cert.der().clone()).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pair.cert.der().clone()],
            PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let keys = ech::ServerKeys::parse(&material(1).keys).unwrap();
    let (c, s) = duplex(1 << 16);
    let (mut client, server) = tokio::join!(split_tls12(c, roots, &keys), acceptor.accept(s));
    exchange(&mut client, &mut server.unwrap()).await;
}

// Drive one record at a time and withhold client Finished until the first
// ticket arrives. A server which waits for Finished will time out here.
async fn first_flight_ticket<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    config: Arc<ClientConfig>,
    resumed: bool,
) {
    use std::io::{Read, Write};
    let mut client = rustls::ClientConnection::new(config, NAME.try_into().unwrap()).unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if client.is_handshaking() || client.tls13_tickets_received() != 0 {
                let mut wire = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut wire).unwrap();
                }
                io.write_all(&wire).await.unwrap();
                io.flush().await.unwrap();
            }
            let mut record = vec![0; 5];
            io.read_exact(&mut record).await.unwrap();
            record.resize(
                5 + usize::from(u16::from_be_bytes([record[3], record[4]])),
                0,
            );
            io.read_exact(&mut record[5..]).await.unwrap();
            client.read_tls(&mut record.as_slice()).unwrap();
            let state = client.process_new_packets().unwrap();
            if state.plaintext_bytes_to_read() > 0 {
                let mut pong = [0; 4];
                client.reader().read_exact(&mut pong).unwrap();
                assert_eq!(&pong, b"pong");
                break;
            }
            if client.tls13_tickets_received() == 1 {
                client.writer().write_all(b"ping").unwrap();
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(client.ech_status(), rustls::client::EchStatus::Accepted);
    assert_eq!(
        client.handshake_kind() == Some(HandshakeKind::Resumed),
        resumed
    );
    assert_eq!(client.tls13_tickets_received(), 1);
}

#[tokio::test]
async fn resumption_uses_effective_transcript_and_compatible_hash() {
    let provider = ring_provider();
    let (key, leaf) = self_signed(NAME, &provider);
    let mut roots = RootCertStore::empty();
    roots.add(leaf).unwrap();
    let material = material(1);
    let keys = ech::ServerKeys::parse(&material.keys)
        .unwrap()
        .with_resumption();
    let client = Arc::new(ech_client(provider, &material.list, roots));
    use CipherSuite::*;
    for (suite, resumed) in [
        (Aes256GcmSha384, false),
        (Aes256GcmSha384, true),
        (Aes128GcmSha256, false),
        (ChaCha20Poly1305Sha256, true),
    ] {
        let options = ServerOptions {
            suites: vec![suite],
            ..Default::default()
        };
        let (c, mut s) = duplex(1 << 16);
        let dial = first_flight_ticket(c, client.clone(), resumed);
        let accept = async {
            let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut s)
                .await
                .unwrap();
            let mut server = keys
                .open(&raw)
                .unwrap()
                .unwrap()
                .accept(s, &options, &key)
                .await
                .unwrap();
            assert_eq!(server.negotiated().resumed, resumed);
            assert_eq!(server.negotiated().suite, suite);
            let mut ping = [0; 4];
            server.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            server.write_all(b"pong").await.unwrap();
            server.flush().await.unwrap();
        };
        tokio::join!(dial, accept);
    }
}

#[tokio::test]
async fn ech_hello_retry_request_accepts_and_preserves_inner_transcript() {
    timeout(Duration::from_secs(10), async {
        let provider = ring_provider();
        let (certified, leaf) = self_signed(NAME, &provider);
        let mut roots = RootCertStore::empty();
        roots.add(leaf).unwrap();
        let material = material(1);
        let keys = with_unknown_version(&material);

        #[allow(deprecated)]
        let mut crypto = ring::default_provider();
        crypto.kx_groups = vec![ring::kx_group::X25519, ring::kx_group::SECP256R1];
        let client_config = ech_client(Arc::new(crypto), &material.list, roots);
        let options = ServerOptions {
            suites: CipherSuite::ALL.to_vec(),
            groups: vec![P256],
            alpn: vec![b"h2".to_vec()],
            client_cert_verifier: None,
        };

        let (client_io, mut server_io) = duplex(1 << 16);
        let connector = TlsConnector::from(Arc::new(client_config));
        let dial = connector.connect(ServerName::try_from(NAME).unwrap(), client_io);
        let accept = async move {
            let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut server_io)
                .await
                .unwrap();
            let inner = keys.open(&raw).unwrap().unwrap();
            assert_eq!(inner.server_name().unwrap(), Some(NAME));
            inner.accept(server_io, &options, &certified).await.unwrap()
        };
        let (client, mut server) = tokio::join!(dial, accept);
        let mut client = client.unwrap();
        let state = client.get_ref().1;
        assert_eq!(state.ech_status(), rustls::client::EchStatus::Accepted);
        assert_eq!(
            state.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        assert_eq!(state.alpn_protocol(), Some(&b"h2"[..]));
        assert_eq!(server.negotiated().server_name.as_deref(), Some(NAME));
        assert_eq!(server.negotiated().alpn.as_deref(), Some(&b"h2"[..]));
        exchange(&mut client, &mut server).await;
    })
    .await
    .unwrap();
}

struct Mtls {
    root: CertificateDer<'static>,
    server: CertifiedKey,
    client_cert: CertificateDer<'static>,
    client_key: Vec<u8>,
}

fn mtls_material(provider: &Arc<CryptoProvider>) -> Mtls {
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let server_key = rcgen::KeyPair::generate().unwrap();
    // A non-critical extension forces record fragmentation in both
    // directions without relying on repeated or unverified intermediates.
    let large_leaf = |name: &str| {
        let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
        let mut value = vec![4, 0x82, 0x50, 0];
        value.resize(4 + 0x5000, 0);
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 32473, 1],
                value,
            ));
        params
    };
    let server_cert = large_leaf(NAME).signed_by(&server_key, &issuer).unwrap();
    let server = CertifiedKey::from_der(
        vec![server_cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        provider,
    )
    .unwrap();
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client_cert = large_leaf("client.test")
        .signed_by(&client_key, &issuer)
        .unwrap();
    Mtls {
        root: ca.der().clone(),
        server,
        client_cert: client_cert.der().clone(),
        client_key: client_key.serialize_der(),
    }
}

#[tokio::test]
async fn ech_hrr_fragmented_certificates_and_large_ca_hints() {
    timeout(Duration::from_secs(10), async {
        let provider = ring_provider();
        let certs = mtls_material(&provider);
        let material = material(1);
        let keys = ech::ServerKeys::parse(&material.keys)
            .unwrap()
            .with_resumption();
        let client_roots = {
            let mut roots = RootCertStore::empty();
            roots.add(certs.root.clone()).unwrap();
            roots
        };
        let ech = ech::client_config(&material.list).unwrap();
        #[allow(deprecated)]
        let mut crypto = ring::default_provider();
        crypto.kx_groups = vec![ring::kx_group::X25519, ring::kx_group::SECP256R1];
        let client_config = ClientConfig::builder_with_provider(Arc::new(crypto))
            .with_ech(ech.into())
            .unwrap()
            .with_root_certificates(client_roots)
            .with_client_auth_cert(
                vec![certs.client_cert.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certs.client_key.clone())),
            )
            .unwrap();
        let mut client_config = client_config;
        client_config.alpn_protocols = vec![b"h2".to_vec()];
        let mut roots = RootCertStore::empty();
        roots.add(certs.root.clone()).unwrap();
        let hints = vec![roots.subjects().pop().unwrap(); 1024];
        assert!(hints.iter().map(|name| name.as_ref().len()).sum::<usize>() > 16384);
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .add_root_hint_subjects(hints)
                .build()
                .unwrap();
        let options = ServerOptions {
            suites: CipherSuite::ALL.to_vec(),
            groups: vec![P256],
            alpn: vec![b"h2".to_vec()],
            client_cert_verifier: Some(verifier),
        };

        let connector = TlsConnector::from(Arc::new(client_config));
        for resumed in [false, true] {
            let (client_io, mut server_io) = duplex(1 << 16);
            let dial = connector.connect(ServerName::try_from(NAME).unwrap(), client_io);
            let accept = async {
                let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut server_io)
                    .await
                    .unwrap();
                let inner = keys.open(&raw).unwrap().unwrap();
                inner
                    .accept(server_io, &options, &certs.server)
                    .await
                    .unwrap()
            };
            let (client, mut server) = tokio::join!(dial, accept);
            let mut client = client.unwrap();
            let state = client.get_ref().1;
            assert_eq!(state.ech_status(), rustls::client::EchStatus::Accepted);
            assert_eq!(
                state.handshake_kind(),
                Some(if resumed {
                    HandshakeKind::Resumed
                } else {
                    HandshakeKind::FullWithHelloRetryRequest
                })
            );
            assert_eq!(server.negotiated().resumed, resumed);
            assert_eq!(
                server.negotiated().peer_certificate.as_deref(),
                Some(certs.client_cert.as_ref())
            );
            exchange(&mut client, &mut server).await;
            assert_eq!(client.get_ref().1.tls13_tickets_received(), 1);
        }
    })
    .await
    .unwrap();
}

fn with_unknown_version(material: &Material) -> ech::ServerKeys {
    let mut unknown = vec![0xba, 0xdd];
    vector(&mut unknown, &[1, 2, 3, 4, 5]);
    let mut entries = Vec::new();
    vector(&mut entries, &[7; 32]);
    vector(&mut entries, &unknown);
    entries.extend_from_slice(&material.keys);
    assert!(ech::ServerKeys::parse(&[]).is_err());
    ech::ServerKeys::parse(&entries).unwrap()
}

#[tokio::test]
#[ignore = "requires Go with crypto/tls ECH support"]
async fn go_client_hrr_mtls() {
    use std::process::Stdio;
    use tokio::{net::TcpListener, process::Command};

    timeout(Duration::from_secs(120), async {
        let provider = ring_provider();
        let mut certs = mtls_material(&provider);
        certs.server.ocsp = Some(vec![0x30, 3, 10, 1, 3]);
        let material = material(1);
        let keys = with_unknown_version(&material).with_resumption();
        let mut roots = RootCertStore::empty();
        roots.add(certs.root.clone()).unwrap();
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
        let options = ServerOptions {
            groups: vec![P256],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            client_cert_verifier: Some(verifier),
            ..Default::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut go = Command::new("go")
            .env("GO111MODULE", "off")
            .args(["run", "tests/ech/go_client.go"])
            .arg(listener.local_addr().unwrap().to_string())
            .stdin(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = go.stdin.take().unwrap();
        for data in [
            certs.root.as_ref(),
            &material.list,
            &certs.client_cert,
            &certs.client_key,
        ] {
            input
                .write_all(base16ct::lower::encode_string(data).as_bytes())
                .await
                .unwrap();
            input.write_all(b"\n").await.unwrap();
        }
        drop(input);
        for (i, protocol) in [b"h2".as_slice(), b"http/1.1", b"h2"]
            .into_iter()
            .enumerate()
        {
            let mut io = tokio::select! {
                result = listener.accept() => result.unwrap().0,
                status = go.wait() => panic!("Go exited before connecting: {status:?}"),
            };
            let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut io)
                .await
                .unwrap();
            let first = xrustcore_utls::parse_client_hello(&raw).unwrap();
            assert!(first.key_share(P256).is_none());
            let inner = keys.open(&raw).unwrap().unwrap();
            let mut stream = inner.accept(io, &options, &certs.server).await.unwrap();
            assert_eq!(stream.negotiated().resumed, i != 0);
            assert_eq!(stream.negotiated().alpn.as_deref(), Some(protocol));
            assert_eq!(
                stream.negotiated().peer_certificate.as_deref(),
                Some(certs.client_cert.as_ref())
            );
            let mut ping = [0; 4];
            stream.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.flush().await.unwrap();
        }
        // The helper now pairs a genuine ticket with a different session's
        // PSK. A recognized ticket with an incorrect binder is fatal.
        let mut io = tokio::select! {
            result = listener.accept() => result.unwrap().0,
            status = go.wait() => panic!("Go exited before binder probe: {status:?}"),
        };
        let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut io)
            .await
            .unwrap();
        let inner = keys.open(&raw).unwrap().unwrap();
        assert!(matches!(
            inner.accept(io, &options, &certs.server).await,
            Err(xrustcore_tls::Error::Protocol("invalid PSK binder"))
        ));
        assert!(go.wait().await.unwrap().success());
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires Go with crypto/tls ECH support"]
async fn go_server_ech_tickets() {
    use std::process::Stdio;
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::TcpStream,
        process::Command,
    };

    timeout(Duration::from_secs(120), async {
        let material = material(1);
        let pair = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(pair.cert.der().clone()).unwrap();
        let client = Arc::new(ech_client(ring_provider(), &material.list, roots.clone()));
        let mut go = Command::new("go")
            .env("GO111MODULE", "off")
            .args(["run", "tests/ech/go_client.go", "server"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = go.stdin.take().unwrap();
        for data in [
            &material.keys[2..34],
            &material.list[2..],
            pair.cert.der().as_ref(),
            &pair.signing_key.serialize_der(),
        ] {
            input
                .write_all(base16ct::lower::encode_string(data).as_bytes())
                .await
                .unwrap();
            input.write_all(b"\n").await.unwrap();
        }
        drop(input);
        let addr = BufReader::new(go.stdout.take().unwrap())
            .lines()
            .next_line()
            .await
            .unwrap()
            .unwrap();
        for i in 0..3 {
            let io = TcpStream::connect(&addr).await.unwrap();
            first_flight_ticket(io, client.clone(), i != 0).await;
        }
        let keys = ech::ServerKeys::parse(&material.keys).unwrap();
        let mut stream = split_tls12(TcpStream::connect(&addr).await.unwrap(), roots, &keys).await;
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut pong = [0; 4];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        assert!(go.wait().await.unwrap().success());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn optional_empty_client_certificate_completes_finished() {
    let provider = ring_provider();
    let certs = mtls_material(&provider);
    let material = material(1);
    let keys = ech::ServerKeys::parse(&material.keys).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certs.root).unwrap();
    let client = ech_client(provider.clone(), &material.list, roots.clone());
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .allow_unauthenticated()
            .build()
            .unwrap();
    let options = ServerOptions {
        client_cert_verifier: Some(verifier),
        ..Default::default()
    };
    let (client_io, mut server_io) = duplex(4096);
    let connector = TlsConnector::from(Arc::new(client));
    let dial = connector.connect(NAME.try_into().unwrap(), client_io);
    let accept = async {
        let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut server_io)
            .await
            .unwrap();
        keys.open(&raw)
            .unwrap()
            .unwrap()
            .accept(server_io, &options, &certs.server)
            .await
            .unwrap()
    };
    let (client, mut server) = timeout(Duration::from_secs(10), async {
        tokio::join!(dial, accept)
    })
    .await
    .unwrap();
    assert!(server.negotiated().peer_certificate.is_none());
    exchange(&mut client.unwrap(), &mut server).await;
}
