//! Interoperate with an independently configured rustls server, including
//! the cipher suites the default loopback listener doesn't select.
use std::{sync::Arc, time::Duration};

use rustls::{
    HandshakeKind, RootCertStore, ServerConfig,
    client::WebPkiServerVerifier,
    crypto::ring::{self, kx_group},
    pki_types::PrivatePkcs8KeyDer,
    version::{TLS12, TLS13},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use xrustcore_tls::browser::{Client, Session};
use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, build_with_ticket};

const NAME: &str = "browser.test";

fn pair(id: u16) -> (Client, TlsAcceptor) {
    let (client, acceptor, _) = configured(id, None);
    (client, acceptor)
}

fn configured(
    id: u16,
    retry: Option<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> (Client, TlsAcceptor, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    #[allow(deprecated)]
    let mut crypto = ring::default_provider();
    crypto.cipher_suites.retain(|s| u16::from(s.suite()) == id);
    let version = if id < 0x1400 {
        crypto.kx_groups = vec![retry.unwrap_or(kx_group::X25519)];
        &TLS13
    } else {
        crypto.kx_groups = vec![kx_group::SECP256R1];
        &TLS12
    };
    let crypto = Arc::new(crypto);
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), crypto.clone())
        .build()
        .unwrap();
    let client = Client::new(NAME.try_into().unwrap(), verifier);
    let mut server = ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    if retry.is_some() {
        server.cert_compressors = vec![&xrustcore_tls::Brotli];
    }
    server.ticketer = ring::Ticketer::new().unwrap();
    server.max_fragment_size = Some(512);
    (
        client,
        TlsAcceptor::from(Arc::new(server)),
        cert.cert.der().to_vec(),
    )
}

async fn exchange(
    client: &Client,
    acceptor: &TlsAcceptor,
    session: Option<&Session>,
) -> Option<Session> {
    let (a, b) = duplex(4096);
    let spec = ClientHelloSpec::Chrome155;
    let p = ClientHelloParams::new(spec, NAME).unwrap();
    let raw = build_with_ticket(spec, &p, session.map_or(&[][..], Session::ticket)).unwrap();
    let (dial, accept) = tokio::join!(
        client.connect(a, &raw, Some(p.keys), session),
        acceptor.accept(b)
    );
    let (mut client, ticket) = dial.unwrap();
    let mut server = accept.unwrap();
    let state = client.negotiated();
    assert_eq!(state.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(state.resumed, session.is_some());
    assert_eq!(
        server.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed),
        state.resumed
    );
    if state.is_tls13() {
        assert_eq!(
            state.hello_retry,
            server.get_ref().1.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        assert_eq!(
            state.certificate_compression,
            state.hello_retry.then_some(2)
        );
        assert!(state.application_settings.is_none());
        let label = b"browser test";
        let context = b"context";
        let mut bytes = [0; 48];
        state.export(label, context, &mut bytes).unwrap();
        let peer = server
            .get_ref()
            .1
            .export_keying_material([0; 48], label, Some(context))
            .unwrap();
        assert_eq!(bytes, peer);
        server.get_mut().1.refresh_traffic_keys().unwrap();
    } else {
        assert!(state.extended_master_secret);
    }
    let payload: Vec<u8> = (0..65_537).map(|i| (i % 251) as u8).collect();
    let mut recv = vec![0; payload.len()];
    tokio::join!(
        async {
            server.write_all(&payload).await.unwrap();
            server.flush().await.unwrap();
            let mut echoed = vec![0; payload.len()];
            server.read_exact(&mut echoed).await.unwrap();
            assert!(echoed == payload);
            server.shutdown().await.unwrap();
        },
        async {
            client.read_exact(&mut recv).await.unwrap();
            client.write_all(&recv).await.unwrap();
            client.flush().await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }
    );
    ticket
}

#[tokio::test]
async fn hello_retry_and_compressed_chain_bind_exporter_and_application_keys() {
    timeout(Duration::from_secs(10), async {
        for (suite, curve) in [(0x1301, kx_group::SECP256R1), (0x1302, kx_group::SECP384R1)] {
            let (client, acceptor, _) = configured(suite, Some(curve));
            assert!(exchange(&client, &acceptor, None).await.is_none());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_HRR: utls NAME LEAF_HEX ADDRESS uses HelloChrome_155"]
async fn go_utls_retries_and_reads_brotli_chain() {
    use tokio::{net::TcpListener, process::Command};

    timeout(Duration::from_secs(20), async {
        let (_, acceptor, leaf) = configured(0x1301, Some(kx_group::SECP256R1));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut child = Command::new(std::env::var_os("XRUSTCORE_GO_HRR").unwrap())
            .args([
                "utls",
                NAME,
                &base16ct::lower::encode_string(&leaf),
                &listener.local_addr().unwrap().to_string(),
            ])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stream = acceptor
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        assert_eq!(
            stream.get_ref().1.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        let mut data = vec![0; 131_079];
        stream.read_exact(&mut data).await.unwrap();
        assert!(data.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
        stream.write_all(&data).await.unwrap();
        stream.flush().await.unwrap();
        assert!(child.wait().await.unwrap().success());
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_HRR: browser NAME 256|384 prints leaf DER hex and loopback address"]
async fn go_crypto_tls_forced_retry() {
    use std::process::Stdio;
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::TcpStream,
        process::Command,
    };

    timeout(Duration::from_secs(20), async {
        for curve in ["256", "384"] {
            let mut child = Command::new(std::env::var_os("XRUSTCORE_GO_HRR").unwrap())
                .args(["browser", NAME, curve])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            let leaf =
                base16ct::lower::decode_vec(lines.next_line().await.unwrap().unwrap()).unwrap();
            let addr = lines.next_line().await.unwrap().unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(leaf.into()).unwrap();
            #[allow(deprecated)]
            let crypto = ring::default_provider();
            let verifier =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(crypto))
                    .build()
                    .unwrap();
            let client = Client::new(NAME.try_into().unwrap(), verifier);
            for spec in [ClientHelloSpec::Chrome155, ClientHelloSpec::Chrome131] {
                let p = ClientHelloParams::new(spec, NAME).unwrap();
                let raw = build_with_ticket(spec, &p, &[]).unwrap();
                let socket = TcpStream::connect(&addr).await.unwrap();
                let (mut stream, _) = client
                    .connect(socket, &raw, Some(p.keys), None)
                    .await
                    .unwrap();
                let state = stream.negotiated();
                assert!(state.hello_retry);
                assert_eq!(state.alpn.as_deref(), Some(&b"h2"[..]));
                let data: Vec<_> = (0..65_537).map(|i| (i % 251) as u8).collect();
                stream.write_all(&data).await.unwrap();
                stream.flush().await.unwrap();
                let mut read = vec![0; data.len()];
                stream.read_exact(&mut read).await.unwrap();
                assert!(read == data);
            }
            drop(child.stdin.take());
            assert!(child.wait().await.unwrap().success());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ecdsa_aead_full_resumed_and_key_update() {
    timeout(Duration::from_secs(30), async {
        for id in [0xc02b, 0xc02c, 0xcca9, 0x1301, 0x1302, 0x1303] {
            let (client, acceptor) = pair(id);
            let ticket = exchange(&client, &acceptor, None).await;
            if id < 0x1400 {
                assert!(ticket.is_none());
            } else {
                let ticket = ticket.unwrap();
                exchange(&client, &acceptor, Some(&ticket)).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn different_trust_store_cannot_send_a_cached_ticket() {
    let (client, acceptor) = pair(0xc02b);
    let session = exchange(&client, &acceptor, None).await.unwrap();
    let (other, _) = pair(0xc02b);
    let spec = ClientHelloSpec::Chrome155;
    let p = ClientHelloParams::new(spec, NAME).unwrap();
    let raw = build_with_ticket(spec, &p, session.ticket()).unwrap();
    let (a, mut b) = duplex(4096);
    assert!(matches!(
        other.connect(a, &raw, Some(p.keys), Some(&session)).await,
        Err(xrustcore_tls::Error::Protocol(_))
    ));
    assert_eq!(b.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn changed_verification_names_cannot_send_a_cached_ticket() {
    let (client, acceptor) = pair(0xc02b);
    let client = client.with_alternative_names(vec!["another.test".try_into().unwrap()]);
    let session = exchange(&client, &acceptor, None).await.unwrap();
    let restricted = client.with_alternative_names(Vec::new());
    let spec = ClientHelloSpec::Chrome155;
    let p = ClientHelloParams::new(spec, NAME).unwrap();
    let raw = build_with_ticket(spec, &p, session.ticket()).unwrap();
    let (a, mut b) = duplex(4096);
    assert!(matches!(
        restricted
            .connect(a, &raw, Some(p.keys), Some(&session))
            .await,
        Err(xrustcore_tls::Error::Protocol(_))
    ));
    assert_eq!(b.read(&mut [0]).await.unwrap(), 0);
}
