use super::{LOCAL, NAME, bounded, configs};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::TcpListener,
};
use xrustcore_tls::{
    CipherSuite, ClientHelloParams, Error, P256, RealityServer, RealityServerConfig, ServerOptions,
    X25519, X25519_MLKEM768, browser::read_client_hello, client, server,
};

const CCS: &[u8] = &[20, 3, 3, 0, 1, 1];
const KEY: usize = 5 + 76 + 8;

#[tokio::test]
async fn target_retry_and_tls12_continue_on_the_same_verified_site_connection() {
    use rustls::{client::WebPkiServerVerifier, crypto::ring, pki_types::PrivatePkcs8KeyDer};
    use std::sync::Arc;
    use xrustcore_tls::{Connected, browser::Client, client_or_redirect};

    bounded(async {
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let (cfg, mut sc) = configs(NAME, false);
            let dest = bind(&mut sc).await;
            let srv = RealityServer::new(sc).unwrap();
            let pair = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(pair.cert.der().clone()).unwrap();
            #[allow(deprecated)]
            let mut provider = ring::default_provider();
            provider.kx_groups = vec![ring::kx_group::SECP256R1];
            let provider = Arc::new(provider);
            let roots = Arc::new(roots);
            let verifier =
                WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
                    .build()
                    .unwrap();
            let client_auth = rustls::server::WebPkiClientVerifier::builder_with_provider(
                roots,
                provider.clone(),
            )
            .allow_unauthenticated()
            .build()
            .unwrap();
            let pkix = Client::new(NAME.try_into().unwrap(), verifier);
            let tls = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_client_cert_verifier(client_auth)
                .with_single_cert(
                    vec![pair.cert.der().clone()],
                    PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
                )
                .unwrap();
            let (a, b) = duplex(512);
            let params = ClientHelloParams::new(cfg.spec().unwrap(), NAME).unwrap();
            let target = async {
                let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                    .accept(dest.accept().await.unwrap().0)
                    .await
                    .unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), b'?');
                stream.write_u8(b'!').await.unwrap();
                stream.shutdown().await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            };
            let dial = async {
                let Connected::Redirect(mut stream) =
                    client_or_redirect(a, &cfg, params, &pkix).await.unwrap()
                else {
                    panic!("Target must not be admitted as a REALITY peer")
                };
                assert_eq!(
                    stream.negotiated().hello_retry,
                    version == &rustls::version::TLS13
                );
                stream.write_u8(b'?').await.unwrap();
                stream.flush().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), b'!');
                stream.shutdown().await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            };
            let relay = async {
                let accepted = srv.accept_or_fallback(b, None).await.unwrap();
                assert!(matches!(accepted.finish().await, Err(Error::Fallback(_))));
            };
            tokio::join!(dial, relay, target);
        }
    })
    .await;
}

#[tokio::test]
async fn target_alert_reaches_client_before_session_selection() {
    bounded(async {
        let (cfg, mut sc) = configs(NAME, false);
        let dest = bind(&mut sc).await;
        let srv = RealityServer::new(sc).unwrap();
        let (a, b) = duplex(2048);
        let target = async {
            let mut stream = dest.accept().await.unwrap().0;
            read_client_hello(&mut stream).await.unwrap();
            stream.write_all(&record(21, &[2, 112])).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let (result, _, ()) = tokio::join!(client(a, &cfg), server(b, &srv), target);
        assert!(matches!(result, Err(Error::Alert(112))));
    })
    .await;
}

pub(super) async fn bind(config: &mut RealityServerConfig) -> TcpListener {
    let dest = TcpListener::bind(LOCAL).await.unwrap();
    config.dest = dest.local_addr().unwrap().to_string();
    dest
}

fn record(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 3, 3];
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

// Use a distinctive random, key_share *before* supported_versions, and
// opaque ciphertext. The mirror has no keys for the Target's records.
fn flight(raw: &[u8], suite: CipherSuite, group: u16, lengths: &[usize]) -> Vec<u8> {
    let hello = xrustcore_utls::parse_client_hello(raw).unwrap();
    let n: u16 = if group == X25519 { 32 } else { 1120 };
    let mut sh = vec![2, 0, 0, 0, 3, 3];
    sh.extend([0x55; 32]);
    sh.push(32);
    sh.extend(hello.session_id);
    sh.extend((suite as u16).to_be_bytes());
    sh.push(0);
    sh.extend((n + 14).to_be_bytes());
    sh.extend([0, 51]);
    sh.extend((n + 4).to_be_bytes());
    sh.extend(group.to_be_bytes());
    sh.extend(n.to_be_bytes());
    assert_eq!(sh.len() + 5, KEY);
    sh.resize(sh.len() + usize::from(n), 0x55);
    sh.extend([0, 43, 0, 2, 3, 4]);
    let size = (sh.len() - 4) as u16;
    sh[2..4].copy_from_slice(&size.to_be_bytes());
    let mut out = record(22, &sh);
    out.extend(CCS);
    for &len in lengths {
        out.extend(record(23, &vec![0xaa; len - 5]));
    }
    out
}

pub(super) async fn serve(dest: &TcpListener, suite: CipherSuite, group: u16) {
    let (mut socket, _) = dest.accept().await.unwrap();
    let (raw, _) = read_client_hello(&mut socket).await.unwrap();
    let bytes = flight(&raw, suite, group, &[72, 4511, 101, 80, 203]);
    socket.write_all(&bytes).await.unwrap();
    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn mirrors_only_the_fragmented_hello_and_matches_target_records() {
    bounded(async {
        for (i, suite) in CipherSuite::ALL.into_iter().enumerate() {
            for group in [X25519, X25519_MLKEM768] {
                let lengths: &[usize] = match i {
                    0 => &[512, 4600, 121, 76, 254], // split, hidden ticket
                    1 => &[44, 5000, 110, 74],       // exact SHA-384 Finished
                    _ => &[6000],                    // combined EE..Finished
                };
                let (mut cfg, mut sc) = configs(NAME, true);
                let dest = bind(&mut sc).await;
                let srv = RealityServer::with_options(
                    sc,
                    ServerOptions {
                        suites: vec![CipherSuite::ALL[(i + 1) % 3]],
                        groups: vec![P256],
                        ..Default::default()
                    },
                )
                .unwrap();
                cfg.mldsa65_verify = srv.mldsa65_public_key();
                let (a, mut from_client) = duplex(16384);
                let (mut to_server, b) = duplex(16384);
                let target = async {
                    let (mut socket, _) = dest.accept().await.unwrap();
                    let (raw, prefix) = read_client_hello(&mut socket).await.unwrap();
                    let bytes = flight(&raw, suite, group, lengths);
                    // Split a header across writes. Keep the end of the
                    // flight together, as Go only observes an in-flight NST.
                    socket.write_all(&bytes[..3]).await.unwrap();
                    socket.write_all(&bytes[3..]).await.unwrap();
                    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
                    (prefix, bytes)
                };
                let tap = async {
                    let (raw, _) = read_client_hello(&mut from_client).await.unwrap();
                    let mut prefix = vec![];
                    for part in raw[..3].chunks(1).chain(raw[3..].chunks(37)) {
                        prefix.extend(record(22, part));
                    }
                    to_server.write_all(&prefix).await.unwrap();
                    let mut response = vec![0; flight(&raw, suite, group, lengths).len()];
                    to_server.read_exact(&mut response).await.unwrap();
                    from_client.write_all(&response).await.unwrap();
                    tokio::io::copy_bidirectional(&mut from_client, &mut to_server)
                        .await
                        .unwrap();
                    (prefix, response)
                };
                let peers = async {
                    let (a, b) = tokio::join!(client(a, &cfg), server(b, &srv));
                    let (mut a, mut b) = (a.unwrap(), b.unwrap());
                    for stream in [&a, &b] {
                        assert_eq!(stream.negotiated().suite, suite);
                        assert_eq!(stream.negotiated().group, group);
                    }
                    // The hidden ticket must consume one application
                    // sequence number without delivering a single byte.
                    b.write_all(b"verified").await.unwrap();
                    b.shutdown().await.unwrap();
                    let mut data = vec![];
                    a.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, b"verified");
                };
                let ((mirrored, expected), (sent, actual), ()) = tokio::join!(target, tap, peers);
                assert_eq!(sent, mirrored);
                let end = KEY + if group == X25519 { 32 } else { 1120 };
                assert_eq!(actual[..KEY], expected[..KEY]);
                assert_ne!(actual[KEY..end], expected[KEY..end]);
                let mut offset = end + 6 + CCS.len();
                assert_eq!(actual[end..offset], expected[end..offset]);
                for &n in lengths {
                    assert_eq!(actual[offset..offset + 5], expected[offset..offset + 5]);
                    offset += n;
                }
                assert_eq!(offset, actual.len());
            }
        }
    })
    .await;
}

#[tokio::test]
async fn malformed_or_short_target_never_receives_an_authenticated_trailer() {
    bounded(async {
        let (cfg, mut sc) = configs(NAME, false);
        sc.max_time_diff = 0;
        let dest = bind(&mut sc).await;
        let srv = RealityServer::new(sc).unwrap();
        let params = ClientHelloParams::new(cfg.spec().unwrap(), NAME).unwrap();
        let raw = cfg.seal(params, 1).unwrap().raw;
        let wire = xrustcore_utls::record(&raw).unwrap();
        let response =
            |lengths: &[usize]| flight(&raw, CipherSuite::Aes128GcmSha256, X25519, lengths);
        let good = response(&[44, 900, 110, 65]);
        let ccs = KEY + 32 + 6;
        let ee = ccs + CCS.len();
        let mut bad = vec![
            vec![],
            vec![22, 3, 3, 0xff, 0xff],
            good[..ccs - 1].to_vec(),
            good[..ee].to_vec(),
            good[..good.len() - 1].to_vec(),
            response(&[31, 900, 110, 65]), // EE underflow
            response(&[44, 212, 110, 65]), // Certificate underflow
            response(&[44, 900, 93, 65]),  // CertificateVerify underflow
            response(&[44, 900, 110, 57]), // Finished underflow
            response(&[44, 900, 110, 65, 22]),
        ];
        // A bad length must fail on the header alone, before reading or
        // allocating the claimed payload (single-record and flight bounds).
        for lengths in [&[16407][..], &[44, 16406, 16406, 16406, 16406]] {
            let mut oversized = response(lengths);
            oversized.truncate(oversized.len() - (lengths.last().unwrap() - 5));
            bad.push(oversized);
        }
        let mut combined = response(&[1000]);
        combined.pop();
        bad.push(combined);
        let mut ticket = response(&[44, 900, 110, 65, 1024]);
        ticket.pop();
        bad.push(ticket);
        for (offset, value) in [
            (2, 1),        // record version
            (5, 1),        // handshake type
            (8, 1),        // handshake length
            (10, 1),       // legacy_version
            (5 + 71, 0),   // cipher
            (KEY - 3, 23), // group
            (KEY - 1, 31), // share size
            (ccs - 1, 3),  // supported_versions
            (ccs, 23),
            (ccs + 4, 2),
            (ccs + 5, 0),
            (ee, 22),
            (ee + 2, 1),
            (ee + 3, 0xff),
        ] {
            let mut changed = good.clone();
            changed[offset] = value;
            bad.push(changed);
        }
        for (i, bytes) in bad.into_iter().enumerate() {
            let (mut a, b) = duplex(16384);
            a.write_all(&wire).await.unwrap();
            a.write_all(b"private trailer").await.unwrap();
            a.shutdown().await.unwrap();
            let target = async {
                let (mut socket, _) = dest.accept().await.unwrap();
                let mut prefix = vec![0; wire.len()];
                socket.read_exact(&mut prefix).await.unwrap();
                assert_eq!(prefix, wire);
                socket.write_all(&bytes).await.unwrap();
                socket.shutdown().await.unwrap();
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0, "case {i}");
            };
            let (result, ()) = tokio::join!(srv.accept_or_fallback(b, None), target);
            assert!(
                matches!(result, Err(Error::Protocol(_) | Error::Dest(_))),
                "case {i}"
            );
            assert_eq!(a.read(&mut [0]).await.unwrap(), 0, "case {i}");
        }
    })
    .await;
}
