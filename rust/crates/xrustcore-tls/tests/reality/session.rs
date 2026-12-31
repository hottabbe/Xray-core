use super::{LOCAL, NAME, SID, bounded, configs, exchange, payload, standard_tls};
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use xrustcore_tls::{
    CipherSuite, ClientHelloParams, Error, P256, Peer, RealityServer, ServerOptions, X25519,
    X25519_MLKEM768, client, client_with_params, connect, server,
};
use xrustcore_utls::{Error as UtlsError, reality::XRAY_VERSION};

#[tokio::test]
async fn all_suites_modern_fingerprints_and_key_shares() {
    bounded(async {
        for suite in CipherSuite::ALL {
            for (fp, group) in [
                ("yandex", X25519_MLKEM768),
                ("yandex", P256),
                ("hellochrome_131", X25519),
                ("hellochrome_133", X25519_MLKEM768),
                ("firefox", P256),
                ("safari", X25519_MLKEM768),
            ] {
                let (mut cfg, mut sc) = configs(NAME, group == P256 && fp == "yandex");
                sc.min_client_ver = Some(XRAY_VERSION);
                sc.max_client_ver = Some(XRAY_VERSION);
                cfg.fingerprint = fp.into();
                let srv = RealityServer::with_options(
                    sc,
                    ServerOptions {
                        suites: vec![suite],
                        groups: vec![group],
                        alpn: vec![b"http/1.1".to_vec(), b"h2".to_vec()],
                        client_cert_verifier: None,
                    },
                )
                .unwrap()
                .with_local_handshake(); // Test local preferences, including P-256 HRR.
                let srv = if group == P256 && fp == "yandex" {
                    cfg.mldsa65_verify = srv.mldsa65_public_key();
                    srv.with_certificate_compression()
                        .with_application_settings(vec![0, 0, 0, 4, 0, 0, 0, 0, 0])
                        .unwrap()
                } else {
                    srv
                };
                let mut params =
                    ClientHelloParams::new(cfg.spec().unwrap(), "ignored.test").unwrap();
                if fp == "yandex" {
                    params.keys = params.keys.without_classical().unwrap();
                    params.alpn = Some(&["h2"]);
                }
                let expected = if fp == "yandex" { "h2" } else { "http/1.1" };
                let (a, b) = duplex(1024);
                let (dial, accept) =
                    tokio::join!(client_with_params(a, &cfg, params), server(b, &srv));
                let (mut a, mut b) = (dial.unwrap(), accept.unwrap());
                for stream in [&a, &b] {
                    assert_eq!(stream.negotiated().suite, suite);
                    assert_eq!(stream.negotiated().group, group);
                    assert_eq!(stream.alpn_protocol(), Some(expected.as_bytes()));
                    assert_eq!(stream.server_name(), Some(NAME));
                }
                assert!(matches!(
                    b.negotiated().peer,
                    Peer::Client {
                        version: XRAY_VERSION,
                        short_id: SID,
                        ..
                    }
                ));
                tokio::join!(exchange(&mut a, true), exchange(&mut b, false));
            }
        }
    })
    .await;
}

#[tokio::test]
async fn tcp_concurrent_large_echo_and_authenticated_half_close() {
    bounded(async {
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_, mut config) = configs(NAME, true);
        let dest = super::target::bind(&mut config).await;
        let srv = Arc::new(RealityServer::new(config).unwrap());
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            for _ in 0..6 {
                super::target::serve(&dest, CipherSuite::Aes256GcmSha384, X25519_MLKEM768).await;
            }
        });
        for _ in 0..6 {
            let (mut config, _) = configs(NAME, true);
            config.mldsa65_verify = srv.mldsa65_public_key();
            tasks.spawn(async move {
                let mut stream = connect(addr, &config).await.unwrap();
                assert_eq!(stream.get_ref().peer_addr().unwrap(), addr);
                assert!(matches!(
                    stream.negotiated().peer,
                    Peer::Server {
                        mldsa65_verified: true,
                        ..
                    }
                ));
                let body = payload(1_048_593);
                stream.write_all(&body).await.unwrap();
                stream.shutdown().await.unwrap();
                stream.shutdown().await.unwrap();
                assert_eq!(
                    stream.write(b"more").await.unwrap_err().kind(),
                    io::ErrorKind::BrokenPipe
                );
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert!(reply == body);
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            });
        }
        for _ in 0..6 {
            let (tcp, _) = listener.accept().await.unwrap();
            let srv = srv.clone();
            tasks.spawn(async move {
                let mut stream = srv.accept_tcp(tcp).await.unwrap();
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                stream.write_all(&buf).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn tiny_transport_and_reciprocal_key_updates() {
    bounded(async {
        let (cfg, sc) = configs(NAME, false);
        let srv = RealityServer::new(sc).unwrap().with_local_handshake();
        let (a, b) = duplex(7);
        let (a, b) = tokio::join!(client(a, &cfg), server(b, &srv));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        for request in [true, false, true] {
            tokio::join!(
                async {
                    a.key_update(request).await.unwrap();
                    a.write_all(b"ping").await.unwrap();
                    a.flush().await.unwrap();
                    let mut buf = [0; 4];
                    a.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"pong");
                },
                async {
                    let mut buf = [0; 4];
                    b.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"ping");
                    b.write_all(b"pong").await.unwrap();
                    b.flush().await.unwrap();
                },
            );
        }
    })
    .await;
}

#[tokio::test]
async fn rejects_missing_or_wrong_mldsa_proof() {
    bounded(async {
        for enabled in [false, true] {
            let (mut cfg, sc) = configs(NAME, enabled);
            let mut other = configs(NAME, true).1;
            other.mldsa65_seed = Some([66; 32].into());
            cfg.mldsa65_verify = RealityServer::new(other).unwrap().mldsa65_public_key();
            let srv = RealityServer::new(sc).unwrap().with_local_handshake();
            let (a, b) = duplex(4096);
            let (dial, accept) = tokio::join!(client(a, &cfg), server(b, &srv));
            assert!(matches!(dial, Err(Error::Reality(UtlsError::MlDsa))));
            assert!(accept.is_err());
        }
    })
    .await;
}

#[tokio::test]
async fn rejects_ordinary_tls_leaf_and_plaintext_alert() {
    bounded(async {
        let (cfg, _) = configs(NAME, false);
        let (a, b) = duplex(8192);
        let (_, tls) = standard_tls();
        let (dial, peer) = tokio::join!(client(a, &cfg), tls.accept(b));
        let err = dial.err().expect("PKI leaf must not pass REALITY");
        assert!(
            matches!(err, Error::Reality(UtlsError::Certificate)),
            "{err:?}"
        );
        assert!(peer.is_err());
        let (a, mut b) = duplex(8192);
        b.write_all(&[21, 3, 3, 0, 2, 2, 40]).await.unwrap();
        assert!(matches!(client(a, &cfg).await, Err(Error::Alert(40))));
    })
    .await;
}

#[tokio::test]
async fn fragmented_client_hello_and_server_hello() {
    async fn fragment(mut from: TcpStream, mut to: TcpStream) {
        let mut header = [0; 5];
        from.read_exact(&mut header).await.unwrap();
        let mut raw = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        from.read_exact(&mut raw).await.unwrap();
        for part in raw[..4].chunks(1).chain(raw[4..].chunks(37)) {
            header[3..].copy_from_slice(&(part.len() as u16).to_be_bytes());
            to.write_all(&header).await.unwrap();
            to.write_all(part).await.unwrap();
        }
        // Reverse the direction for ServerHello, then relay all ciphertext.
        to.read_exact(&mut header).await.unwrap();
        raw.resize(usize::from(u16::from_be_bytes([header[3], header[4]])), 0);
        to.read_exact(&mut raw).await.unwrap();
        for part in raw.chunks(13) {
            header[3..].copy_from_slice(&(part.len() as u16).to_be_bytes());
            from.write_all(&header).await.unwrap();
            from.write_all(part).await.unwrap();
        }
        tokio::io::copy_bidirectional(&mut from, &mut to)
            .await
            .unwrap();
    }

    bounded(async {
        let (cfg, mut sc) = configs(NAME, false);
        let dest = super::target::bind(&mut sc).await;
        let srv = RealityServer::new(sc).unwrap();
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let a = TcpStream::connect(addr).await.unwrap();
        let middle_a = listener.accept().await.unwrap().0;
        let middle_b = TcpStream::connect(addr).await.unwrap();
        let b = listener.accept().await.unwrap().0;
        tokio::join!(fragment(middle_a, middle_b), async {
            let (a, b, ()) = tokio::join!(
                client(a, &cfg),
                srv.accept_tcp(b),
                super::target::serve(&dest, CipherSuite::Aes128GcmSha256, X25519),
            );
            let (mut a, mut b) = (a.unwrap(), b.unwrap());
            tokio::join!(exchange(&mut a, true), exchange(&mut b, false));
            a.shutdown().await.unwrap();
            b.shutdown().await.unwrap();
            a.read_to_end(&mut vec![]).await.unwrap();
            b.read_to_end(&mut vec![]).await.unwrap();
        });
    })
    .await;
}
