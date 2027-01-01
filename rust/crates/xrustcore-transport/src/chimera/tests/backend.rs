use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ED25519, PublicKeyData};
use ring::digest::{SHA256, digest};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::either::Either;
use xrustcore_util::base64;

use super::*;
use crate::{
    BoxStream, ListenContext, Listener, StreamAddr,
    chimera::{HttpClient, Purpose, companion, listen_guarded, no_retry},
    tls::TlsVersion,
};

const LIMIT: Duration = Duration::from_secs(20);

fn pair(version: &str, dedicated: bool) -> (tls::Config, tls::Config, String) {
    // The Go no-1.3-offer preset advertises only P-256 for ECDSA.
    let key = KeyPair::generate_for(if dedicated {
        &PKCS_ED25519
    } else {
        &PKCS_ECDSA_P256_SHA256
    })
    .unwrap();
    let cert = CertificateParams::new(vec!["entry.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pin = base64::STANDARD.encode(digest(&SHA256, &key.subject_public_key_info()).as_ref());
    let mut client = if dedicated { tunnel() } else { tls() };
    client.min_version = version.into();
    client.max_version = version.into();
    client.enable_session_resumption = !dedicated;
    client.disable_system_root = true;
    client.certificate.push(tls::Certificate {
        usage: tls::certificate::Usage::AuthorityVerify.into(),
        certificate: cert.der().to_vec(),
        ..Default::default()
    });
    let mut server = client.clone();
    server.fingerprint.clear();
    server.certificate[0].usage = tls::certificate::Usage::Encipherment.into();
    server.certificate[0].key = key.serialize_der();
    (server, client, pin)
}

#[tokio::test]
async fn ordinary_tls_keylog_and_certificate_usages() {
    let tmp = tempfile::tempdir().unwrap();
    timeout(LIMIT, async {
        let reg = TransportRegistry::new();
        let (mut server, mut client, _) = pair("1.2", false);
        server.max_version = "1.3".into();
        server.ech_server_keys = vec![1, 2, 3];
        server.ech_config_list = "not applicable on a listener".into();
        server.pinned_peer_cert_sha256 = vec![vec![0; 32]];
        server.verify_peer_cert_by_name = vec!["ignored-on-listener.test".into()];
        let mut identity = server.certificate[0].clone();
        // Use the encipherment entry as the sole trust anchor.
        client.certificate[0] = identity.clone();
        identity.usage = tls::certificate::Usage::AuthorityVerify.into();
        client.ech_server_keys = vec![1, 2, 3];
        let server_log = tmp.path().join("server.keys");
        server.master_key_log = server_log.display().to_string();
        let mut listener = reg.listen(listen(server, false)).await.unwrap();
        for (mode, file) in [("", "stream.keys"), ("chimera-16kb", "breaker.keys")] {
            let client_log = tmp.path().join(file);
            client.master_key_log = client_log.display().to_string();
            if !mode.is_empty() {
                client.certificate[0] = identity.clone();
            }
            let cfg = Config {
                mode: mode.into(),
                ..config()
            };
            let socket = reg
                .dial(dial(addr(&*listener), cfg, client.clone()))
                .await
                .unwrap();
            let accepted = listener.accept().await.unwrap();
            assert_eq!(socket.tls_info().unwrap().alpn, Some(&b"h2"[..]));
            exchange(socket, accepted).await;
            assert!(
                std::fs::read_to_string(client_log)
                    .unwrap()
                    .starts_with("CLIENT_RANDOM ")
            );
        }
        assert!(
            std::fs::read_to_string(server_log)
                .unwrap()
                .starts_with("CLIENT_RANDOM ")
        );
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn split_route12_rejects_an_active_key_log() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, mut client, _) = pair("1.2", false);
    let cfg = Config {
        route12: Some(route("")),
        ..config()
    };
    let addr = "127.0.0.1:443".parse().unwrap();
    let file = tmp.path().join("route.keys");
    client.master_key_log = file.display().to_string();
    assert!(matches!(
        HttpClient::prepare(&dial(addr, cfg.clone(), client.clone())).await,
        Err(TransportError::InvalidConfig(
            "chimera: route12 does not allow TLS key logging"
        )),
    ));
    assert_eq!(std::fs::metadata(file).unwrap().len(), 0);

    client.master_key_log = tmp.path().join("missing/route.keys").display().to_string();
    HttpClient::prepare(&dial(addr, cfg, client)).await.unwrap();
}

#[tokio::test]
async fn ordinary_chimera_ech_requires_acceptance() {
    fn vector(out: &mut Vec<u8>, value: &[u8]) {
        out.extend((value.len() as u16).to_be_bytes());
        out.extend(value);
    }

    timeout(LIMIT, async {
        let reg = TransportRegistry::new();
        let (mut server, mut client, _) = pair("1.3", false);
        // The outer name does not match the ordinary server's certificate.
        let outer = b"outer.test";
        let mut sk = [0; 32];
        getrandom::fill(&mut sk).unwrap();
        let pk =
            xrustcore_tls::RealityServerConfig::new(String::new(), vec![], sk, vec![]).public_key();
        let mut body = vec![42, 0, 32];
        vector(&mut body, &pk);
        vector(&mut body, &[0, 1, 0, 1]);
        body.extend([32, outer.len() as u8]);
        body.extend(outer);
        body.extend([0, 0]);
        let mut ech = vec![0xfe, 0x0d];
        vector(&mut ech, &body);
        let mut list = Vec::new();
        vector(&mut list, &ech);
        client.ech_config_list = base64::STANDARD.encode(&list);

        let ordinary = reg.listen(listen(server.clone(), false)).await.unwrap();
        assert!(
            reg.dial(dial(addr(&*ordinary), config(), client.clone()))
                .await
                .is_err()
        );
        ordinary.close().await;

        vector(&mut server.ech_server_keys, &sk);
        vector(&mut server.ech_server_keys, &ech);
        let mut listener = reg.listen(listen(server, false)).await.unwrap();
        let socket = reg
            .dial(dial(addr(&*listener), config(), client))
            .await
            .unwrap();
        let accepted = listener.accept().await.unwrap();
        assert_eq!(accepted.tls_info().unwrap().server_name, Some("entry.test"));
        exchange(socket, accepted).await;
        listener.close().await;
    })
    .await
    .unwrap();
}

fn listen(tls: tls::Config, dedicated: bool) -> ListenContext {
    let cfg = Config {
        tls13_tunnel: dedicated,
        ..config()
    };
    ListenContext::new(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(memory(cfg, Some(tls))),
        CancellationToken::new(),
    )
}

fn addr(listener: &dyn Listener) -> SocketAddr {
    ip(listener.local_addr())
}

fn ip(addr: &StreamAddr) -> SocketAddr {
    match addr {
        StreamAddr::Ip(addr) => *addr,
        #[cfg(unix)]
        StreamAddr::Unix(_) => unreachable!(),
    }
}

fn dial(addr: SocketAddr, cfg: Config, tls: tls::Config) -> DialContext {
    DialContext::new(
        addr.to_string().parse().unwrap(),
        Arc::new(memory(cfg, Some(tls))),
        CancellationToken::new(),
    )
}

async fn exchange(mut client: BoxStream, mut server: BoxStream) {
    let bytes: Vec<u8> = (0..60_017).map(|i| (i % 251) as u8).collect();
    let mut buf = vec![0; bytes.len()];
    tokio::try_join!(client.write_all(&bytes), server.read_exact(&mut buf)).unwrap();
    assert!(bytes == buf);
    buf.fill(0);
    tokio::try_join!(server.write_all(&bytes), client.read_exact(&mut buf)).unwrap();
    assert!(bytes == buf);
}

#[tokio::test]
async fn fresh_yandex_connections_resume_tls12_only_even_with_key_logging() {
    timeout(LIMIT, async {
        let tmp = tempfile::tempdir().unwrap();
        let reg = TransportRegistry::new();
        for version in ["1.2", "1.3"] {
            let (s, mut c, _) = pair(version, false);
            let mut listener = reg.listen(listen(s, false)).await.unwrap();
            c.min_version = "1.2".into();
            c.max_version = "1.3".into();
            for logging in [false, true] {
                if logging {
                    c.master_key_log = tmp.path().join("client.keys").display().to_string();
                }
                let ctx = dial(
                    addr(&*listener),
                    Config {
                        traffic_profile: "max-feed".into(),
                        ..config()
                    },
                    c.clone(),
                );
                let client = HttpClient::prepare(&ctx).await.unwrap();
                // Keep the first MAX lane leased so the next open must dial.
                let (first, _lease) = client.open(&ctx.cancel, LIMIT).await.unwrap();
                let remote = listener.accept().await.unwrap();
                assert!(!first.tls_info().unwrap().resumed);
                let (second, _) = client.open(&ctx.cancel, LIMIT).await.unwrap();
                let peer = listener.accept().await.unwrap();
                assert_ne!(
                    ip(&first.local_addr().unwrap().unwrap()),
                    ip(&second.local_addr().unwrap().unwrap())
                );
                let expected = version == "1.2";
                assert_eq!(
                    second.tls_info().unwrap().resumed,
                    expected,
                    "{version} logging={logging}"
                );
                assert_eq!(peer.tls_info().unwrap().resumed, expected);
                tokio::join!(exchange(first, remote), exchange(second, peer));
            }
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn registered_tls12_tls13_pool_keys_and_post_handshake_tickets() {
    timeout(LIMIT, async {
        let reg = TransportRegistry::new();
        for (version, expect) in [("1.2", TlsVersion::Tls12), ("1.3", TlsVersion::Tls13)] {
            let (s, c, _) = pair(version, false);
            let mut listener = reg.listen(listen(s, false)).await.unwrap();
            let ctx = dial(addr(&*listener), config(), c);
            let first = reg.dial(ctx.clone()).await.unwrap();
            let remote = listener.accept().await.unwrap();
            let local = ip(&first.local_addr().unwrap().unwrap());
            let tls = first.tls_info().unwrap();
            assert_eq!(tls.version, expect);
            assert!(tls.cipher_suite.is_some());
            assert_eq!(tls.cipher_suite, remote.tls_info().unwrap().cipher_suite);
            assert_eq!(tls.alpn, Some(&b"h2"[..]));
            assert_eq!(tls.server_name, Some("entry.test"));
            assert!(!tls.resumed);
            let second = reg.dial(ctx.clone()).await.unwrap();
            assert_eq!(local, ip(&second.local_addr().unwrap().unwrap()));
            let peer = listener.accept().await.unwrap();
            let changed = DialContext {
                stream_config: Arc::new((*ctx.stream_config).clone()),
                ..ctx
            };
            let third = reg.dial(changed).await.unwrap();
            assert_ne!(local, ip(&third.local_addr().unwrap().unwrap()));
            assert!(!third.tls_info().unwrap().resumed);
            let peer3 = listener.accept().await.unwrap();
            tokio::join!(
                exchange(first, remote),
                exchange(second, peer),
                exchange(third, peer3)
            );
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn retirement_stops_the_h2_ping_socket_but_keeps_live_posts() {
    for shutdown in [false, true] {
        timeout(LIMIT, check_retirement(shutdown)).await.unwrap();
    }
}

async fn check_retirement(shutdown: bool) {
    use crate::chimera::activity::Frames;
    use tokio::sync::Notify;
    use tokio_util::io::InspectWriter;

    let owner = CancellationToken::new();
    let reg = TransportRegistry::with_owner(owner.clone());
    let (s, c, _) = pair("1.2", false);
    let accept = tokio_rustls::TlsAcceptor::from(Arc::new(
        crate::tls::server_config(s.clone(), false).unwrap(),
    ));
    let mut listener = reg.listen(listen(s, false)).await.unwrap();
    let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctx = dial(
        endpoint.local_addr().unwrap(),
        Config {
            traffic_profile: "max-chat".into(),
            ..config()
        },
        c,
    );
    // Forward the data socket to the regular listener. Terminate the
    // separate control socket here to observe the H2 peer's PING ACK.
    let mut forward = tokio::task::JoinSet::new();
    let (app, ()) = tokio::join!(reg.dial(ctx.clone()), async {
        let (mut client, _) = endpoint.accept().await.unwrap();
        let mut server = TcpStream::connect(addr(&*listener)).await.unwrap();
        forward.spawn(async move { tokio::io::copy_bidirectional(&mut client, &mut server).await });
    });
    let app = app.unwrap();
    let peer = listener.accept().await.unwrap();
    let (control, _) = endpoint.accept().await.unwrap();
    let tls = accept.accept(control).await.unwrap();
    let ack = Notify::new();
    let mut frames = Frames::default();
    let io = InspectWriter::new(tls, |bytes: &[u8]| {
        frames.inspect(bytes, |h| {
            if *h == [0, 0, 8, 6, 1, 0, 0, 0, 0] {
                ack.notify_one();
            }
        });
    });
    let mut h2 = h2::server::handshake(io).await.unwrap();
    tokio::select! {
        _ = h2.accept() => panic!("expected PING without a request"),
        () = ack.notified() => {}
    }
    if shutdown {
        owner.cancel();
    } else {
        drop(ctx);
    }
    assert!(h2.accept().await.is_none_or(|r| r.is_err()));
    exchange(app, peer).await;
    listener.close().await;
    forward.shutdown().await;
}

#[tokio::test]
async fn signed_offers_tls12_ems_tickets_and_tls13_exporter() {
    timeout(LIMIT, async {
        for (direct, offer) in [
            ("full-or-resume", "browser"),
            ("full-or-resume", "no-1.3-offer"),
            ("tls13-full", ""),
        ] {
            let dedicated = direct == "tls13-full";
            let (s, c, pin) = pair(if dedicated { "1.3" } else { "1.2" }, dedicated);
            let r = Route12 {
                offer: offer.into(),
                spki_sha256: vec![pin],
                ..route(direct)
            };
            let (mut listener, issuer) =
                listen_guarded(listen(s, dedicated), r.clone().try_into().unwrap())
                    .await
                    .unwrap();
            assert!(issuer.is_none());
            let cfg = Config {
                route12: Some(r),
                traffic_profile: "max-feed".into(),
                ..config()
            };
            let ctx = dial(addr(&*listener), cfg, c);
            let client = HttpClient::prepare(&ctx).await.unwrap();
            let (first, _lease) = client.open(&ctx.cancel, LIMIT).await.unwrap();
            let server = listener.accept().await.unwrap();
            assert!(!first.tls_info().unwrap().resumed);
            let (second, _) = client.open(&ctx.cancel, LIMIT).await.unwrap();
            let peer = listener.accept().await.unwrap();
            assert_eq!(second.tls_info().unwrap().resumed, !dedicated);
            assert_eq!(peer.tls_info().unwrap().resumed, !dedicated);
            if dedicated {
                let mut control = client.socket(Purpose::Companion).await.unwrap();
                for round in 1..=3 {
                    companion::exchange_on(&mut control, "token", round, |io, label, context| {
                        let Either::Left(io) = io else {
                            unreachable!("dedicated TLS uses the browser backend");
                        };
                        let mut out = [0; 26];
                        io.negotiated().export(label, context, &mut out)?;
                        Ok(out)
                    })
                    .await
                    .unwrap();
                }
            }
            tokio::join!(exchange(first, server), exchange(second, peer));
            assert!(!client.probe_route12(&ctx.cancel).await);
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

fn fragment_hello(ctx: &mut DialContext, length_max: i64, max_split: i64) {
    use xrustcore_proto::xray::transport::internet::finalmask::fragment;

    let mask = fragment::Config {
        packets_to: 1,
        lengths_min: vec![10],
        lengths_max: vec![length_max],
        delays_min: vec![0],
        delays_max: vec![0],
        max_split_min: max_split,
        max_split_max: max_split,
        ..Default::default()
    };
    Arc::make_mut(&mut ctx.stream_config)
        .finalmask
        .tcp
        .push(TypedMessage::pack(&mask));
}

async fn capture_hello(endpoint: &TcpListener) -> (TcpStream, Vec<u8>, Vec<u8>) {
    let (mut tcp, _) = endpoint.accept().await.unwrap();
    let (hello, wire) = timeout(
        Duration::from_secs(2),
        xrustcore_tls::browser::read_client_hello(&mut tcp),
    )
    .await
    .unwrap()
    .unwrap();
    (tcp, hello, wire)
}

#[test]
fn route12_fragment_record_limit_is_scoped_to_route12() {
    let r = route("full-or-resume");
    let cfg = Config {
        route12: Some(r),
        ..config()
    };
    let mut ctx = dial("127.0.0.1:443".parse().unwrap(), cfg, pair("1.2", false).1);
    fragment_hello(&mut ctx, 30, 128);
    assert_eq!(
        crate::chimera::route12_fragment_record_limit(&ctx.stream_config),
        Some(16)
    );
    let mut plain = dial(
        "127.0.0.1:443".parse().unwrap(),
        config(),
        pair("1.2", false).1,
    );
    fragment_hello(&mut plain, 30, 128);
    assert_eq!(
        crate::chimera::route12_fragment_record_limit(&plain.stream_config),
        None
    );
}

#[tokio::test]
async fn route12_auto_caps_fragment_records_on_the_wire() {
    let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r = route("full-or-resume");
    let check = Route12Config::try_from(r.clone()).unwrap();
    let cfg = Config {
        route12: Some(r),
        ..config()
    };
    let mut ctx = dial(endpoint.local_addr().unwrap(), cfg, pair("1.2", false).1);
    fragment_hello(&mut ctx, 30, 128);
    let client = HttpClient::prepare(&ctx).await.unwrap();
    let (_, hello, wire) = tokio::select! {
        _ = client.socket(Purpose::Data) => panic!("early handshake completion"),
        peer = capture_hello(&endpoint) => peer,
    };
    assert!(check.verify_client_hello(&hello, now()));
    assert_eq!((wire.len() - hello.len()) / 5, 16);
}

#[tokio::test]
async fn route12_browser_fragment_count_vs_default_dispatcher_limit() {
    let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r = route("full-or-resume");
    let check = Route12Config::try_from(r.clone()).unwrap();
    for cap in [128, 16] {
        let cfg = Config {
            route12: Some(r.clone()),
            ..config()
        };
        let mut ctx = dial(endpoint.local_addr().unwrap(), cfg, pair("1.2", false).1);
        fragment_hello(&mut ctx, 30, cap);
        let client = HttpClient::prepare(&ctx).await.unwrap();
        let (_, hello, wire) = tokio::select! {
            _ = client.socket(Purpose::Data) => panic!("early handshake completion"),
            peer = capture_hello(&endpoint) => peer,
        };
        assert!(check.verify_client_hello(&hello, now()));
        // Route12 profiles cap the configured maxSplit to the dispatcher's
        // default 16-record handshake limit, folding any remaining bytes into
        // the final TLS record.
        let records = (wire.len() - hello.len()) / 5;
        assert_eq!(records, 16);
    }
}

#[tokio::test]
async fn fragmented_full_or_resume_recovers_after_a_rejected_or_cancelled_ticket() {
    use crate::AsyncStream;

    timeout(LIMIT, async {
        let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (s, c, _) = pair("1.2", false);
        let tls =
            tokio_rustls::TlsAcceptor::from(Arc::new(crate::tls::server_config(s, false).unwrap()));
        let r = Route12 {
            offer: "no-1.3-offer".into(),
            ..route("full-or-resume")
        };
        let check = Route12Config::try_from(r.clone()).unwrap();
        let cfg = Config {
            route12: Some(r),
            ..config()
        };
        let mut ctx = dial(endpoint.local_addr().unwrap(), cfg, c);
        // The small offer fits route12d's 16-record limit. Adding the ticket
        // crosses it, even though zero delay merges all records into one write.
        fragment_hello(&mut ctx, 10, 128);
        let client = HttpClient::prepare(&ctx).await.unwrap();
        for attempt in 0..5 {
            let mut socket = std::pin::pin!(client.socket(Purpose::Data));
            let (tcp, hello, wire) = tokio::select! {
                _ = &mut socket => panic!("early handshake completion"),
                peer = capture_hello(&endpoint) => peer,
            };
            assert!(check.verify_client_hello(&hello, now()));
            let parsed = xrustcore_utls::parse_client_hello(&hello).unwrap();
            let ticket = !parsed.extension(35).unwrap().is_empty();
            assert_eq!(ticket, attempt % 2 == 1, "attempt {attempt}");
            assert_eq!((wire.len() - hello.len()) / 5 > 16, ticket);
            if attempt == 1 {
                drop(tcp);
                assert!(socket.await.is_err());
            } else if attempt == 3 {
                // Caller deadline drops the future while waiting for ServerHello.
                continue;
            } else {
                let peer = tls.accept(crate::PrefixedStream::new(wire, tcp));
                let (socket, peer) = tokio::try_join!(socket, peer).unwrap();
                assert!(!socket.tls_info().unwrap().resumed);
                drop(peer);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn resume_only_unsigned_bootstrap_and_verified_direct() {
    timeout(LIMIT, async {
        let bootstrap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (s, c, _) = pair("1.2", false);
        let r = Route12 {
            bootstrap_port: bootstrap.local_addr().unwrap().port().into(),
            ticket_max_uses: 1,
            ..route("resume-only")
        };
        let check = Route12Config::try_from(r.clone()).unwrap();
        let (mut listener, issuer) =
            listen_guarded(listen(s, false), r.clone().try_into().unwrap())
                .await
                .unwrap();
        let issuer = issuer.unwrap();
        let serve = async {
            for _ in 0..2 {
                let (mut tcp, _) = bootstrap.accept().await.unwrap();
                let (hello, wire) = xrustcore_tls::browser::read_client_hello(&mut tcp)
                    .await
                    .unwrap();
                assert!(!check.verify_client_hello(&hello, now()));
                let parsed = xrustcore_utls::parse_client_hello(&hello).unwrap();
                assert_eq!(parsed.extension(35), Some(&[][..]));
                let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut forward = TcpStream::connect(backend.local_addr().unwrap())
                    .await
                    .unwrap();
                let (socket, _) = backend.accept().await.unwrap();
                forward.write_all(&wire).await.unwrap();
                tokio::join!(
                    async {
                        issuer.issue(Box::new(socket)).await.unwrap();
                    },
                    async {
                        tokio::io::copy_bidirectional(&mut tcp, &mut forward)
                            .await
                            .unwrap();
                    }
                );
            }
        };
        let ctx = dial(
            addr(&*listener),
            Config {
                route12: Some(r),
                traffic_profile: "max-feed".into(),
                ..config()
            },
            c,
        );
        let client = HttpClient::prepare(&ctx).await.unwrap();
        let data = async {
            let (a, _lease) = client.open(&ctx.cancel, LIMIT).await.unwrap();
            let (b, _) = client.open(&ctx.cancel, LIMIT).await.unwrap();
            assert!(a.tls_info().unwrap().resumed && b.tls_info().unwrap().resumed);
            let x = listener.accept().await.unwrap();
            let y = listener.accept().await.unwrap();
            assert!(x.tls_info().unwrap().resumed && y.tls_info().unwrap().resumed);
            tokio::join!(exchange(a, x), exchange(b, y));
            listener.close().await;
        };
        tokio::join!(serve, data);
    })
    .await
    .unwrap();
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test]
async fn cancelled_and_expired_open_drop_the_socket_and_release_the_lane() {
    timeout(LIMIT, async {
        let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg = TransportRegistry::new();
        let mut ctx = dial(
            endpoint.local_addr().unwrap(),
            Config {
                open_timeout_ms: 1000,
                ..config()
            },
            pair("1.2", false).1,
        );
        for cancel in [true, false] {
            ctx.cancel = CancellationToken::new();
            let peer = async {
                let (mut socket, _) = endpoint.accept().await.unwrap();
                let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut socket)
                    .await
                    .unwrap();
                let hello = xrustcore_utls::parse_client_hello(&raw).unwrap();
                assert!(hello.supported_versions.contains(&0x0304));
                assert!(hello.supported_versions.contains(&0x0303));
                assert_eq!(hello.extension(16), Some(&b"\0\x0c\x02h2\x08http/1.1"[..]));
                assert!(hello.key_share(xrustcore_utls::X25519_MLKEM768).is_some());
                if cancel {
                    ctx.cancel.cancel();
                }
                assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            };
            let (result, ()) = tokio::join!(reg.dial(ctx.clone()), peer);
            let error = result.err().unwrap();
            if cancel {
                assert!(matches!(error, TransportError::Cancelled));
            } else {
                assert!(no_retry(&error), "{error}");
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn resume_only_refreshes_once_on_eof_without_replaying_auth_failures() {
    timeout(LIMIT, async {
        let boot = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (s, c, _) = pair("1.2", false);
        let r = Route12 {
            bootstrap_port: boot.local_addr().unwrap().port().into(),
            offer: "no-1.3-offer".into(),
            ..route("resume-only")
        };
        let (listener, issuer) = listen_guarded(listen(s, false), r.clone().try_into().unwrap())
            .await
            .unwrap();
        let issuer = issuer.unwrap();
        let check = Route12Config::try_from(r.clone()).unwrap();
        // A valid MAC with a nonempty but unusable ticket must not elicit
        // a full ServerHello from a resume-only listener.
        let mut raw = check.custom_hello([5; 32], b"unusable", None).unwrap();
        check.sign_client_hello(&mut raw, now()).unwrap();
        let mut socket = TcpStream::connect(addr(&*listener)).await.unwrap();
        socket
            .write_all(&xrustcore_utls::record(&raw).unwrap())
            .await
            .unwrap();
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        for auth_error in [true, false] {
            let ctx = dial(
                direct.local_addr().unwrap(),
                Config {
                    route12: Some(r.clone()),
                    ..config()
                },
                c.clone(),
            );
            let reg = TransportRegistry::new();
            let server = async {
                let mut last = Vec::new();
                for _ in 0..if auth_error { 1 } else { 2 } {
                    let (tcp, _) = boot.accept().await.unwrap();
                    issuer.issue(Box::new(tcp)).await.unwrap();
                    let (mut socket, _) = direct.accept().await.unwrap();
                    let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut socket)
                        .await
                        .unwrap();
                    assert!(check.verify_client_hello(&raw, now()));
                    let hello = xrustcore_utls::parse_client_hello(&raw).unwrap();
                    let ticket = hello.extension(35).unwrap();
                    assert!(!ticket.is_empty() && ticket != last);
                    last = ticket.to_vec();
                    if auth_error {
                        // A TLS alert, unlike bare EOF, is definitive.
                        socket.write_all(&[21, 3, 3, 0, 2, 2, 40]).await.unwrap();
                    }
                }
            };
            let (dial, ()) = tokio::join!(reg.dial(ctx), server);
            assert!(no_retry(&dial.err().unwrap()));
        }
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn guarded_reassembles_records_and_rejects_replay_before_first_flight() {
    timeout(LIMIT, async {
        let (s, _, _) = pair("1.2", false);
        let r = Route12 {
            offer: "no-1.3-offer".into(),
            ..route("")
        };
        let (listener, _) = listen_guarded(listen(s, false), r.clone().try_into().unwrap())
            .await
            .unwrap();
        let route = Route12Config::try_from(r).unwrap();
        let mut hello = route.custom_hello([5; 32], &[], None).unwrap();
        let first = async |raw: &[u8]| {
            let mut socket = TcpStream::connect(addr(&*listener)).await.unwrap();
            let mut wire = Vec::new();
            for block in raw.chunks(41) {
                wire.extend([22, 3, 1, 0, block.len() as u8]);
                wire.extend(block);
            }
            socket.write_all(&wire).await.unwrap();
            let mut byte = [0];
            let n = socket.read(&mut byte).await.unwrap();
            (n != 0).then_some(byte[0])
        };
        route.sign_client_hello(&mut hello, now() - 120).unwrap();
        assert_eq!(first(&hello).await, None);
        route.sign_client_hello(&mut hello, now()).unwrap();
        hello[6] ^= 1;
        assert_eq!(first(&hello).await, None);
        hello[6] ^= 1;
        let (a, b) = tokio::join!(first(&hello), first(&hello));
        assert!(matches!((a, b), (None, Some(22)) | (Some(22), None)));
        assert_eq!(first(&hello).await, None);
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn breaker_tls12_and_tunnel_over_fresh_sockets() {
    timeout(LIMIT, async {
        let reg = TransportRegistry::new();
        for dedicated in [false, true] {
            let (s, c, _) = pair(if dedicated { "1.3" } else { "1.2" }, dedicated);
            let r = route(if dedicated {
                "tls13-full"
            } else {
                "full-or-resume"
            });
            let (mut listener, _) =
                listen_guarded(listen(s, dedicated), r.clone().try_into().unwrap())
                    .await
                    .unwrap();
            let ctx = dial(
                addr(&*listener),
                Config {
                    route12: Some(r),
                    mode: "chimera-16kb".into(),
                    breaker_pipeline: true,
                    ..config()
                },
                c,
            );
            let app = reg.dial(ctx).await.unwrap();
            assert_eq!(app.tls_info().unwrap().alpn.is_none(), dedicated);
            exchange(app, listener.accept().await.unwrap()).await;
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrong_name_untrusted_chain_wrong_pin_and_wrong_route_never_open_http() {
    timeout(LIMIT, async {
        let (s, c, _) = pair("1.2", false);
        let (listener, _) = listen_guarded(listen(s, false), route("").try_into().unwrap())
            .await
            .unwrap();
        for fault in ["name", "chain", "pin", "key", "ALPN"] {
            let mut r = route("");
            let mut t = c.clone();
            let mut cfg = config();
            match fault {
                "name" => {
                    t.server_name = "wrong.test".into();
                    cfg.host = t.server_name.clone();
                }
                "chain" => t.certificate = pair("1.2", false).1.certificate,
                "pin" => r.spki_sha256 = vec!["aa".repeat(32)],
                "key" => r.key = "02".repeat(32),
                _ => t.next_protocol = vec!["http/1.1".into()],
            }
            cfg.route12 = Some(r);
            let ctx = dial(addr(&*listener), cfg, t);
            assert!(TransportRegistry::new().dial(ctx).await.is_err(), "{fault}");
        }
        listener.close().await;
    })
    .await
    .unwrap();
}
