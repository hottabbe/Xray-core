use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xrustcore_proto::{TypedMessage, xray::transport::internet::reality::Config};
use xrustcore_session::CancellationToken;
use xrustcore_tls::{ClientHelloParams, RealityClientConfig, RealityServerConfig};
use xrustcore_transport::{
    DialContext, ListenContext, MemoryStreamConfig, SecurityType, StreamAddr, StreamConfig,
    TransportError, TransportRegistry,
    tls::{PeerVerification, RealitySecurity, SecurityLayer, TlsVersion},
};

#[path = "common/reality.rs"]
mod site;

const NAME: &str = "transport.test";
const LOCAL: &str = "127.0.0.1:0";

fn memory(config: &Config) -> MemoryStreamConfig {
    let msg = TypedMessage::pack(config);
    StreamConfig {
        security_type: msg.r#type.clone(),
        security_settings: vec![msg],
        ..Default::default()
    }
    .try_into()
    .unwrap()
}

fn header(xver: u64, from: SocketAddr, to: SocketAddr) -> Vec<u8> {
    match xver {
        1 => format!(
            "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
            from.port(),
            to.port()
        )
        .into_bytes(),
        2 => {
            let mut out = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x01\x7f\0\0\x01".to_vec();
            out.extend(from.port().to_be_bytes());
            out.extend(to.port().to_be_bytes());
            out
        }
        _ => vec![],
    }
}

#[tokio::test]
async fn security_layer_negotiates_h2_and_cancels_inline_fallback() {
    timeout(Duration::from_secs(8), async {
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dest = TcpListener::bind(LOCAL).await.unwrap();
        let mut key = [0; 32];
        getrandom::fill(&mut key).unwrap();
        let cfg = RealityServerConfig::new(
            dest.local_addr().unwrap().to_string(),
            vec![NAME.into()],
            key,
            vec![[0; 8]],
        );
        let mut client = memory(&Config {
            public_key: cfg.public_key().to_vec(),
            server_name: NAME.into(),
            ..Default::default()
        });
        let mut server = memory(&Config {
            dest: cfg.dest,
            server_names: cfg.server_names,
            private_key: key.to_vec(),
            short_ids: vec![vec![0; 8]],
            ..Default::default()
        });
        client.protocol_name = "grpc".into();
        server.protocol_name = "grpc".into();
        let endpoint = addr
            .to_string()
            .parse::<xrustcore_net::Destination>()
            .unwrap();
        let dial = DialContext::new(endpoint.clone(), Arc::new(client), CancellationToken::new());
        let listen = ListenContext::new(endpoint, Arc::new(server), CancellationToken::new());
        let (c, (s, _)) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        let (client, server, ()) = tokio::join!(
            RealitySecurity.connect(Box::new(c), &dial),
            RealitySecurity.accept(Box::new(s), &listen),
            async { site::target(dest.accept().await.unwrap().0).await },
        );
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        for socket in [&client, &server] {
            assert_eq!(socket.tls_info().unwrap().alpn, Some(b"h2".as_slice()));
        }
        client.write_all(b"verified").await.unwrap();
        client.flush().await.unwrap();
        let mut bytes = [0; 8];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"verified");

        let (mut c, (s, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        let relay = async {
            c.write_all(b"ordinary").await.unwrap();
            let (mut target, _) = dest.accept().await.unwrap();
            target.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ordinary");
            listen.cancel.cancel();
            assert_eq!(target.read(&mut bytes).await.unwrap(), 0);
            assert_eq!(c.read(&mut bytes).await.unwrap(), 0);
        };
        let (result, ()) = tokio::join!(RealitySecurity.accept(Box::new(s), &listen), relay);
        assert!(matches!(result, Err(TransportError::Cancelled)));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reality_handshake_budget_closes_a_stalled_authenticated_mirror() {
    timeout(Duration::from_secs(8), async {
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dest = TcpListener::bind(LOCAL).await.unwrap();
        let server = memory(&Config {
            dest: dest.local_addr().unwrap().to_string(),
            private_key: vec![7; 32],
            server_names: vec![NAME.into()],
            short_ids: vec![vec![0; 8]],
            ..Default::default()
        });
        let public = RealityServerConfig::new(String::new(), vec![], [7; 32], vec![]).public_key();
        let client = RealityClientConfig::new(NAME.into(), public, [0; 8]);
        let mut ctx = ListenContext::new(
            addr.to_string().parse().unwrap(),
            Arc::new(server),
            CancellationToken::new(),
        );
        ctx.handshake_timeout = Duration::from_secs(2);
        let (c, (s, _)) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        let stalled = async {
            let (mut mirror, _) = dest.accept().await.unwrap();
            xrustcore_tls::browser::read_client_hello(&mut mirror)
                .await
                .unwrap();
            tokio::time::pause();
            tokio::time::advance(ctx.handshake_timeout).await;
            tokio::time::resume();
            assert_eq!(mirror.read(&mut [0]).await.unwrap(), 0);
        };
        let (dial, accept, ()) = tokio::join!(
            xrustcore_tls::client(c, &client),
            RealitySecurity.accept(Box::new(s), &ctx),
            stalled,
        );
        assert!(dial.is_err());
        assert!(matches!(accept, Err(TransportError::TimedOut(_))));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn listener_cancellation_closes_stalled_target_probes_without_accept() {
    timeout(Duration::from_secs(5), async {
        let dest = TcpListener::bind(LOCAL).await.unwrap();
        let server = memory(&Config {
            dest: dest.local_addr().unwrap().to_string(),
            private_key: vec![7; 32],
            short_ids: vec![vec![0; 8]],
            server_names: vec![NAME.into()],
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let listener = TransportRegistry::new()
            .listen(ListenContext::new(
                LOCAL.parse().unwrap(),
                Arc::new(server),
                cancel.clone(),
            ))
            .await
            .unwrap();
        let mut probes = vec![];
        for _ in 0..3 {
            let (mut probe, _) = dest.accept().await.unwrap();
            xrustcore_tls::browser::read_client_hello(&mut probe)
                .await
                .unwrap();
            probes.push(probe);
        }
        cancel.cancel();
        for mut probe in probes {
            assert_eq!(probe.read(&mut [0]).await.unwrap(), 0);
        }
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_hello_is_replayed_with_proxy_and_only_verified_stream_is_accepted() {
    timeout(Duration::from_secs(8), async {
        let registry = TransportRegistry::new();
        let dest = TcpListener::bind(LOCAL).await.unwrap();
        let mut key = [0; 32];
        getrandom::fill(&mut key).unwrap();
        let id = [1; 8];
        let cfg = RealityServerConfig::new(
            dest.local_addr().unwrap().to_string(),
            vec![NAME.into()],
            key,
            vec![id],
        );
        let client = RealityClientConfig::new(NAME.into(), cfg.public_key(), id);
        for xver in 0..=2 {
            let server = memory(&Config {
                r#type: "tcp".into(),
                dest: cfg.dest.clone(),
                xver,
                private_key: key.to_vec(),
                short_ids: vec![id.to_vec()],
                server_names: cfg.server_names.clone(),
                max_time_diff: 60000,
                ..Default::default()
            });
            let mut listener = registry
                .listen(ListenContext::new(
                    LOCAL.parse().unwrap(),
                    Arc::new(server),
                    CancellationToken::new(),
                ))
                .await
                .unwrap();
            let addr = match listener.local_addr() {
                StreamAddr::Ip(addr) => *addr,
                #[cfg(unix)]
                StreamAddr::Unix(_) => unreachable!(),
            };
            let requests = async {
                // One isolated Target probe per ALPN class, with its own
                // PROXY addresses. No actual client data is needed to start.
                let mut offers = Vec::new();
                for _ in 0..3 {
                    let (mut probe, peer) = dest.accept().await.unwrap();
                    let expected = header(xver, peer, dest.local_addr().unwrap());
                    let mut proxy = vec![0; expected.len()];
                    probe.read_exact(&mut proxy).await.unwrap();
                    assert_eq!(proxy, expected);
                    let (raw, _) = xrustcore_tls::browser::read_client_hello(&mut probe)
                        .await
                        .unwrap();
                    let hello = xrustcore_utls::parse_client_hello(&raw).unwrap();
                    assert_eq!(hello.server_name, Some(NAME));
                    offers.push(hello.extension(16).unwrap_or_default().to_vec());
                }
                offers.sort();
                assert_eq!(
                    offers,
                    [
                        vec![],
                        b"\0\x09\x08http/1.1".to_vec(),
                        b"\0\x0c\x02h2\x08http/1.1".to_vec()
                    ]
                );
                let mut stale = TcpStream::connect(addr).await.unwrap();
                let params = ClientHelloParams::new(client.spec().unwrap(), NAME).unwrap();
                let hello = client.seal(params, 1).unwrap();
                let mut wire = xrustcore_utls::record(&hello.raw).unwrap();
                wire.extend(b"unread trailer");
                stale.write_all(&wire).await.unwrap();
                stale.shutdown().await.unwrap();
                let (mut target, _) = dest.accept().await.unwrap();
                let mut bytes = vec![];
                target.read_to_end(&mut bytes).await.unwrap();
                let proxy = header(xver, stale.local_addr().unwrap(), addr);
                assert_eq!(bytes.strip_prefix(proxy.as_slice()), Some(wire.as_slice()));
                target.write_all(b"from dest").await.unwrap();
                target.shutdown().await.unwrap();
                bytes.clear();
                stale.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes, b"from dest");

                let config = memory(&Config {
                    public_key: cfg.public_key().to_vec(),
                    short_id: id.to_vec(),
                    fingerprint: "yandex".into(),
                    ..Default::default()
                });
                // SNI uses the original domain, not the pre-resolved socket IP.
                let mut ctx = DialContext::new(
                    format!("{NAME}:{}", addr.port()).parse().unwrap(),
                    Arc::new(config),
                    CancellationToken::new(),
                );
                ctx.resolved_addr = Some(addr.ip());
                let mirror = async {
                    let (mut target, _) = dest.accept().await.unwrap();
                    let mut proxy = Vec::new();
                    if xver == 1 {
                        // The source port need not have the same number of
                        // digits as the listener's port.
                        while proxy.len() < 108 && !proxy.ends_with(b"\r\n") {
                            proxy.push(target.read_u8().await.unwrap());
                        }
                    } else if xver == 2 {
                        proxy.resize(28, 0); // PROXY v2 IPv4
                        target.read_exact(&mut proxy).await.unwrap();
                    }
                    site::target(target).await;
                    proxy
                };
                let (dial, proxy) = tokio::join!(registry.dial(ctx), mirror);
                let stream = dial.unwrap();
                let Some(StreamAddr::Ip(source)) = stream.local_addr().unwrap() else {
                    unreachable!()
                };
                assert_eq!(proxy, header(xver, source, addr));
                stream
            };
            let (mut peer, accepted) = tokio::join!(requests, listener.accept());
            let mut accepted = accepted.unwrap();
            for stream in [&peer, &accepted] {
                let info = stream.tls_info().unwrap();
                assert_eq!(info.version, TlsVersion::Tls13);
                assert_eq!(info.server_name, Some(NAME));
                assert_eq!(info.alpn, None);
                assert!(!info.resumed);
            }
            assert!(matches!(accepted.local_addr().unwrap(), Some(StreamAddr::Ip(a)) if a == addr));
            let Some(StreamAddr::Ip(source)) = peer.local_addr().unwrap() else {
                unreachable!()
            };
            assert!(
                matches!(accepted.peer_addr().unwrap(), Some(StreamAddr::Ip(a)) if a == source)
            );
            listener.close().await;
            peer.shutdown().await.unwrap();
            assert_eq!(accepted.read(&mut [0]).await.unwrap(), 0);
            accepted.write_u8(42).await.unwrap();
            accepted.shutdown().await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 42);
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[test]
fn malformed_protobuf_or_tls_only_policy_never_changes_the_security_layer() {
    let valid = Config {
        public_key: vec![7; 32],
        short_id: vec![0; 8],
        ..Default::default()
    };
    memory(&valid).validate_reality_settings(false).unwrap();
    for bad in [
        Config {
            short_id: vec![1; 9],
            ..valid.clone()
        },
        Config {
            mldsa65_verify: vec![1; 1951],
            ..valid.clone()
        },
        Config {
            spider_y: vec![1; 11],
            ..valid.clone()
        },
        Config {
            fingerprint: "unavailable".into(),
            ..valid.clone()
        },
    ] {
        assert!(memory(&bad).validate_reality_settings(false).is_err());
    }
    for name in ["mkcp", "hysteria", "xdrive", "masque", "chimera"] {
        let mut stream = memory(&valid);
        stream.protocol_name = name.into();
        assert!(matches!(
            stream.validate_reality_settings(false),
            Err(TransportError::UnsupportedSecurity(SecurityType::Reality))
        ));
    }
    let mut stream = memory(&valid);
    stream.tls.verification = PeerVerification::AllowInsecure;
    assert!(stream.validate_reality_settings(false).is_err());
    stream.tls.verification = PeerVerification::Xray;
    stream.tls.require_client_certificate = true;
    assert!(stream.validate_reality_settings(true).is_err());
    stream.tls.require_client_certificate = false;
    stream.protocol_name = "xhttp".into();
    stream.quic_params = Some(Default::default());
    assert!(stream.validate_xhttp_settings().is_err());
}
