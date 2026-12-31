use std::{
    future::{Future, poll_fn},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    task::Poll,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{SocketConfig, headers::noop::ConnectionConfig, raw},
};
use xrustcore_session::{CancellationToken, SessionCtx};
use xrustcore_transport::{
    BoxStream, DialContext, FinalMask, ListenContext, Listener, MemoryStreamConfig, SecurityType,
    StreamAddr, TransportError, TransportRegistry, TransportSettings, raw::RawTransport,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn happy_eyeballs_dials_pre_resolved_candidates_instead_of_resolving_again() {
    use xrustcore_proto::xray::transport::internet::HappyEyeballsConfig;

    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ctx = DialContext::new(
            format!("does-not-resolve.test:{}", addr.port())
                .parse()
                .unwrap(),
            Arc::new(MemoryStreamConfig {
                sockopt: Some(SocketConfig {
                    happy_eyeballs: Some(HappyEyeballsConfig {
                        prioritize_ipv6: true,
                        interleave: 1,
                        try_delay_ms: 10,
                        max_concurrent_try: 2,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            CancellationToken::new(),
        );
        ctx.set_socket_ips(vec![Ipv6Addr::LOCALHOST.into(), addr.ip()]);
        // A single resolved address would fail; both addresses must reach
        // the physical dialer with the same socket options.
        ctx.resolved_addr = Some(Ipv6Addr::LOCALHOST.into());
        let registry = TransportRegistry::new();
        let (client, accepted) = tokio::join!(registry.dial(ctx), listener.accept());
        assert!(matches!(
            client.unwrap().peer_addr().unwrap(),
            Some(StreamAddr::Ip(peer)) if peer == addr
        ));
        assert!(accepted.is_ok());
    })
    .await
    .unwrap();
}

struct PendingProxy;

#[xrustcore_core::async_trait]
impl xrustcore_transport::DialerProxy for PendingProxy {
    async fn dial_proxy(
        &self,
        _: &str,
        _: Destination,
        _: CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        panic!("UDP dial used TCP hook")
    }

    async fn dial_proxy_udp(
        &self,
        tag: &str,
        target: Destination,
        _: CancellationToken,
    ) -> Result<Box<dyn xrustcore_transport::ProxyDatagram>, TransportError> {
        assert_eq!(tag, "override");
        assert_eq!(target.to_string(), "udp:[::1]:443");
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn udp_redirect_requires_hook_and_obeys_deadline_and_cancel() {
    use xrustcore_transport::raw::dial_udp;
    let mut ctx = DialContext::new(
        "udp:proxy.test:443".parse().unwrap(),
        Arc::new(MemoryStreamConfig {
            sockopt: Some(SocketConfig {
                dialer_proxy: "configured".into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        CancellationToken::new(),
    );
    assert!(
        matches!(dial_udp(ctx.clone()).await, Err(TransportError::UnsupportedDialerProxy(tag)) if tag == "configured")
    );
    ctx.dialer_proxy = Some("override".into());
    ctx.proxy_dialer = Some(Arc::new(PendingProxy));
    ctx.resolved_addr = Some(Ipv6Addr::LOCALHOST.into());
    ctx.timeout = TEST_TIMEOUT;
    assert!(matches!(
        dial_udp(ctx.clone()).await,
        Err(TransportError::TimedOut(TEST_TIMEOUT))
    ));
    let cancel = ctx.cancel.clone();
    let task = tokio::spawn(dial_udp(ctx));
    tokio::task::yield_now().await;
    cancel.cancel();
    assert!(matches!(
        task.await.unwrap(),
        Err(TransportError::Cancelled)
    ));
}

fn tcp_addr(addr: &StreamAddr) -> SocketAddr {
    match addr {
        StreamAddr::Ip(addr) => *addr,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected TCP address"),
    }
}

async fn echo_test(mut client: BoxStream, mut server: BoxStream) {
    let mut got = [0; 4];
    client.write_all(b"ping").await.unwrap();
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    server.write_all(b"pong").await.unwrap();
    let (mut reader, mut writer) = client.split();
    reader.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"pong");
    writer.shutdown().await.unwrap();
    assert_eq!(server.read(&mut got).await.unwrap(), 0);
}

async fn bind_tcp(cancel: CancellationToken) -> Box<dyn Listener> {
    TransportRegistry::new()
        .listen(ListenContext::new(
            "127.0.0.1:0".parse().unwrap(),
            Arc::default(),
            cancel,
        ))
        .await
        .unwrap()
}

#[tokio::test]
async fn tcp_echo_with_literal_domain_and_preresolved_domain() {
    timeout(TEST_TIMEOUT, async {
        let registry = TransportRegistry::new();
        let mut listener = bind_tcp(CancellationToken::new()).await;
        let bound = tcp_addr(listener.local_addr());
        for (address, resolved_addr) in [
            (Address::Ipv4(Ipv4Addr::LOCALHOST), None),
            (Address::Domain("localhost".into()), None),
            (
                Address::Domain("transport-test.invalid".into()),
                Some(bound.ip()),
            ),
        ] {
            let destination =
                Destination::new(Network::Tcp, address, Port::new(bound.port())).unwrap();
            let mut ctx = DialContext::new(destination, Arc::default(), CancellationToken::new());
            ctx.resolved_addr = resolved_addr;
            let client = registry.dial(ctx).await.unwrap();
            let server = listener.accept().await.unwrap();
            let source = tcp_addr(&client.local_addr().unwrap().unwrap());
            assert_eq!(tcp_addr(&client.peer_addr().unwrap().unwrap()), bound);
            assert_eq!(tcp_addr(&server.peer_addr().unwrap().unwrap()), source);
            assert_eq!(tcp_addr(&server.local_addr().unwrap().unwrap()), bound);
            echo_test(client, server).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_ipv6_echo_with_v6only() {
    if let Err(error) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
        eprintln!("skipping IPv6 loopback test: {error}");
        return;
    }
    timeout(TEST_TIMEOUT, async {
        let registry = TransportRegistry::new();
        let config = Arc::new(MemoryStreamConfig {
            sockopt: Some(SocketConfig {
                v6only: true,
                ..Default::default()
            }),
            ..Default::default()
        });
        let mut listener = registry
            .listen(ListenContext::new(
                "[::1]:0".parse().unwrap(),
                config,
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let addr = tcp_addr(listener.local_addr());
        let client = registry
            .dial(DialContext::new(
                addr.to_string().parse().unwrap(),
                Arc::default(),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        echo_test(client, listener.accept().await.unwrap()).await;
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_echo_and_caller_owned_socket_path() {
    timeout(TEST_TIMEOUT, async {
        let registry = TransportRegistry::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raw.sock");
        let addr = format!("unix:{}", path.display()).parse::<Destination>().unwrap();
        let cancel = CancellationToken::new();
        let mut listener = registry.listen(ListenContext::new(
            addr.clone(), Arc::default(), cancel.clone(),
        )).await.unwrap();
        assert!(matches!(listener.local_addr(), StreamAddr::Unix(addr) if addr.as_pathname() == Some(path.as_path())));
        assert!(matches!(
            registry.listen(ListenContext::new(addr.clone(), Arc::default(), CancellationToken::new())).await,
            Err(TransportError::Io(error)) if error.kind() == std::io::ErrorKind::AddrInUse
        ));
        let client = registry.dial(DialContext::new(addr, Arc::default(), CancellationToken::new())).await.unwrap();
        let server = listener.accept().await.unwrap();
        assert!(matches!(client.peer_addr().unwrap(), Some(StreamAddr::Unix(addr)) if addr.as_pathname() == Some(path.as_path())));
        assert!(matches!(server.peer_addr().unwrap(), Some(StreamAddr::Unix(addr)) if addr.is_unnamed()));

        cancel.cancel();
        assert!(matches!(listener.accept().await, Err(TransportError::Cancelled)));
        drop(listener);
        assert!(path.exists());
        echo_test(client, server).await;
        std::fs::remove_file(path).unwrap();
    })
    .await
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn unix_abstract_socket_addresses() {
    timeout(TEST_TIMEOUT, async {
        let dir = tempfile::tempdir().unwrap();
        let name = format!("xrustcore-{}", dir.path().file_name().unwrap().to_string_lossy());
        let addr: Destination = format!("unix:@{name}").parse().unwrap();
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(ListenContext::new(
            addr.clone(), Arc::default(), CancellationToken::new(),
        )).await.unwrap();
        assert!(matches!(listener.local_addr(), StreamAddr::Unix(addr) if addr.as_abstract_name() == Some(name.as_bytes())));
        let client = registry.dial(DialContext::new(addr, Arc::default(), CancellationToken::new())).await.unwrap();
        echo_test(client, listener.accept().await.unwrap()).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dial_deadline_and_session_cancellation() {
    let listener = bind_tcp(CancellationToken::new()).await;
    let endpoint: Destination = tcp_addr(listener.local_addr()).to_string().parse().unwrap();
    let registry = TransportRegistry::new();
    let session = SessionCtx::new(Default::default());
    let mut ctx = DialContext::new(endpoint, Arc::default(), session.child_token());
    ctx.timeout = Duration::ZERO;
    assert!(matches!(
        registry.dial(ctx.clone()).await,
        Err(TransportError::TimedOut(Duration::ZERO))
    ));
    session.cancel();
    assert!(matches!(
        registry.dial(ctx).await,
        Err(TransportError::Cancelled)
    ));
}

#[tokio::test]
async fn cancels_in_progress_dial() {
    let listener = bind_tcp(CancellationToken::new()).await;
    let endpoint = tcp_addr(listener.local_addr()).to_string().parse().unwrap();
    let registry = TransportRegistry::new();
    let cancel = CancellationToken::new();
    let mut dial =
        std::pin::pin!(registry.dial(DialContext::new(endpoint, Arc::default(), cancel.clone())));
    poll_fn(|cx| {
        assert!(dial.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    cancel.cancel();
    assert!(matches!(dial.await, Err(TransportError::Cancelled)));
}

#[tokio::test]
async fn drops_pending_accept_and_then_cancels_listener() {
    timeout(TEST_TIMEOUT, async {
        let cancel = CancellationToken::new();
        let mut listener = bind_tcp(cancel.clone()).await;
        let bound = tcp_addr(listener.local_addr());
        assert!(timeout(Duration::ZERO, listener.accept()).await.is_err());
        let mut accept = std::pin::pin!(listener.accept());
        poll_fn(|cx| {
            assert!(accept.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        cancel.cancel();
        assert!(matches!(accept.await, Err(TransportError::Cancelled)));
        TcpListener::bind(bound).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn idle_listener_closes_on_cancellation_or_drop() {
    let cancel = CancellationToken::new();
    let listener = bind_tcp(cancel.clone()).await;
    let bound = tcp_addr(listener.local_addr());
    cancel.cancel();
    // Keep ownership of the listener while the runtime closes the idle socket.
    timeout(TEST_TIMEOUT, async {
        loop {
            match TcpListener::bind(bound).await {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::task::yield_now().await
                }
                Err(error) => panic!("rebind: {error}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(tcp_addr(listener.local_addr()), bound);

    let listener = bind_tcp(CancellationToken::new()).await;
    let bound = tcp_addr(listener.local_addr());
    drop(listener);
    TcpListener::bind(bound).await.unwrap();
}

#[tokio::test]
async fn registry_lookup_duplicate_and_unimplemented_protocols() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TransportRegistry>();
    let registry = TransportRegistry::new();
    let raw = registry.get("raw").unwrap();
    assert!(Arc::ptr_eq(&raw, &registry.get("tcp").unwrap()));
    assert!(matches!(
        registry.register("", raw),
        Err(TransportError::DuplicateTransport(_))
    ));
    assert!(Arc::ptr_eq(
        &registry.get("ws").unwrap(),
        &registry.get("websocket").unwrap()
    ));
    assert!(Arc::ptr_eq(
        &registry.get("xhttp").unwrap(),
        &registry.get("splithttp").unwrap()
    ));
    assert!(Arc::ptr_eq(
        &registry.get("kcp").unwrap(),
        &registry.get("mkcp").unwrap()
    ));
    for name in [
        "ws",
        "websocket",
        "httpupgrade",
        "grpc",
        "xhttp",
        "splithttp",
        "kcp",
        "mkcp",
        "hysteria",
        "chimera",
    ] {
        assert!(registry.get(name).is_some());
        assert!(matches!(
            registry.register(name, Arc::new(RawTransport)),
            Err(TransportError::DuplicateTransport(_))
        ));
    }
    let endpoint: Destination = "127.0.0.1:0".parse().unwrap();
    for (name, canonical) in [("gun", "gun"), ("masque", "masque")] {
        assert!(registry.get(name).is_none());
        let config = Arc::new(MemoryStreamConfig {
            protocol_name: name.into(),
            ..Default::default()
        });
        assert!(matches!(
            registry.dial(DialContext::new(endpoint.clone(), config.clone(), CancellationToken::new())).await,
            Err(TransportError::UnsupportedTransport(name)) if name == canonical
        ));
        assert!(matches!(
            registry.listen(ListenContext::new(endpoint.clone(), config, CancellationToken::new())).await,
            Err(TransportError::UnsupportedTransport(name)) if name == canonical
        ));
    }
    registry.register("custom", Arc::new(RawTransport)).unwrap();
    assert!(registry.get("custom").is_some());
    assert!(matches!(
        registry.register("custom", Arc::new(RawTransport)),
        Err(TransportError::DuplicateTransport(_))
    ));
}

#[tokio::test]
async fn raw_validates_socket_options_and_rejects_unapplied_settings() {
    let registry = TransportRegistry::new();
    let endpoint: Destination = "127.0.0.1:0".parse().unwrap();
    for ty in [SecurityType::Tls, SecurityType::Reality] {
        let config = Arc::new(MemoryStreamConfig {
            security_type: ty,
            ..Default::default()
        });
        assert!(matches!(
            registry.dial(DialContext::new(endpoint.clone(), config.clone(), CancellationToken::new())).await,
            Err(TransportError::UnsupportedSecurity(security)) if security == ty
        ));
        assert!(matches!(
            registry.listen(ListenContext::new(endpoint.clone(), config, CancellationToken::new())).await,
            Err(TransportError::UnsupportedSecurity(security)) if security == ty
        ));
    }
    for (config, setting) in [(
        MemoryStreamConfig {
            finalmask: FinalMask {
                tcp: vec![TypedMessage::default()],
                ..Default::default()
            },
            ..Default::default()
        },
        "finalmask",
    )] {
        assert!(matches!(
            registry.listen(ListenContext::new(endpoint.clone(), Arc::new(config), CancellationToken::new())).await,
            Err(TransportError::UnsupportedSetting(name)) if name == setting
        ));
    }
    let custom = MemoryStreamConfig {
        sockopt: Some(SocketConfig {
            custom_sockopt: vec![xrustcore_proto::xray::transport::internet::CustomSockopt {
                network: "tcp4".into(),
                opt: "1".into(),
                value: "1".into(),
                r#type: "int".into(),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(
        registry
            .listen(ListenContext::new(
                endpoint.clone(),
                Arc::new(custom.clone()),
                CancellationToken::new()
            ))
            .await
            .is_ok()
    );
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows
    ))]
    {
        let mut custom = custom;
        custom.sockopt.as_mut().unwrap().custom_sockopt[0].value = "not a number".into();
        assert!(matches!(
            registry
                .listen(ListenContext::new(
                    endpoint.clone(),
                    Arc::new(custom),
                    CancellationToken::new()
                ))
                .await,
            Err(TransportError::Socket(
                xrustcore_net::SocketError::InvalidOption {
                    option: "customSockopt",
                    ..
                }
            ))
        ));
    }
    let noop = Arc::new(MemoryStreamConfig {
        transport_settings: Some(TransportSettings::Raw(raw::Config {
            header_settings: Some(TypedMessage::pack(&ConnectionConfig::default())),
            ..Default::default()
        })),
        ..Default::default()
    });
    assert!(
        registry
            .listen(ListenContext::new(endpoint, noop, CancellationToken::new()))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn raw_rejects_proxy_and_invalid_endpoints() {
    let registry = TransportRegistry::new();
    let endpoint: Destination = "127.0.0.1:0".parse().unwrap();
    let config = Arc::new(MemoryStreamConfig {
        sockopt: Some(SocketConfig {
            dialer_proxy: "configured".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut ctx = DialContext::new(endpoint, config, CancellationToken::new());
    assert!(
        matches!(registry.dial(ctx.clone()).await, Err(TransportError::UnsupportedDialerProxy(tag)) if tag == "configured")
    );
    ctx.dialer_proxy = Some("override".into());
    assert!(
        matches!(registry.dial(ctx).await, Err(TransportError::UnsupportedDialerProxy(tag)) if tag == "override")
    );

    let tcp_zero = "127.0.0.1:0".parse().unwrap();
    assert!(matches!(
        registry
            .dial(DialContext::new(
                tcp_zero,
                Arc::default(),
                CancellationToken::new()
            ))
            .await,
        Err(TransportError::Socket(
            xrustcore_net::SocketError::InvalidEndpoint { .. }
        ))
    ));
    let udp = "udp:127.0.0.1:9".parse().unwrap();
    assert!(matches!(
        registry
            .dial(DialContext::new(
                udp,
                Arc::default(),
                CancellationToken::new()
            ))
            .await,
        Err(TransportError::UnsupportedNetwork(Network::Udp))
    ));
    let unix_with_port = Destination {
        port: Port::new(1),
        .."unix:invalid.sock".parse().unwrap()
    };
    let result = registry
        .listen(ListenContext::new(
            unix_with_port,
            Arc::default(),
            CancellationToken::new(),
        ))
        .await;
    #[cfg(unix)]
    assert!(matches!(result, Err(TransportError::InvalidConfig(_))));
    #[cfg(not(unix))]
    assert!(matches!(
        result,
        Err(TransportError::UnsupportedNetwork(Network::Unix))
    ));
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn raw_listener_captures_original_destination_in_tproxy_and_redirect_modes() {
    use xrustcore_proto::xray::transport::internet::socket_config::TProxyMode as ProtoTproxy;

    timeout(TEST_TIMEOUT, async {
        let registry = TransportRegistry::new();
        for (mode, receive_original_dest_address, expected) in [
            (ProtoTproxy::TProxy, true, true),
            (ProtoTproxy::Redirect, true, false),
            (ProtoTproxy::TProxy, false, false),
        ] {
            let config = Arc::new(MemoryStreamConfig {
                sockopt: Some(SocketConfig {
                    tproxy: mode.into(),
                    receive_original_dest_address,
                    ..Default::default()
                }),
                ..Default::default()
            });
            let mut listener = registry
                .listen(ListenContext::new(
                    "127.0.0.1:0".parse().unwrap(),
                    config,
                    CancellationToken::new(),
                ))
                .await
                .unwrap();
            let bound = tcp_addr(listener.local_addr());
            let client = registry
                .dial(DialContext::new(
                    bound.to_string().parse().unwrap(),
                    Arc::default(),
                    CancellationToken::new(),
                ))
                .await
                .unwrap();
            let server = listener.accept().await.unwrap();
            let original = server.original_destination();
            if expected {
                assert_eq!(
                    original,
                    Some(Destination {
                        network: Network::Tcp,
                        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                        port: Port::new(bound.port()),
                    })
                );
            } else {
                assert!(original.is_none());
            }
            echo_test(client, server).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn raw_accept_proxy_protocol_requires_header_and_reports_real_peers() {
    timeout(TEST_TIMEOUT, async {
        let registry = TransportRegistry::new();
        let raw_config = || {
            Arc::new(MemoryStreamConfig {
                transport_settings: Some(TransportSettings::Raw(raw::Config {
                    accept_proxy_protocol: true,
                    ..Default::default()
                })),
                ..Default::default()
            })
        };
        let sockopt_config = || {
            Arc::new(MemoryStreamConfig {
                sockopt: Some(SocketConfig {
                    accept_proxy_protocol: true,
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        for config in [raw_config(), sockopt_config()] {
            let mut listener = registry
                .listen(ListenContext::new(
                    "127.0.0.1:0".parse().unwrap(),
                    config,
                    CancellationToken::new(),
                ))
                .await
                .unwrap();
            let bound = tcp_addr(listener.local_addr());

            // Missing header must reject the connection.
            let mut bad = tokio::net::TcpStream::connect(bound).await.unwrap();
            bad.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            let error = match listener.accept().await {
                Ok(_) => panic!("connection without PROXY header must be rejected"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("malformed PROXY header"),
                "{error}"
            );
            drop(bad);

            let mut client = registry
                .dial(DialContext::new(
                    bound.to_string().parse().unwrap(),
                    Arc::default(),
                    CancellationToken::new(),
                ))
                .await
                .unwrap();
            client
                .write_all(b"PROXY TCP4 192.0.2.1 198.51.100.2 12345 443\r\nhello")
                .await
                .unwrap();
            let mut server = listener.accept().await.unwrap();
            assert_eq!(
                tcp_addr(&server.peer_addr().unwrap().unwrap()),
                "192.0.2.1:12345".parse::<SocketAddr>().unwrap()
            );
            assert_eq!(
                tcp_addr(&server.local_addr().unwrap().unwrap()),
                "198.51.100.2:443".parse::<SocketAddr>().unwrap()
            );
            let mut bytes = [0; 5];
            server.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"hello");
            server.write_all(b"world").await.unwrap();
            let mut reply = [0; 5];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"world");
        }
    })
    .await
    .unwrap();
}
