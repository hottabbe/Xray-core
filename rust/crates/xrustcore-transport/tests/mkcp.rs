use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use rcgen::generate_simple_self_signed;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    task::JoinSet,
    time::{advance, timeout},
};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{
        TransportConfig,
        finalmask::mkcp::{aes128gcm, header, original},
        kcp::Config,
        tls,
    },
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamConfig, TransportError, TransportRegistry, TransportSettings, tls::TlsVersion,
};

const LIMIT: Duration = Duration::from_secs(15);

fn settings() -> Config {
    Config {
        mtu: 1200,
        tti: 10,
        uplink_capacity: 5,
        downlink_capacity: 20,
        cwnd_multiplier: 1,
        max_sending_window: 128 * 1024,
    }
}

fn config(c: Config) -> MemoryStreamConfig {
    let settings = TypedMessage::pack(&c);
    assert_eq!(settings.r#type, "xray.transport.internet.kcp.Config");
    let memory = MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "kcp".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "mkcp".into(),
            settings: Some(settings),
        }],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(memory.protocol_name, "mkcp");
    memory
}

fn plain() -> MemoryStreamConfig {
    config(settings())
}

fn password(password: &str) -> TypedMessage {
    TypedMessage::pack(&aes128gcm::Config {
        password: password.into(),
    })
}

fn header(id: i32) -> TypedMessage {
    TypedMessage::pack(&header::Config {
        id,
        domain: "loop.test".into(),
    })
}

fn bind(memory: MemoryStreamConfig) -> ListenContext {
    ListenContext::new(
        "udp:127.0.0.1:0".parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    )
}

fn dial(addr: SocketAddr, memory: MemoryStreamConfig) -> DialContext {
    DialContext::new(
        addr.to_string().parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    )
}

fn ip(addr: &StreamAddr) -> SocketAddr {
    match addr {
        StreamAddr::Ip(ip) => *ip,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected UDP socket address"),
    }
}

async fn listen(config: MemoryStreamConfig) -> Box<dyn Listener> {
    TransportRegistry::new().listen(bind(config)).await.unwrap()
}

async fn echo(client: BoxStream, server: BoxStream, len: usize) {
    let data: Vec<u8> = (0..=255).cycle().take(len).collect();
    let (mut cr, mut cw) = client.split();
    let (mut sr, mut sw) = server.split();
    let mut result = Vec::new();
    let (_, _, read) = tokio::join!(
        async {
            cw.write_all(&data).await.unwrap();
            cw.flush().await.unwrap();
            cw.shutdown().await.unwrap();
            assert!(cw.write_u8(0).await.is_err());
        },
        async {
            assert_eq!(tokio::io::copy(&mut sr, &mut sw).await.unwrap(), len as u64);
            sw.write_all(b"tail").await.unwrap();
            sw.shutdown().await.unwrap();
        },
        cr.read_to_end(&mut result)
    );
    read.unwrap();
    assert_eq!(result.len(), len + 4);
    assert_eq!(result.split_at(len), (&data[..], &b"tail"[..]));
}

#[tokio::test]
async fn default_settings_server_first_large_echo_shutdown_and_reconnect() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let default = MemoryStreamConfig {
            protocol_name: "kcp".into(),
            ..Default::default()
        };
        default.validate_kcp_settings().unwrap();
        let mut listener = listen(default.clone()).await;
        let addr = ip(listener.local_addr());
        for size in [1_100_103, 1] {
            let mut ctx = dial(addr, default.clone());
            ctx.destination = format!("udp:loop.test:{}", addr.port()).parse().unwrap();
            ctx.resolved_addr = Some(addr.ip());
            let mut client = registry.dial(ctx).await.unwrap();
            let mut server = listener.accept().await.unwrap();
            assert_eq!(ip(&client.peer_addr().unwrap().unwrap()), addr);
            assert_eq!(ip(&server.local_addr().unwrap().unwrap()), addr);
            assert_eq!(
                ip(&server.peer_addr().unwrap().unwrap()),
                ip(&client.local_addr().unwrap().unwrap())
            );
            server.write_all(b"first").await.unwrap();
            let mut greeting = [0; 5];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"first");
            echo(client, server, size).await;
        }
        listener.close().await;
        UdpSocket::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_clients_and_reuse_of_conversation_on_distinct_peers() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let mut listener = listen(plain()).await;
        let addr = ip(listener.local_addr());
        let mut tasks = JoinSet::new();
        for id in 0..8 {
            let mut client = registry.dial(dial(addr, plain())).await.unwrap();
            tasks.spawn(async move {
                let data = vec![id; 16_387];
                client.write_all(&data).await.unwrap();
                client.shutdown().await.unwrap();
                let mut echo = Vec::new();
                client.read_to_end(&mut echo).await.unwrap();
                assert_eq!(data, echo);
            });
        }
        for _ in 0..8 {
            let mut server = listener.accept().await.unwrap();
            tasks.spawn(async move {
                let mut data = Vec::new();
                server.read_to_end(&mut data).await.unwrap();
                server.write_all(&data).await.unwrap();
                server.shutdown().await.unwrap();
            });
        }
        while let Some(task) = tasks.join_next().await {
            task.unwrap();
        }
        // A shared 16-bit conversation number is legal across source ports,
        // and a single source port may host multiple conversations.
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut streams = Vec::new();
        for (src, conv, value) in [(&a, 7, b'a'), (&b, 7, b'b'), (&a, 8, b'c')] {
            src.send_to(
                &[
                    0, conv, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, value,
                ],
                addr,
            )
            .await
            .unwrap();
            let mut server = listener.accept().await.unwrap();
            assert_eq!(
                ip(&server.peer_addr().unwrap().unwrap()),
                src.local_addr().unwrap()
            );
            assert_eq!(server.read_u8().await.unwrap(), value);
            streams.push(server);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn lost_data_ack_and_fin_reordered_and_duplicate_datagrams() {
    timeout(LIMIT, async {
        let mut listener = listen(plain()).await;
        let server = ip(listener.local_addr());
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = TransportRegistry::new()
            .dial(dial(proxy.local_addr().unwrap(), plain()))
            .await
            .unwrap();
        let source = ip(&client.local_addr().unwrap().unwrap());
        let mut dropped_data = false;
        let mut dropped_ack = false;
        let mut dropped_fin = false;
        let mut swapped = false;
        let forward = async {
            let mut held = Vec::new();
            let mut buf = [0; 1500];
            loop {
                let (n, src) = proxy.recv_from(&mut buf).await.unwrap();
                let dst = if src == source { server } else { source };
                let packet = &buf[..n];
                assert!(n <= settings().mtu as usize);
                match packet[2] {
                    0 if src == server && n > 17 && !dropped_ack => {
                        dropped_ack = true;
                        continue;
                    }
                    1 if src == source => {
                        let number = u32::from_be_bytes(packet[8..12].try_into().unwrap());
                        match number {
                            1 if !dropped_data => {
                                dropped_data = true;
                                continue;
                            }
                            2 if !swapped => {
                                held = packet.to_vec();
                                continue;
                            }
                            3 if !held.is_empty() => {
                                proxy.send_to(packet, dst).await.unwrap();
                                proxy.send_to(&held, dst).await.unwrap();
                                held.clear();
                                swapped = true;
                                // Send a second copy of number 3 below.
                            }
                            _ => {}
                        }
                    }
                    2 if src == source && !dropped_fin => {
                        dropped_fin = true;
                        continue;
                    }
                    _ => {}
                }
                proxy.send_to(packet, dst).await.unwrap();
            }
        };
        tokio::select! {
            () = forward => unreachable!(),
            () = async { echo(client, listener.accept().await.unwrap(), 265_551).await } => {}
        }
        assert!(dropped_data && dropped_ack && dropped_fin && swapped);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_header_chain_aes_and_original() {
    timeout(LIMIT, async {
        for id in 0..=5 {
            let mut cfg = plain();
            let inner = if id % 2 == 0 {
                password("test")
            } else {
                TypedMessage::pack(&original::Config {})
            };
            cfg.finalmask.udp = vec![inner, header(id)];
            let mut listener = listen(cfg.clone()).await;
            let client = TransportRegistry::new()
                .dial(dial(ip(listener.local_addr()), cfg))
                .await
                .unwrap();
            echo(client, listener.accept().await.unwrap(), 4901).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mkcp_over_xdns() {
    use xrustcore_transport::finalmask::{XdnsConfig, XdnsDomain, XdnsResolver};
    timeout(LIMIT, async {
        let mut cfg = plain();
        let mut dns = XdnsConfig {
            domains: vec![XdnsDomain {
                name: "loop.test".into(),
                len_limit: 255,
                label_limit: 63,
                edns0: 4096,
                ..Default::default()
            }],
            extra_poll: 1,
            ..Default::default()
        };
        cfg.finalmask.udp = vec![password("test"), TypedMessage::pack(&dns)];
        let mut listener = listen(cfg.clone()).await;
        let addr = ip(listener.local_addr());
        dns.resolvers.push(XdnsResolver {
            r#type: "udp".into(),
            addr: addr.to_string(),
            ..Default::default()
        });
        cfg.finalmask.udp[1] = TypedMessage::pack(&dns);
        let client = TransportRegistry::new()
            .dial(dial(addr, cfg))
            .await
            .unwrap();
        let server = listener.accept().await.unwrap();
        echo(client, server, 8193).await;
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mixed_finalmask_chain_around_arq() {
    use xrustcore_proto::xray::transport::internet::finalmask::{noise, salamander, sudoku};
    timeout(LIMIT, async {
        let mut cfg = plain();
        cfg.finalmask.udp = vec![
            password("test"),
            TypedMessage::pack(&noise::Config {
                items: vec![noise::Item {
                    packet: b"skip".to_vec(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            TypedMessage::pack(&salamander::Config {
                password: "test".into(),
            }),
            header(5),
            TypedMessage::pack(&sudoku::Config {
                password: "test".into(),
                ..Default::default()
            }),
        ];
        let mut listener = listen(cfg.clone()).await;
        let client = TransportRegistry::new()
            .dial(dial(ip(listener.local_addr()), cfg))
            .await
            .unwrap();
        echo(client, listener.accept().await.unwrap(), 65553).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn minimum_mtu_single_send_slot_and_zero_rates() {
    timeout(LIMIT, async {
        let cfg = config(Config {
            mtu: 21,
            tti: 10,
            uplink_capacity: 0,
            downlink_capacity: 0,
            cwnd_multiplier: 2,
            max_sending_window: 21,
        });
        let mut listener = listen(cfg.clone()).await;
        let client = TransportRegistry::new()
            .dial(dial(ip(listener.local_addr()), cfg))
            .await
            .unwrap();
        echo(client, listener.accept().await.unwrap(), 47).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipv6_if_available() {
    if UdpSocket::bind("[::1]:0").await.is_err() {
        return;
    }
    timeout(LIMIT, async {
        let mut ctx = bind(plain());
        ctx.bind = "[::1]:0".parse().unwrap();
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(ctx).await.unwrap();
        let addr = ip(listener.local_addr());
        assert!(addr.is_ipv6());
        let client = registry.dial(dial(addr, plain())).await.unwrap();
        echo(client, listener.accept().await.unwrap(), 4101).await;
    })
    .await
    .unwrap();
}

fn secured(tls: tls::Config) -> MemoryStreamConfig {
    let mut cfg = plain();
    cfg.finalmask.udp = vec![password("test"), header(1)];
    cfg.security_type = SecurityType::Tls;
    cfg.security_settings = Some(TypedMessage::pack(&tls));
    cfg
}

#[tokio::test]
async fn tls_over_masked_stream_and_failed_handshake_isolated() {
    timeout(LIMIT, async {
        let pair = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        let mut listener = listen(secured(tls::Config {
            certificate: vec![tls::Certificate {
                certificate: pair.cert.pem().into_bytes(),
                key: pair.signing_key.serialize_pem().into_bytes(),
                ..Default::default()
            }],
            ..Default::default()
        }))
        .await;
        let registry = TransportRegistry::new();
        let addr = ip(listener.local_addr());
        let mut tls = tls::Config {
            server_name: "loop.test".into(),
            disable_system_root: true,
            max_version: "1.2".into(),
            ..Default::default()
        };
        assert!(matches!(
            registry.dial(dial(addr, secured(tls.clone()))).await,
            Err(TransportError::TlsHandshake(_))
        ));
        assert!(listener.accept().await.is_err());
        tls.certificate.push(tls::Certificate {
            certificate: pair.cert.der().to_vec(),
            usage: tls::certificate::Usage::AuthorityVerify.into(),
            ..Default::default()
        });
        let client = registry.dial(dial(addr, secured(tls))).await.unwrap();
        let server = listener.accept().await.unwrap();
        assert_eq!(client.tls_info().unwrap().version, TlsVersion::Tls12);
        assert_eq!(server.tls_info().unwrap().server_name, Some("loop.test"));
        echo(client, server, 65_551).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flush_waits_for_receiver_window_and_drop_drains_queued_bytes() {
    timeout(LIMIT, async {
        let mut listener = listen(config(Config {
            downlink_capacity: 0,
            ..settings()
        }))
        .await;
        let registry = TransportRegistry::new();
        let mut client = registry
            .dial(dial(ip(listener.local_addr()), plain()))
            .await
            .unwrap();
        let local = ip(&client.local_addr().unwrap().unwrap());
        let mut server = listener.accept().await.unwrap();
        let data = vec![3; 40_000];
        client.write_all(&data).await.unwrap();
        // The peer can ACK only eight segments until its application reads.
        assert!(
            timeout(Duration::from_millis(100), client.flush())
                .await
                .is_err()
        );
        drop(client);
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, data);
        UdpSocket::bind(local).await.unwrap();
        assert!(server.write_u8(0).await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_budgets_include_handshake_with_an_unresponsive_peer() {
    let registry = TransportRegistry::new();
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut ctx = dial(
        sink.local_addr().unwrap(),
        secured(tls::Config {
            server_name: "loop.test".into(),
            ..Default::default()
        }),
    );
    ctx.timeout = Duration::from_millis(100);
    assert!(matches!(
        registry.dial(ctx).await,
        Err(TransportError::TimedOut(_))
    ));

    let pair = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
    let mut ctx = bind(secured(tls::Config {
        certificate: vec![tls::Certificate {
            certificate: pair.cert.pem().into_bytes(),
            key: pair.signing_key.serialize_pem().into_bytes(),
            ..Default::default()
        }],
        ..Default::default()
    }));
    ctx.handshake_timeout = Duration::from_millis(100);
    let mut listener = registry.listen(ctx).await.unwrap();
    let mut client = plain();
    client.finalmask.udp = vec![password("test"), header(1)];
    let _silent = registry
        .dial(dial(ip(listener.local_addr()), client))
        .await
        .unwrap();
    assert!(matches!(
        timeout(LIMIT, listener.accept()).await.unwrap(),
        Err(TransportError::TimedOut(_))
    ));
}

#[tokio::test]
async fn malformed_and_unknown_conversations_do_not_open_sessions() {
    let registry = TransportRegistry::new();
    let mut listener = listen(plain()).await;
    let addr = ip(listener.local_addr());
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ping = [0, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100];
    for len in 0..ping.len() {
        sock.send_to(&ping[..len], addr).await.unwrap();
    }
    for cmd in [0, 1, 2, 4, 255] {
        let mut packet = ping.to_vec();
        packet[2] = cmd;
        if cmd == 0 {
            packet.push(0)
        }
        sock.send_to(&packet, addr).await.unwrap();
    }
    for extra in [
        vec![1],
        vec![0; 9000],
        vec![0, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100],
    ] {
        sock.send_to(&[&ping[..], &extra].concat(), addr)
            .await
            .unwrap();
    }
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    let client = registry.dial(dial(addr, plain())).await.unwrap();
    let server = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
    assert_eq!(
        ip(&server.peer_addr().unwrap().unwrap()),
        ip(&client.local_addr().unwrap().unwrap())
    );
}

#[tokio::test]
async fn wrong_password_and_truncated_tag_are_discarded() {
    let mut cfg = plain();
    cfg.finalmask.udp = vec![password("one")];
    let mut listener = listen(cfg.clone()).await;
    let addr = ip(listener.local_addr());
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for size in 0..45 {
        sock.send_to(&vec![0; size], addr).await.unwrap();
    }
    let mut wrong = cfg.clone();
    wrong.finalmask.udp = vec![password("two")];
    let registry = TransportRegistry::new();
    let mut client = registry.dial(dial(addr, wrong)).await.unwrap();
    client.write_all(b"bad").await.unwrap();
    assert!(
        timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err()
    );
    let client = registry.dial(dial(addr, cfg)).await.unwrap();
    timeout(LIMIT, async {
        echo(client, listener.accept().await.unwrap(), 555).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn configured_mtu_above_go_buffer_still_carries_large_streams() {
    timeout(LIMIT, async {
        let client = config(Config {
            mtu: 9000,
            ..settings()
        });
        client.validate_kcp_settings().unwrap();
        let mut listener = listen(config(Config {
            mtu: 8192,
            ..settings()
        }))
        .await;
        let stream = TransportRegistry::new()
            .dial(dial(ip(listener.local_addr()), client))
            .await
            .unwrap();
        echo(stream, listener.accept().await.unwrap(), 64 * 1024).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_settings_rejected_before_io() {
    let registry = TransportRegistry::new();
    let mut cases = vec![
        config(Config {
            mtu: 20,
            ..settings()
        }),
        config(Config {
            mtu: u32::MAX,
            ..settings()
        }),
        config(Config {
            tti: 9,
            ..settings()
        }),
        config(Config {
            tti: 1001,
            ..settings()
        }),
        config(Config {
            cwnd_multiplier: 0,
            ..settings()
        }),
        config(Config {
            max_sending_window: 1199,
            ..settings()
        }),
        config(Config::default()),
    ];
    for msg in [
        header(1),
        TypedMessage {
            value: vec![0xff],
            ..TypedMessage::pack(&settings())
        },
    ] {
        cases.push(MemoryStreamConfig {
            transport_settings: Some(TransportSettings::Typed(msg)),
            ..plain()
        });
    }
    for mask in [
        header(-1),
        header(6),
        TypedMessage::pack(&settings()),
        TypedMessage::pack(&header::Config {
            id: 0,
            domain: "x".repeat(64),
        }),
    ] {
        let mut cfg = plain();
        cfg.finalmask.udp.push(mask);
        cases.push(cfg);
    }
    let mut too_big = config(Config {
        mtu: 4096,
        ..settings()
    });
    too_big.finalmask.udp.push(password("test"));
    cases.push(too_big);
    for cfg in cases {
        assert!(cfg.validate_kcp_settings().is_err());
        assert!(registry.listen(bind(cfg.clone())).await.is_err());
        assert!(
            registry
                .dial(dial("127.0.0.1:1".parse().unwrap(), cfg))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn cancellation_closes_streams_and_releases_port_without_accept() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let ctx = bind(plain());
        let mut listener = registry.listen(ctx.clone()).await.unwrap();
        let addr = ip(listener.local_addr());
        let mut d = dial(addr, plain());
        d.timeout = Duration::ZERO;
        assert!(matches!(
            registry.dial(d.clone()).await,
            Err(TransportError::TimedOut(_))
        ));
        d.cancel.cancel();
        assert!(matches!(
            registry.dial(d).await,
            Err(TransportError::Cancelled)
        ));
        let d = dial(addr, plain());
        let mut client = registry.dial(d.clone()).await.unwrap();
        let mut server = listener.accept().await.unwrap();
        ctx.cancel.cancel();
        assert!(server.read_u8().await.is_err());
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::Cancelled)
        ));
        assert!(matches!(
            registry.listen(ctx).await,
            Err(TransportError::Cancelled)
        ));
        UdpSocket::bind(addr).await.unwrap();
        d.cancel.cancel();
        assert!(client.read_u8().await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn silent_peer_times_out_despite_unrelated_conversation() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut stream = TransportRegistry::new()
        .dial(dial(sink.local_addr().unwrap(), plain()))
        .await
        .unwrap();
    let mut buf = [0; 64];
    let (n, src) = sink.recv_from(&mut buf).await.unwrap();
    assert_eq!(n, 16);
    assert_eq!(buf[2], 3);
    advance(Duration::from_secs(20)).await;
    buf[0] ^= 1;
    sink.send_to(&buf[..n], src).await.unwrap();
    tokio::task::yield_now().await;
    advance(Duration::from_secs(11)).await;
    let error = timeout(Duration::from_secs(1), stream.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
