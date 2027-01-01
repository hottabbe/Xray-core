use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xrustcore_geodata::{GeoIp, GeoIpList};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        common::geodata::{Cidr, CidrRule, GeoIpRule, IpRule, ip_rule},
        transport::internet::finalmask::{
            filter, fragment,
            header::custom::{
                Expr, ExprArg, TcpConfig, TcpItem, TcpSequence, UdpConfig, UdpItem,
                UdpStandaloneConfig, expr_arg::Value,
            },
            mkcp::header,
            noise, proxyprotocol, salamander, sudoku, udphop, xmc,
        },
    },
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    DialContext, FinalMask, ListenContext, MemoryStreamConfig, StreamAddr, StreamConfig,
    TransportError, TransportRegistry, raw,
};
use xrustcore_util::PlatformEnv;

const LIMIT: Duration = Duration::from_secs(5);

fn memory(udp: bool, masks: Vec<TypedMessage>) -> Arc<MemoryStreamConfig> {
    let mut cfg = StreamConfig::default();
    if udp {
        cfg.udpmasks = masks;
    } else {
        cfg.tcpmasks = masks;
    }
    Arc::new(cfg.try_into().unwrap())
}

fn listen(udp: bool, masks: Vec<TypedMessage>) -> ListenContext {
    ListenContext::new(
        if udp {
            "udp:127.0.0.1:0"
        } else {
            "127.0.0.1:0"
        }
        .parse()
        .unwrap(),
        memory(udp, masks),
        CancellationToken::new(),
    )
}

fn dial(udp: bool, addr: SocketAddr, masks: Vec<TypedMessage>) -> DialContext {
    let address = if udp {
        format!("udp:{addr}")
    } else {
        addr.to_string()
    };
    DialContext::new(
        address.parse().unwrap(),
        memory(udp, masks),
        CancellationToken::new(),
    )
}

fn ip(addr: &StreamAddr) -> SocketAddr {
    match addr {
        StreamAddr::Ip(a) => *a,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected IP socket"),
    }
}

fn proxy(version: u32) -> TypedMessage {
    TypedMessage::pack(&proxyprotocol::Config { version })
}

fn fragment() -> TypedMessage {
    TypedMessage::pack(&fragment::Config {
        lengths_min: vec![1, 3],
        lengths_max: vec![1, 3],
        delays_min: vec![0],
        delays_max: vec![0],
        max_split_min: 4,
        max_split_max: 4,
        ..Default::default()
    })
}

fn filter(allow: bool, octets: [u8; 4], prefix: u32) -> TypedMessage {
    let rule = IpRule {
        value: Some(ip_rule::Value::Custom(CidrRule {
            cidr: Some(Cidr {
                ip: octets.to_vec(),
                prefix,
            }),
            reverse_match: false,
        })),
    };
    let mut cfg = filter::Config::default();
    if allow {
        cfg.allowed_source_ips.push(rule);
    } else {
        cfg.blocked_source_ips.push(rule);
    }
    TypedMessage::pack(&cfg)
}

fn custom() -> TypedMessage {
    let fixed = |bytes: &[u8]| TcpItem {
        packet: bytes.to_vec(),
        ..Default::default()
    };
    TypedMessage::pack(&TcpConfig {
        clients: vec![
            TcpSequence {
                sequence: vec![
                    fixed(b"HELLO"),
                    TcpItem {
                        rand: 3,
                        rand_min: 1,
                        rand_max: 255,
                        save: "id".into(),
                        ..Default::default()
                    },
                ],
            },
            TcpSequence {
                sequence: vec![fixed(b"done")],
            },
        ],
        servers: vec![TcpSequence {
            sequence: vec![
                fixed(b"OK"),
                TcpItem {
                    var: "id".into(),
                    ..Default::default()
                },
            ],
        }],
        errors: vec![TcpSequence {
            sequence: vec![fixed(b"bad")],
        }],
    })
}

fn expression(op: &str, args: impl IntoIterator<Item = Value>) -> Expr {
    Expr {
        op: op.into(),
        args: args
            .into_iter()
            .map(|value| ExprArg { value: Some(value) })
            .collect(),
    }
}

fn pack_metadata(op: &str, name: &str) -> Expr {
    expression(op, [Value::Metadata(name.into())])
}

#[tokio::test]
async fn tcp_custom_metadata_uses_each_endpoints_view_and_preserves_captures() {
    let message = |request_port, request_ip, response_port| {
        TypedMessage::pack(&TcpConfig {
            clients: vec![TcpSequence {
                sequence: vec![TcpItem {
                    expr: Some(expression(
                        "concat",
                        [
                            Value::Expr(pack_metadata("be16", request_port)),
                            Value::Expr(pack_metadata("be32", request_ip)),
                        ],
                    )),
                    save: "request".into(),
                    ..Default::default()
                }],
            }],
            servers: vec![TcpSequence {
                sequence: vec![
                    TcpItem {
                        var: "request".into(),
                        ..Default::default()
                    },
                    TcpItem {
                        expr: Some(pack_metadata("be16", response_port)),
                        ..Default::default()
                    },
                ],
            }],
            ..Default::default()
        })
    };
    timeout(LIMIT, async {
        let client_mask = message("remote_port", "remote_ip4_u32", "local_port");
        let server_mask = message("dst_port_u16", "dst_ip4_u32", "src_port_u16");
        let registry = TransportRegistry::new();
        let mut listener = registry
            .listen(listen(false, vec![server_mask]))
            .await
            .unwrap();
        let addr = ip(listener.local_addr());
        let (client, accepted) = tokio::join!(
            registry.dial(dial(false, addr, vec![client_mask])),
            listener.accept()
        );
        let mut client = client.unwrap();
        let mut server = accepted.unwrap();
        client.write_all(b"meta").await.unwrap();
        let mut payload = [0; 4];
        server.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"meta");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn raw_tcp_chain_orders_proxy_filter_custom_and_fragment() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        for version in [0, 1, 2] {
            // From the socket: filter physical peer, consume PROXY, filter
            // logical source, split custom handshake, then application bytes.
            let masks = vec![
                custom(),
                fragment(),
                filter(true, [192, 0, 2, 0], 24),
                proxy(version),
                filter(true, [127, 0, 0, 0], 8),
            ];
            let mut listener = registry.listen(listen(false, masks.clone())).await.unwrap();
            let addr = ip(listener.local_addr());
            let mut ctx = dial(false, addr, masks);
            let source = "192.0.2.17:12345".parse().unwrap();
            ctx.proxy_source = Some(source);
            let (client, mut server) =
                tokio::try_join!(registry.dial(ctx), listener.accept()).unwrap();
            assert_eq!(ip(&server.peer_addr().unwrap().unwrap()), source);
            assert_eq!(ip(&server.local_addr().unwrap().unwrap()), addr);
            let data: Vec<_> = (0..=255).cycle().take(262_257).collect();
            let (mut rx, mut tx) = client.split();
            let mut echo = Vec::new();
            tokio::join!(
                async {
                    tx.write_all(&data).await.unwrap();
                    tx.shutdown().await.unwrap();
                },
                async {
                    let (mut r, mut w) = tokio::io::split(&mut server);
                    tokio::io::copy(&mut r, &mut w).await.unwrap();
                    w.shutdown().await.unwrap();
                },
                async {
                    rx.read_to_end(&mut echo).await.unwrap();
                }
            );
            assert_eq!(echo, data);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_source_is_closed_and_accept_continues() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let mut listener = registry
            .listen(listen(
                false,
                vec![filter(false, [192, 0, 2, 1], 32), proxy(2)],
            ))
            .await
            .unwrap();
        let addr = ip(listener.local_addr());
        let mut bad = dial(false, addr, vec![proxy(1)]);
        bad.proxy_source = Some("192.0.2.1:17".parse().unwrap());
        let mut rejected = registry.dial(bad).await.unwrap();
        let good = registry
            .dial(dial(false, addr, vec![proxy(2)]))
            .await
            .unwrap();
        let accepted = listener.accept().await.unwrap();
        assert_eq!(
            ip(&accepted.peer_addr().unwrap().unwrap()),
            ip(&good.local_addr().unwrap().unwrap())
        );
        assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_filter_closes_silent_peer_before_custom_handshake() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let block = filter(false, [127, 0, 0, 0], 8);
        for masks in [vec![block.clone(), custom()], vec![custom(), block]] {
            let mut listener = registry.listen(listen(false, masks)).await.unwrap();
            let mut peer = TcpStream::connect(ip(listener.local_addr())).await.unwrap();
            let mut buf = [0];
            tokio::select! {
                _ = listener.accept() => panic!("a filtered socket must not finish accept"),
                n = peer.read(&mut buf) => assert_eq!(n.unwrap(), 0),
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bad_handshake_and_silent_peer_do_not_poison_listener() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let mut ctx = listen(false, vec![proxy(2)]);
        ctx.handshake_timeout = Duration::from_millis(150);
        let mut listener = registry.listen(ctx).await.unwrap();
        let addr = ip(listener.local_addr());
        let mut malformed = TcpStream::connect(addr).await.unwrap();
        malformed.write_all(b"wrong").await.unwrap();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::InvalidMask(_))
        ));
        let _silent = TcpStream::connect(addr).await.unwrap();
        let _valid = registry
            .dial(dial(false, addr, vec![proxy(1)]))
            .await
            .unwrap();
        listener.accept().await.unwrap();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::TimedOut(_))
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn custom_error_sequence_and_dial_deadline() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let mut listener = registry
            .listen(listen(false, vec![custom()]))
            .await
            .unwrap();
        let mut bad = TcpStream::connect(ip(listener.local_addr())).await.unwrap();
        bad.write_all(b"wrongXYZ").await.unwrap();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::InvalidMask(_))
        ));
        let mut error = [0; 3];
        bad.read_exact(&mut error).await.unwrap();
        assert_eq!(&error, b"bad");
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut ctx = dial(false, silent.local_addr().unwrap(), vec![custom()]);
        ctx.timeout = Duration::from_millis(100);
        assert!(matches!(
            registry.dial(ctx).await,
            Err(TransportError::TimedOut(_))
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn raw_fragment_hello_wire_bytes_after_proxy_and_before_plain_tail() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut f: fragment::Config = fragment().unpack().unwrap();
        f.packets_to = 1;
        let mut ctx = dial(false, addr, vec![TypedMessage::pack(&f), proxy(1)]);
        ctx.proxy_source = Some("192.0.2.2:111".parse().unwrap());
        let mut client = TransportRegistry::new().dial(ctx).await.unwrap();
        let mut peer = listener.accept().await.unwrap().0;
        let input = b"\x16\x03\x03\0\x06abcdefmore";
        client.write_all(input).await.unwrap();
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.unwrap();
        let mut expected =
            format!("PROXY TCP4 192.0.2.2 127.0.0.1 111 {}\r\n", addr.port()).into_bytes();
        expected.extend(b"\x16\x03\x03\0\x01a\x16\x03\x03\0\x03bcd\x16\x03\x03\0\x02efmore");
        expected.extend(input);
        assert_eq!(actual, expected);
    })
    .await
    .unwrap();
}

fn prefix() -> TypedMessage {
    TypedMessage::pack(&UdpConfig {
        client: vec![
            UdpItem {
                packet: b"request".to_vec(),
                ..Default::default()
            },
            UdpItem {
                rand: 4,
                rand_min: 42,
                rand_max: 42,
                save: "token".into(),
                ..Default::default()
            },
        ],
        server: vec![
            UdpItem {
                packet: b"response".to_vec(),
                ..Default::default()
            },
            UdpItem {
                var: "token".into(),
                ..Default::default()
            },
        ],
    })
}

fn salamander() -> TypedMessage {
    TypedMessage::pack(&salamander::Config {
        password: "test".into(),
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn original_listener(
    bind: &str,
    masks: Vec<TypedMessage>,
) -> xrustcore_transport::finalmask::PacketIo {
    let mut ctx = listen(true, masks);
    ctx.bind = bind.parse().unwrap();
    Arc::make_mut(&mut ctx.stream_config).sockopt =
        Some(xrustcore_proto::xray::transport::internet::SocketConfig {
            receive_original_dest_address: true,
            ..Default::default()
        });
    raw::listen_udp(ctx).await.unwrap()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn original_destination_stays_with_each_accepted_masked_datagram() {
    timeout(LIMIT, async {
        let server = original_listener(
            "udp:0.0.0.0:0",
            vec![filter(true, [127, 0, 0, 1], 32), prefix()],
        )
        .await;
        let port = server.local_addr().unwrap().port();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blocked = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let mut buf = [0; 3]; // force the reusable wire scratch path
        let first = SocketAddr::from(([127, 0, 0, 1], port));
        let second = SocketAddr::from(([127, 0, 0, 2], port));
        client.send_to(b"wrong prefix", first).await.unwrap();
        blocked.send_to(b"request****bad", first).await.unwrap();
        assert!(
            timeout(
                Duration::from_millis(50),
                server.recv_from_original(&mut buf)
            )
            .await
            .is_err()
        );
        for dst in [second, first] {
            client.send_to(b"bad", first).await.unwrap();
            client.send_to(b"request****yes", dst).await.unwrap();
            let (n, peer, original) = server.recv_from_original(&mut buf).await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(&buf[..n], b"yes");
            assert_eq!(original, Some(format!("udp:{dst}").parse().unwrap()));
        }
    })
    .await
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn original_destination_survives_fragmentation_and_standalone_handshake() {
    timeout(LIMIT, async {
        let standalone = TypedMessage::pack(&UdpStandaloneConfig {
            client: vec![UdpItem {
                packet: b"hello".to_vec(),
                ..Default::default()
            }],
            server: vec![UdpItem {
                packet: b"ack".to_vec(),
                ..Default::default()
            }],
        });
        for (bind, masks) in [
            (
                "udp:127.0.0.1:0",
                vec![
                    TypedMessage::pack(&salamander::GeckoConfig {
                        password: "password".into(),
                        ..Default::default()
                    }),
                    salamander(),
                ],
            ),
            ("udp:127.0.0.1:0", vec![prefix(), standalone, salamander()]),
            ("udp:[::1]:0", vec![sudoku()]),
        ] {
            if bind.contains('[') && UdpSocket::bind("[::1]:0").await.is_err() {
                continue;
            }
            let server = original_listener(bind, masks.clone()).await;
            let addr = server.local_addr().unwrap();
            let client = raw::dial_udp(dial(true, addr, masks)).await.unwrap();
            let mut buf = [0; 1024];
            let data = [0xc0; 901];
            let (sent, received) =
                tokio::join!(client.send(&data), server.recv_from_original(&mut buf));
            assert_eq!(sent.unwrap(), data.len());
            let (n, peer, original) = received.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(&buf[..n], data);
            assert_eq!(original, Some(format!("udp:{addr}").parse().unwrap()));
        }
    })
    .await
    .unwrap();
}

fn sudoku() -> TypedMessage {
    TypedMessage::pack(&sudoku::Config {
        password: "sudoku-test".into(),
        ascii: "prefer_entropy".into(),
        custom_tables: ["xpxvvpvv", "vxpvxvvp", "pxvvxvvp"]
            .map(String::from)
            .into(),
        padding_min: 5,
        padding_max: 25,
        ..Default::default()
    })
}

#[tokio::test]
async fn sudoku_tcp_preserves_direction_and_layout_between_writes() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let masks = vec![custom(), proxy(2), sudoku()];
        let mut listener = registry.listen(listen(false, masks.clone())).await.unwrap();
        let ctx = dial(false, ip(listener.local_addr()), masks);
        let (mut client, mut server) =
            tokio::try_join!(registry.dial(ctx), listener.accept()).unwrap();
        let body: Vec<_> = (0..=255).cycle().take(65_537).collect();
        for data in [&b"a"[..], b"bc", b"def", &body] {
            let mut out = vec![0; data.len()];
            tokio::try_join!(client.write_all(data), server.read_exact(&mut out)).unwrap();
            assert_eq!(out, data);
            out.fill(0);
            tokio::try_join!(server.write_all(data), client.read_exact(&mut out)).unwrap();
            assert_eq!(out, data);
        }
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sudoku_udp_never_delivers_a_partial_datagram() {
    timeout(LIMIT, async {
        let server = raw::listen_udp(listen(true, vec![sudoku()])).await.unwrap();
        let client = raw::dial_udp(dial(true, server.local_addr().unwrap(), vec![sudoku()]))
            .await
            .unwrap();
        client.send(b"too long").await.unwrap();
        client.send(b"ok").await.unwrap();
        let mut out = [0; 2];
        assert_eq!(server.recv_from(&mut out).await.unwrap().0, 2);
        assert_eq!(&out, b"ok");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sudoku_udp_skips_bad_tuples_and_restarts_each_large_datagram() {
    timeout(LIMIT, async {
        let masks = vec![salamander(), sudoku()];
        let server = raw::listen_udp(listen(true, masks.clone())).await.unwrap();
        let addr = server.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for wire in [&[0xff][..], &[0xff; 4]] {
            peer.send_to(wire, addr).await.unwrap();
        }
        let client = raw::dial_udp(dial(true, addr, masks)).await.unwrap();
        let mut out = [0; 4096];
        for body in [&vec![0xab; 1452][..], b"x", &vec![0x42; 4000]] {
            client.send(body).await.unwrap();
            let (n, src) = server.recv_from(&mut out).await.unwrap();
            assert_eq!(&out[..n], body);
            server.send_to(&out[..n], src).await.unwrap();
            let (n, src) = client.recv_from(&mut out).await.unwrap();
            assert_eq!(src, addr);
            assert_eq!(&out[..n], body);
        }
    })
    .await
    .unwrap();
}

fn noise() -> TypedMessage {
    TypedMessage::pack(&noise::Config {
        items: vec![noise::Item {
            packet: b"noise".to_vec(),
            delay_min: 1,
            delay_max: 1,
            ..Default::default()
        }],
        ..Default::default()
    })
}

#[tokio::test]
async fn packet_client_adds_a_family_during_read_and_respects_source_binding() {
    timeout(LIMIT, async {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("[::1]:0").await.unwrap();
        let v4 = a.local_addr().unwrap();
        let v6 = b.local_addr().unwrap();
        let mut ctx = dial(true, v4, vec![]);
        let open = |ctx: &DialContext| ctx.stream_config.finalmask.udp_chain().unwrap();
        let io = open(&ctx).dial_packet(&ctx, &[v4]).await.unwrap();
        let mut buf = [0; 8];
        let (received, ()) = tokio::join!(
            biased;
            io.recv_from(&mut buf),
            async {
                io.send_to(b"ping", v6).await.unwrap();
                let (_, src) = b.recv_from(&mut [0; 4]).await.unwrap();
                b.send_to(b"pong", src).await.unwrap();
            }
        );
        assert_eq!(received.unwrap(), (4, v6));
        assert_eq!(&buf[..4], b"pong");
        ctx.source_ip = Some(v4.ip());
        let bound = open(&ctx).dial_packet(&ctx, &[v6, v4]).await.unwrap();
        assert_eq!(bound.local_addr().unwrap().ip(), v4.ip());
        assert!(bound.prepare_peer(v6).is_err());
        bound.send_to(b"ping", v4).await.unwrap();
        assert_eq!(
            a.recv_from(&mut buf).await.unwrap().1,
            bound.local_addr().unwrap()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn packet_client_uses_source_keyed_captures_noise_and_client_direction() {
    timeout(LIMIT, async {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = a.local_addr().unwrap();
        let second = b.local_addr().unwrap();
        let custom = TypedMessage::pack(&UdpConfig {
            client: vec![UdpItem {
                expr: Some(pack_metadata("be16", "remote_port")),
                save: "token".into(),
                ..Default::default()
            }],
            server: vec![UdpItem {
                var: "token".into(),
                ..Default::default()
            }],
        });
        let ctx = dial(
            true,
            first,
            vec![custom, noise(), filter(true, [192, 0, 2, 0], 24)],
        );
        let chain = ctx.stream_config.finalmask.udp_chain().unwrap();
        let io = chain.dial_packet(&ctx, &[first]).await.unwrap();
        assert!(io.peer_addr().is_err());
        let mut buf = [0; 64];
        let mut client = None;
        for (i, server) in [&a, &b, &a].into_iter().enumerate() {
            let dst = server.local_addr().unwrap();
            io.send_to(b"ping", dst).await.unwrap();
            if i < 2 {
                let (n, _) = server.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"noise");
            }
            let (n, src) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..2], &dst.port().to_be_bytes());
            assert_eq!(&buf[2..n], b"ping");
            assert_eq!(*client.get_or_insert(src), src);
        }
        for server in [&b, &a] {
            let dst = server.local_addr().unwrap();
            let other = if dst == first { second } else { first };
            for (addr, body) in [(other, b"wrong".as_slice()), (dst, b"ok")] {
                server
                    .send_to(
                        &[&addr.port().to_be_bytes()[..], body].concat(),
                        client.unwrap(),
                    )
                    .await
                    .unwrap();
            }
            assert_eq!(io.recv_from(&mut buf).await.unwrap(), (2, dst));
            assert_eq!(&buf[..2], b"ok");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn packet_standalone_silent_candidate_does_not_block_another_peer() {
    timeout(LIMIT, async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = silent.local_addr().unwrap();
        let second = live.local_addr().unwrap();
        let mask = TypedMessage::pack(&UdpStandaloneConfig {
            client: vec![UdpItem { packet: b"hello".to_vec(), ..Default::default() }],
            server: vec![UdpItem { packet: b"ready".to_vec(), ..Default::default() }],
        });
        let ctx = dial(true, first, vec![mask]);
        let io = ctx.stream_config.finalmask.udp_chain().unwrap().dial_packet(&ctx, &[first]).await.unwrap();
        let exchange = async {
            let mut buf = [0; 32];
            let (n, _) = silent.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello");
            let responder = async {
                let (n, from) = live.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"hello");
                live.send_to(b"ready", from).await.unwrap();
                for expected in [b"ping", b"more"] {
                    let (n, _) = live.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], expected);
                }
            };
            let sender = async {
                io.send_to(b"ping", second).await.unwrap();
                io.send_to(b"more", second).await.unwrap();
            };
            tokio::join!(sender, responder);
            assert!(silent.try_recv_from(&mut buf).is_err());
        };
        tokio::select! {
            result = io.send_to(b"never", first) => panic!("silent handshake completed: {result:?}"),
            () = exchange => {}
        }
    }).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn packet_hop_overrides_writes_but_preserves_sources_on_both_local_ports() {
    let dest = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = dest.local_addr().unwrap();
    let alt = other.local_addr().unwrap();
    let hop = TypedMessage::pack(&udphop::Config {
        local: true,
        remote: true,
        remote_ports: vec![addr.port().into()],
        interval_min: 5,
        interval_max: 5,
        ..Default::default()
    });
    let ctx = dial(true, alt, vec![hop]);
    let chain = ctx.stream_config.finalmask.udp_chain().unwrap();
    assert!(!chain.routes_packets(&ctx));
    let io = chain.dial_packet(&ctx, &[alt]).await.unwrap();
    timeout(Duration::from_secs(30), async {
        let mut buf = [0; 16];
        io.send_to(b"one", alt).await.unwrap();
        let (_, old) = dest.recv_from(&mut buf).await.unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        io.send_to(b"two", alt).await.unwrap();
        let (_, new) = dest.recv_from(&mut buf).await.unwrap();
        assert_ne!(old, new);
        for local in [old, new] {
            other.send_to(b"reply", local).await.unwrap();
            assert_eq!(io.recv_from(&mut buf).await.unwrap(), (5, alt));
        }
        assert!(other.try_recv_from(&mut buf).is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_echo_noise_custom_salamander_and_remote_hop() {
    timeout(LIMIT, async {
        let mut masks = vec![
            prefix(),
            noise(),
            salamander(),
            filter(true, [127, 0, 0, 0], 8),
        ];
        let server = raw::listen_udp(listen(true, masks.clone())).await.unwrap();
        let addr = server.local_addr().unwrap();
        masks.push(TypedMessage::pack(&udphop::Config {
            remote_once: true,
            interval_min: 5,
            interval_max: 5,
            remote_i_ps: vec!["127.0.0.1/32".into()],
            remote_ports: vec![addr.port().into()],
            ..Default::default()
        }));
        let client = raw::dial_udp(dial(true, "127.0.0.2:9".parse().unwrap(), masks))
            .await
            .unwrap();
        assert_eq!(client.peer_addr().unwrap(), addr);
        let mut buf = [0; 4096];
        for data in [&b"ok"[..], &vec![42; 4000]] {
            client.send(data).await.unwrap();
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(&buf[..n], data);
            server.send_to(&buf[..n], peer).await.unwrap();
            let (n, peer) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer, addr);
            assert_eq!(&buf[..n], data);
        }
        assert_eq!(client.send(&buf).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_custom_prefix_matches_without_socket_metadata() {
    let item = |key| UdpItem {
        expr: Some(pack_metadata("be16", key)),
        ..Default::default()
    };
    timeout(LIMIT, async {
        let server = raw::listen_udp(listen(
            true,
            vec![TypedMessage::pack(&UdpConfig {
                client: vec![item("local_port")],
                server: vec![item("remote_port")],
            })],
        ))
        .await
        .unwrap();
        let addr = server.local_addr().unwrap();
        let client = raw::dial_udp(dial(
            true,
            addr,
            vec![TypedMessage::pack(&UdpConfig {
                client: vec![item("remote_port")],
                server: vec![item("local_port")],
            })],
        ))
        .await
        .unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other_addr = other.local_addr().unwrap();
        let mut buf = [0; 32];
        client.send(b"meta").await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), server.recv_from(&mut buf))
                .await
                .is_err()
        );
        server
            .send_to(b"echo", client.local_addr().unwrap())
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(50), client.recv_from(&mut buf))
                .await
                .is_err()
        );

        server.send_to(b"echo", other_addr).await.unwrap();
        let (n, _) = other.recv_from(&mut buf).await.unwrap();
        let prefix = other_addr.port().to_be_bytes();
        assert_eq!(&buf[..n], [&prefix[..], b"echo"].concat());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_custom_ipv6_exposes_ports_but_not_ipv4_metadata() {
    let mask = |op, key| {
        TypedMessage::pack(&UdpConfig {
            client: vec![UdpItem {
                expr: Some(pack_metadata(op, key)),
                ..Default::default()
            }],
            ..Default::default()
        })
    };
    timeout(LIMIT, async {
        let server = UdpSocket::bind("[::1]:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = raw::dial_udp(dial(true, addr, vec![mask("be32", "remote_ip4_u32")]))
            .await
            .unwrap();
        assert_eq!(client.send(b"meta").await.unwrap(), 0);
        let mut wire = [0; 32];
        assert!(
            timeout(Duration::from_millis(50), server.recv_from(&mut wire))
                .await
                .is_err()
        );

        let client = raw::dial_udp(dial(true, addr, vec![mask("be16", "remote_port")]))
            .await
            .unwrap();
        assert_eq!(client.send(&[0; 4095]).await.unwrap(), 0);
        assert_eq!(client.send(b"meta").await.unwrap(), 4);
        let (n, _) = server.recv_from(&mut wire).await.unwrap();
        assert_eq!(
            &wire[..n],
            [&addr.port().to_be_bytes()[..], b"meta"].concat()
        );
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn udp_custom_standalone_writes_metadata_then_plain_payload() {
    timeout(LIMIT * 3, async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let mask = TypedMessage::pack(&UdpStandaloneConfig {
            client: vec![UdpItem {
                expr: Some(pack_metadata("be16", "remote_port")),
                ..Default::default()
            }],
            server: vec![UdpItem {
                packet: vec![0xca, 0xfe],
                ..Default::default()
            }],
        });
        let client = raw::dial_udp(dial(true, addr, vec![mask])).await.unwrap();
        let (ready, advance) = tokio::sync::oneshot::channel();
        tokio::join!(
            async {
                client.send(b"meta").await.unwrap();
                client.send(b"again").await.unwrap();
                advance.await.unwrap();
                tokio::time::advance(LIMIT).await;
                client.send(b"expired").await.unwrap();
            },
            async {
                let mut wire = [0; 64];
                let (n, peer) = server.recv_from(&mut wire).await.unwrap();
                assert_eq!(&wire[..n], &addr.port().to_be_bytes());
                server.send_to(&[0xca, 0xfe], peer).await.unwrap();
                for payload in [&b"meta"[..], b"again"] {
                    let (n, _) = server.recv_from(&mut wire).await.unwrap();
                    assert_eq!(&wire[..n], payload);
                }
                ready.send(()).unwrap();
                let (n, from) = server.recv_from(&mut wire).await.unwrap();
                assert_eq!(from, peer);
                assert_eq!(&wire[..n], &addr.port().to_be_bytes());
                server.send_to(&[0xca, 0xfe], peer).await.unwrap();
                let (n, _) = server.recv_from(&mut wire).await.unwrap();
                assert_eq!(&wire[..n], b"expired");
            }
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_custom_standalone_layers_application_and_wire_masks() {
    let config = || {
        let standalone = TypedMessage::pack(&UdpStandaloneConfig {
            client: vec![UdpItem {
                packet: b"hello".to_vec(),
                save: "request".into(),
                ..Default::default()
            }],
            server: vec![UdpItem {
                var: "request".into(),
                ..Default::default()
            }],
        });
        let inner = TypedMessage::pack(&UdpStandaloneConfig {
            client: vec![UdpItem {
                packet: b"inner".to_vec(),
                ..Default::default()
            }],
            server: vec![UdpItem {
                packet: b"ack".to_vec(),
                ..Default::default()
            }],
        });
        vec![prefix(), standalone, salamander(), inner]
    };
    timeout(LIMIT, async {
        let server = raw::listen_udp(listen(true, config())).await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = raw::dial_udp(dial(true, addr, config())).await.unwrap();
        let mut buf = [0; 32];
        let (sent, packet) = tokio::join!(client.send(b"meta"), server.recv_from(&mut buf));
        assert_eq!(sent.unwrap(), 4);
        let (n, peer) = packet.unwrap();
        assert_eq!(&buf[..n], b"meta");
        server.send_to(b"echo", peer).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"echo");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_standalone_propagates_inner_encoding_drop_count() {
    let masks = vec![
        TypedMessage::pack(&UdpStandaloneConfig {
            client: vec![UdpItem {
                packet: b"hello".to_vec(),
                ..Default::default()
            }],
            server: vec![UdpItem {
                packet: b"ack".to_vec(),
                ..Default::default()
            }],
        }),
        prefix(),
    ];
    timeout(LIMIT, async {
        let server = raw::listen_udp(listen(true, masks.clone())).await.unwrap();
        let client = raw::dial_udp(dial(true, server.local_addr().unwrap(), masks))
            .await
            .unwrap();
        let mut buf = [0; 32];
        let ((), packet) = tokio::join!(
            async {
                assert_eq!(client.send(&[0; 4096]).await.unwrap(), 0);
                assert_eq!(client.send(b"data").await.unwrap(), 4);
            },
            server.recv_from(&mut buf)
        );
        assert_eq!(&buf[..packet.unwrap().0], b"data");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn repeated_gecko_reassembles_both_layers() {
    let masks: Vec<_> = ["outer", "inner"]
        .into_iter()
        .map(|password| {
            TypedMessage::pack(&salamander::GeckoConfig {
                password: password.into(),
                ..Default::default()
            })
        })
        .collect();
    timeout(LIMIT, async {
        let server = raw::listen_udp(listen(true, masks.clone())).await.unwrap();
        let client = raw::dial_udp(dial(true, server.local_addr().unwrap(), masks))
            .await
            .unwrap();
        let packet = [0xc0; 1200];
        assert_eq!(client.send(&packet).await.unwrap(), packet.len());
        let mut received = [0; 1200];
        assert_eq!(
            server.recv_from(&mut received).await.unwrap().0,
            packet.len()
        );
        assert_eq!(received, packet);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn repeated_noise_has_independent_order_and_delay() {
    let mask = |packet: &[u8], delay| {
        TypedMessage::pack(&noise::Config {
            items: vec![noise::Item {
                packet: packet.to_vec(),
                delay_min: delay,
                delay_max: delay,
                ..Default::default()
            }],
            ..Default::default()
        })
    };
    timeout(LIMIT, async {
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let masks = vec![mask(b"outer", 30), mask(b"inner", 20)];
        let client = raw::dial_udp(dial(true, raw.local_addr().unwrap(), masks))
            .await
            .unwrap();
        let start = tokio::time::Instant::now();
        tokio::join!(
            async {
                client.send(b"data").await.unwrap();
                client.send(b"again").await.unwrap();
            },
            async {
                let mut buf = [0; 16];
                for (want, millis) in [
                    (&b"inner"[..], 0),
                    (b"outer", 20),
                    (b"data", 50),
                    (b"again", 50),
                ] {
                    let (n, _) = raw.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], want);
                    assert_eq!(start.elapsed(), Duration::from_millis(millis));
                }
            }
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_noise_only_traverses_subsequent_masks_and_is_not_silently_removed() {
    timeout(LIMIT, async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wireguard = TypedMessage::pack(&header::Config {
            id: 5,
            ..Default::default()
        });
        let client = raw::dial_udp(dial(
            true,
            socket.local_addr().unwrap(),
            vec![prefix(), noise(), wireguard],
        ))
        .await
        .unwrap();
        client.send(b"one").await.unwrap();
        client.send(b"two").await.unwrap();
        let mut buf = [0; 256];
        for body in [&b"noise"[..], b"request****one", b"request****two"] {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert_eq!(&buf[..n], [&[4, 0, 0, 0][..], body].concat());
        }
        socket
            .send_to(b"\x04\0\0\0responseXXXXbad", client.local_addr().unwrap())
            .await
            .unwrap();
        socket
            .send_to(b"\x04\0\0\0response****valid", client.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(client.recv_from(&mut buf).await.unwrap().0, 5);
        assert_eq!(&buf[..5], b"valid");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn udp_local_hop_wakes_reader_and_keeps_previous_port_for_late_replies() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let hop = TypedMessage::pack(&udphop::Config {
        local: true,
        interval_min: 5,
        interval_max: 5,
        ..Default::default()
    });
    let client = raw::dial_udp(dial(true, addr, vec![hop])).await.unwrap();
    let old = client.local_addr().unwrap();
    let mut buf = [0; 8];
    timeout(Duration::from_secs(30), async {
        let (reply, ()) = tokio::join!(
            biased;
            client.recv_from(&mut buf),
            async {
                tokio::time::advance(Duration::from_secs(5)).await;
                client.send(b"ping").await.unwrap();
                let (_, new) = server.recv_from(&mut [0; 4]).await.unwrap();
                assert_ne!(old, new);
                assert_eq!(new, client.local_addr().unwrap());
                server.send_to(b"pong", new).await.unwrap();
            }
        );
        assert_eq!(reply.unwrap(), (4, addr));
        assert_eq!(&buf[..4], b"pong");
        server.send_to(b"late", old).await.unwrap();
        assert_eq!(client.recv_from(&mut buf).await.unwrap(), (4, addr));
        assert_eq!(&buf[..4], b"late");
    })
    .await
    .unwrap();
    drop(client);
    UdpSocket::bind(old).await.unwrap();
}

#[tokio::test]
async fn udp_rejects_truncated_headers_and_oversized_wire_before_user_buffer_truncation() {
    timeout(LIMIT, async {
        let mask = TypedMessage::pack(&header::Config {
            id: 5,
            ..Default::default()
        });
        let server = raw::listen_udp(listen(true, vec![mask])).await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.connect(server.local_addr().unwrap()).await.unwrap();
        let mut wire = vec![0; 4097];
        wire[0] = 4;
        peer.send(&wire[..3]).await.unwrap();
        peer.send(&wire).await.unwrap();
        wire[4..7].copy_from_slice(b"ok!");
        peer.send(&wire[..4096]).await.unwrap();
        let mut out = [0; 2];
        assert_eq!(
            server.recv_from(&mut out).await.unwrap(),
            (2, peer.local_addr().unwrap())
        );
        assert_eq!(&out, b"ok");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_gecko_long_and_short_headers_roundtrip() {
    timeout(LIMIT, async {
        let masks = vec![
            TypedMessage::pack(&salamander::GeckoConfig {
                password: "password".into(),
                ..Default::default()
            }),
            salamander(),
        ];
        let server = raw::listen_udp(listen(true, masks.clone())).await.unwrap();
        let client = raw::dial_udp(dial(true, server.local_addr().unwrap(), masks))
            .await
            .unwrap();
        let mut out = vec![0; 4096];
        for payload in [
            vec![0xc0; 1252],
            vec![0x40; 1452],
            vec![0x80],
            vec![0xff; 4011],
        ] {
            client.send(&payload).await.unwrap();
            let (n, peer) = server.recv_from(&mut out).await.unwrap();
            assert_eq!(&out[..n], payload);
            server.send_to(&out[..n], peer).await.unwrap();
            let (n, _) = client.recv_from(&mut out).await.unwrap();
            assert_eq!(&out[..n], payload);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_noise_script_uses_finalmask_platform_env() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("burst.lua"),
        r#"function HandleNoise(plan)
            plan:Add(string.rep("x", 65524), 25)
            plan:Add("burst")
        end"#,
    )
    .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mask = TypedMessage::pack(&noise::Config {
        script: "burst.lua".into(),
        ..Default::default()
    });
    let mut ctx = dial(true, socket.local_addr().unwrap(), vec![mask]);
    Arc::get_mut(&mut ctx.stream_config)
        .unwrap()
        .finalmask
        .platform_env = Some(PlatformEnv::from_iter([(
        "XRAY_LOCATION_CONFDIR",
        dir.path(),
    )]));
    let client = raw::dial_udp(ctx).await.unwrap();
    let started = std::time::Instant::now();
    client.send(b"payload").await.unwrap();
    assert!(started.elapsed() >= Duration::from_millis(25));
    let mut buf = [0; 16];
    for expected in [b"burst".as_slice(), b"payload"] {
        let (n, _) = timeout(LIMIT, socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], expected);
    }
}

#[tokio::test]
async fn udp_filter_geoip_uses_platform_env() {
    use prost::Message as _;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("geoip.dat"),
        GeoIpList {
            entry: vec![GeoIp {
                code: "BLOCK".into(),
                cidr: vec![Cidr {
                    ip: vec![127, 0, 0, 1],
                    prefix: 32,
                }],
                reverse_match: false,
            }],
        }
        .encode_to_vec(),
    )
    .unwrap();
    let cfg = StreamConfig {
        udpmasks: vec![TypedMessage::pack(&filter::Config {
            blocked_source_ips: vec![IpRule {
                value: Some(ip_rule::Value::Geoip(GeoIpRule {
                    file: "geoip.dat".into(),
                    code: "block".into(),
                    reverse_match: false,
                })),
            }],
            ..Default::default()
        })],
        ..Default::default()
    };
    let mut memory = MemoryStreamConfig::try_from(cfg).unwrap();
    memory.finalmask.platform_env = Some(PlatformEnv::from_iter([(
        "XRAY_LOCATION_ASSET",
        dir.path(),
    )]));
    let server = raw::listen_udp(ListenContext::new(
        "udp:127.0.0.1:0".parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    ))
    .await
    .unwrap();
    let server_addr = server.local_addr().unwrap();
    let blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let allowed = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let mut buf = [0u8; 8];
    blocked.send_to(b"drop", server_addr).await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), server.recv_from(&mut buf))
            .await
            .is_err()
    );
    allowed.send_to(b"pass", server_addr).await.unwrap();
    let (n, peer) = timeout(LIMIT, server.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"pass");
    assert_eq!(peer.ip().to_string(), "127.0.0.2");
}

#[tokio::test]
async fn udp_filter_rejects_source_but_only_on_server() {
    let masks = vec![filter(false, [127, 0, 0, 0], 8)];
    let server = raw::listen_udp(listen(true, masks.clone())).await.unwrap();
    let client = raw::dial_udp(dial(true, server.local_addr().unwrap(), masks))
        .await
        .unwrap();
    let mut buf = [0; 8];
    client.send(b"drop").await.unwrap();
    assert!(
        timeout(Duration::from_millis(80), server.recv_from(&mut buf))
            .await
            .is_err()
    );
    server
        .send_to(b"pass", client.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(
        timeout(LIMIT, client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap()
            .0,
        4
    );
    assert_eq!(&buf[..4], b"pass");
}

#[tokio::test]
async fn unsupported_and_malformed_masks_fail_before_io() {
    let registry = TransportRegistry::new();
    let unsupported = TypedMessage::pack(&xmc::Config::default());
    for msg in [
        unsupported.clone(),
        proxy(3),
        TypedMessage::pack(&fragment::Config::default()),
        filter(true, [0; 4], 33),
        TypedMessage {
            value: vec![0xff],
            ..proxy(2)
        },
    ] {
        let ctx = dial(false, "127.0.0.1:0".parse().unwrap(), vec![msg.clone()]);
        assert!(matches!(
            registry.dial(ctx).await,
            Err(TransportError::InvalidMask(_) | TransportError::UnsupportedSetting(_))
        ));
        assert!(registry.listen(listen(false, vec![msg])).await.is_err());
    }
    let hop = TypedMessage::pack(&udphop::Config {
        remote: true,
        interval_min: 5,
        interval_max: 5,
        ..Default::default()
    });
    assert!(
        raw::listen_udp(listen(true, vec![hop.clone()]))
            .await
            .is_err()
    );
    for udp in [
        vec![hop, salamander()],
        vec![unsupported],
        vec![salamander(); 17],
        vec![
            TypedMessage::pack(&noise::Config {
                items: vec![noise::Item {
                    packet: vec![42; 4096],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            salamander(),
        ],
        vec![TypedMessage::pack(&noise::Config {
            script: "return {}".into(),
            ..Default::default()
        })],
        vec![TypedMessage::pack(&noise::Config {
            items: vec![noise::Item {
                rand_max: i64::MAX,
                ..Default::default()
            }],
            ..Default::default()
        })],
        vec![TypedMessage::pack(&salamander::GeckoConfig {
            password: "abcd".into(),
            max_packet_size: 2049,
            ..Default::default()
        })],
    ] {
        assert!(
            FinalMask {
                udp,
                ..Default::default()
            }
            .udp_chain()
            .is_err()
        );
    }
}
