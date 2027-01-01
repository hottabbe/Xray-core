use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Buf, Bytes, BytesMut};
use h3::{
    error::Code,
    proto::{coding::Encode, frame::Frame, headers::Header},
};
use http::{Request, Response};
use rcgen::generate_simple_self_signed;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{sleep, timeout},
};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{QuicParams, TransportConfig, hysteria::Config, tls},
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, ListenContext, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamConfig, TransportError, TransportRegistry, TransportSettings,
    tls::{PeerVerification, TlsVersion},
};

#[path = "hysteria/ech.rs"]
mod ech;
#[path = "hysteria/hop.rs"]
mod hop;

const LIMIT: Duration = Duration::from_secs(10);

fn settings(auth: &str) -> Config {
    Config {
        auth: auth.into(),
        ..Default::default()
    }
}

fn config(c: Config, tls: tls::Config) -> MemoryStreamConfig {
    let settings = TypedMessage::pack(&c);
    assert_eq!(settings.r#type, "xray.transport.internet.hysteria.Config");
    MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "hysteria".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "hysteria".into(),
            settings: Some(settings),
        }],
        security_type: "tls".into(),
        security_settings: vec![TypedMessage::pack(&tls)],
        ..Default::default()
    })
    .unwrap()
}

fn pair(c: Config) -> (MemoryStreamConfig, MemoryStreamConfig) {
    let pair = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
    let der = pair.cert.der().to_vec();
    let client = config(
        settings(&c.auth),
        tls::Config {
            server_name: "loop.test".into(),
            disable_system_root: true,
            certificate: vec![tls::Certificate {
                certificate: der.clone(),
                usage: tls::certificate::Usage::AuthorityVerify.into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let server = config(
        c,
        tls::Config {
            certificate: vec![tls::Certificate {
                certificate: der,
                key: pair.signing_key.serialize_der(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    (server, client)
}

fn bind(memory: MemoryStreamConfig) -> ListenContext {
    ListenContext::new(
        "127.0.0.1:0".parse().unwrap(),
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
        StreamAddr::Ip(a) => *a,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected UDP socket"),
    }
}

fn local(s: &BoxStream) -> SocketAddr {
    ip(&s.local_addr().unwrap().unwrap())
}

async fn echo(client: BoxStream, mut server: BoxStream, n: usize) {
    let data: Vec<_> = (0..n).map(|i| (i % 251) as u8).collect();
    let (mut rx, mut tx) = client.split();
    let mut echoed = Vec::new();
    let send = async {
        tx.write_all(&data).await.unwrap();
        tx.flush().await.unwrap();
        tx.shutdown().await.unwrap();
        tx.shutdown().await.unwrap();
        assert!(tx.write_u8(1).await.is_err());
    };
    let relay = async {
        let (mut rx, mut tx) = tokio::io::split(&mut server);
        assert_eq!(tokio::io::copy(&mut rx, &mut tx).await.unwrap(), n as u64);
        tx.write_all(b"tail").await.unwrap();
        tx.shutdown().await.unwrap();
    };
    let (_, _, read) = tokio::join!(send, relay, rx.read_to_end(&mut echoed));
    assert_eq!(read.unwrap(), n + 4);
    assert_eq!(echoed.split_at(n), (&data[..], &b"tail"[..]));
}

#[tokio::test]
async fn chrome_quic_handles_p384_hello_retry_request() {
    timeout(LIMIT, async {
        let (mut server, mut client) = pair(settings("secret"));
        for memory in [&mut server, &mut client] {
            let mut tls = memory
                .security_settings
                .as_ref()
                .unwrap()
                .unpack::<tls::Config>()
                .unwrap();
            tls.curve_preferences = vec!["CurveP384".into()];
            tls.cipher_suites = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into();
            memory.security_settings = Some(TypedMessage::pack(&tls));
        }
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let stream = registry
            .dial(dial(ip(listener.local_addr()), client))
            .await
            .unwrap();
        assert_eq!(stream.tls_info().unwrap().version, TlsVersion::Tls13);
        echo(stream, listener.accept().await.unwrap(), 32).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_hop_rotates_the_client_port_on_an_authenticated_stream() {
    use xrustcore_proto::xray::transport::internet::finalmask::udphop;
    timeout(LIMIT, async {
        let (server, mut client) = pair(settings("secret"));
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        client
            .finalmask
            .udp
            .push(TypedMessage::pack(&udphop::Config {
                local: true,
                remote: true,
                remote_i_ps: vec!["127.0.0.1/32".into()],
                remote_ports: vec![addr.port().into()],
                interval_min: 5,
                interval_max: 5,
                ..Default::default()
            }));
        client.validate_hysteria_settings().unwrap();
        // The configured remote overrides even the first destination.
        let mut ctx = dial("192.0.2.1:1".parse().unwrap(), client);
        #[cfg(target_os = "linux")]
        {
            ctx.source_ip = Some("127.0.0.4".parse().unwrap());
            Arc::get_mut(&mut ctx.stream_config).unwrap().sockopt =
                Some(xrustcore_proto::xray::transport::internet::SocketConfig {
                    interface: "lo".into(),
                    ..Default::default()
                });
        }
        let mut stream = registry.dial(ctx).await.unwrap();
        let mut peer = listener.accept().await.unwrap();
        let original = ip(&peer.peer_addr().unwrap().unwrap());
        #[cfg(target_os = "linux")]
        assert_eq!(original.ip().to_string(), "127.0.0.4");
        sleep(Duration::from_millis(5100)).await;
        stream.write_all(b"hop").await.unwrap();
        let mut data = [0; 3];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hop");
        assert_eq!(original.ip(), ip(&peer.peer_addr().unwrap().unwrap()).ip());
        assert_ne!(
            original.port(),
            ip(&peer.peer_addr().unwrap().unwrap()).port()
        );
        echo(stream, peer, 8192).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stream_limit_is_immediate_and_listener_backpressure_preserves_open_streams() {
    timeout(LIMIT, async {
        for limit in [8, 65_537] {
            let (mut server, client) = pair(settings("secret"));
            server.quic_params = Some(QuicParams {
                max_incoming_streams: limit,
                ..Default::default()
            });
            let registry = TransportRegistry::new();
            let mut listener = registry.listen(bind(server)).await.unwrap();
            let ctx = dial(ip(listener.local_addr()), client);
            let mut open = Vec::new();
            // Keep the receiver idle long enough to fill its 32-slot queue.
            for _ in 0..64 {
                match registry.dial(ctx.clone()).await {
                    Ok(stream) => open.push(stream),
                    Err(TransportError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("unexpected dial error: {e}"),
                }
            }
            if limit == 8 {
                // The H3 auth request may still be awaiting returned credit.
                assert!((7..=8).contains(&open.len()));
            } else {
                assert_eq!(open.len(), 64);
            }
            let mut peers = Vec::new();
            for _ in 0..open.len() {
                let mut peer = listener.accept().await.unwrap();
                peer.write_u8(42).await.unwrap();
                peers.push(peer);
            }
            for mut stream in open {
                assert_eq!(stream.read_u8().await.unwrap(), 42);
            }
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_h3_streams_share_quic_and_allow_half_close() {
    timeout(LIMIT, async {
        let (server, client) = pair(settings("secret"));
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let mut ctx = dial(addr, client);
        ctx.destination = format!("loop.test:{}", addr.port()).parse().unwrap();
        ctx.resolved_addr = Some(addr.ip());
        let (mut a, mut b) =
            tokio::try_join!(registry.dial(ctx.clone()), registry.dial(ctx.clone())).unwrap();
        let mut first = listener.accept().await.unwrap();
        let mut second = listener.accept().await.unwrap();
        // A concurrent dial need not finish in accept order.
        a.write_u8(1).await.unwrap();
        b.write_u8(2).await.unwrap();
        if first.read_u8().await.unwrap() == 2 {
            std::mem::swap(&mut first, &mut second);
            assert_eq!(first.read_u8().await.unwrap(), 1);
        } else {
            assert_eq!(second.read_u8().await.unwrap(), 2);
        }
        assert_eq!(local(&a), local(&b));
        assert_eq!(ip(&first.peer_addr().unwrap().unwrap()), local(&a));
        assert_eq!(ip(&b.peer_addr().unwrap().unwrap()), addr);
        assert_eq!(local(&second), addr);
        assert_eq!(a.tls_info().unwrap().version, TlsVersion::Tls13);
        assert_eq!(b.tls_info().unwrap().alpn, Some(&b"h3"[..]));
        assert_eq!(first.tls_info().unwrap().server_name, Some("loop.test"));
        assert!(first.hysteria_datagram().is_none());
        let other = TransportRegistry::new().dial(ctx).await.unwrap();
        assert_ne!(local(&a), local(&other));
        let third = listener.accept().await.unwrap();
        tokio::join!(
            echo(a, first, 1_100_103),
            echo(b, second, 65_551),
            echo(other, third, 1)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_over_xdns() {
    use xrustcore_transport::finalmask::{XdnsConfig, XdnsDomain, XdnsResolver};
    timeout(LIMIT, async {
        let (mut server, mut client) = pair(settings("secret"));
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
        server.finalmask.udp.push(TypedMessage::pack(&dns));
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        dns.resolvers.push(XdnsResolver {
            r#type: "udp".into(),
            addr: addr.to_string(),
            ..Default::default()
        });
        client.finalmask.udp.push(TypedMessage::pack(&dns));
        let a = registry.dial(dial(addr, client)).await.unwrap();
        let b = listener.accept().await.unwrap();
        echo(a, b, 4097).await;
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_over_salamander_gecko_and_sudoku() {
    use xrustcore_proto::xray::transport::internet::finalmask::{salamander, sudoku};
    timeout(LIMIT, async {
        for mask in [
            TypedMessage::pack(&salamander::Config {
                password: "test".into(),
            }),
            TypedMessage::pack(&salamander::GeckoConfig {
                password: "test".into(),
                ..Default::default()
            }),
            TypedMessage::pack(&sudoku::Config {
                password: "test".into(),
                ascii: "prefer_ascii".into(),
                ..Default::default()
            }),
        ] {
            let (mut server, mut client) = pair(settings("secret"));
            client.finalmask.udp = vec![mask.clone()];
            server.finalmask.udp = vec![mask];
            let registry = TransportRegistry::new();
            let mut listener = registry.listen(bind(server)).await.unwrap();
            let addr = ip(listener.local_addr());
            let a = registry.dial(dial(addr, client)).await.unwrap();
            let b = listener.accept().await.unwrap();
            echo(a, b, 100_003).await;
            listener.close().await;
            UdpSocket::bind(addr).await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_interconn_preserves_messages_and_rewrites_only_session_id() {
    timeout(LIMIT, async {
        let (server, client) = pair(settings("secret"));
        let mut listen = bind(server);
        listen.hysteria_users = Some(vec![]);
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(listen).await.unwrap();
        let mut ctx = dial(ip(listener.local_addr()), client);
        let tcp = registry.dial(ctx.clone()).await.unwrap();
        let peer = listener.accept().await.unwrap();
        ctx.hysteria_datagram = true;
        let mut a = registry.dial(ctx.clone()).await.unwrap();
        let mut b = registry.dial(ctx).await.unwrap();
        assert_eq!(local(&tcp), local(&a));
        assert_eq!(local(&a), local(&b));
        assert_eq!(a.hysteria_datagram().unwrap().session_id, 1);
        assert_eq!(b.hysteria_datagram().unwrap().session_id, 2);
        assert!(a.hysteria_datagram().unwrap().max_payload >= 1100);
        for size in [1, 2, 3, 1200, 65535] {
            assert_eq!(
                a.write(&vec![0; size]).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut buf = [0; 1500];
        let msg = b"\xff\xff\xff\xff\x01\x02\x00\x02\x09host:1234payload";
        a.write_all(msg).await.unwrap();
        let mut first = listener.accept().await.unwrap();
        b.write_all(msg).await.unwrap();
        let mut second = listener.accept().await.unwrap();
        for (stream, id) in [(&mut first, 1u32), (&mut second, 2)] {
            assert_eq!(stream.hysteria_datagram().unwrap().session_id, id);
            let n = stream.read(&mut buf).await.unwrap();
            assert_eq!(n, msg.len());
            assert_eq!(&buf[..4], &id.to_be_bytes());
            assert_eq!(&buf[4..n], &msg[4..]);
        }
        second.write_all(b"xxxxsecond").await.unwrap();
        first.write_all(b"xxxxfirst").await.unwrap();
        first.write_all(b"xxxxtruncated").await.unwrap();
        let n = a.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"\0\0\0\x01first");
        assert_eq!(a.read(&mut buf[..5]).await.unwrap(), 5);
        let n = b.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"\0\0\0\x02second");
        echo(tcp, peer, 4096).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn brutal_udp_burst_waits_for_packet_budget_without_evicting_fragments() {
    timeout(LIMIT, async {
        let (server, mut client) = pair(settings("secret"));
        client.quic_params = Some(QuicParams {
            congestion: "force-brutal".into(),
            brutal_up: 128_000,
            ..Default::default()
        });
        let mut listen = bind(server);
        listen.hysteria_users = Some(vec![]);
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(listen).await.unwrap();
        let mut ctx = dial(ip(listener.local_addr()), client);
        ctx.hysteria_datagram = true;
        let mut tx = registry.dial(ctx).await.unwrap();
        let start = Instant::now();
        // Delay the application reader until at least 48 fragments have left
        // the 32-frame QUIC send queue. They must fit the InterConn queue.
        for index in 0..80u8 {
            tx.write_all(&[index; 1100]).await.unwrap();
        }
        let mut rx = listener.accept().await.unwrap();
        let mut packet = [0; 1200];
        for index in 0..80u8 {
            assert_eq!(rx.read(&mut packet).await.unwrap(), 1100);
            assert_eq!(packet[4..1100], [index; 1096]);
        }
        assert!(start.elapsed() >= Duration::from_millis(400));
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn auth_failure_and_plain_transport_has_no_udp() {
    timeout(LIMIT, async {
        let (server, client) = pair(settings("right"));
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let mut wrong = client.clone();
        wrong.transport_settings = Some(TransportSettings::Typed(TypedMessage::pack(&settings(
            "wrong",
        ))));
        assert!(matches!(
            registry.dial(dial(addr, wrong)).await,
            Err(TransportError::HttpStatus(404))
        ));
        let mut ctx = dial(addr, client);
        ctx.hysteria_datagram = true;
        assert!(matches!(
            registry.dial(ctx.clone()).await,
            Err(TransportError::UnsupportedSetting(_))
        ));
        ctx.hysteria_datagram = false;
        echo(
            registry.dial(ctx).await.unwrap(),
            listener.accept().await.unwrap(),
            4,
        )
        .await;
    })
    .await
    .unwrap();
}

fn tls_config(memory: &MemoryStreamConfig) -> tls::Config {
    memory.security_settings.as_ref().unwrap().unpack().unwrap()
}

#[tokio::test]
async fn ca_name_pins_and_explicit_insecure_policy() {
    timeout(LIMIT, async {
        let (server, client) = pair(settings("right"));
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let mut tls = tls_config(&client);
        let der = &tls.certificate[0].certificate;
        let pin = ring::digest::digest(&ring::digest::SHA256, der)
            .as_ref()
            .to_vec();
        tls.server_name = "wrong.test".into();
        let make = |tls: &tls::Config| config(settings("right"), tls.clone());
        assert!(matches!(
            registry.dial(dial(addr, make(&tls))).await,
            Err(TransportError::Quic(_))
        ));
        tls.server_name = "loop.test".into();
        tls.certificate.clear();
        assert!(matches!(
            registry.dial(dial(addr, make(&tls))).await,
            Err(TransportError::Quic(_))
        ));
        let mut insecure = make(&tls);
        insecure.tls.verification = PeerVerification::AllowInsecure;
        echo(
            registry.dial(dial(addr, insecure)).await.unwrap(),
            listener.accept().await.unwrap(),
            100,
        )
        .await;
        tls.pinned_peer_cert_sha256 = vec![vec![0; 32]];
        let mut insecure = make(&tls);
        insecure.tls.verification = PeerVerification::AllowInsecure;
        assert!(matches!(
            registry.dial(dial(addr, insecure)).await,
            Err(TransportError::Quic(_))
        ));
        tls.pinned_peer_cert_sha256 = vec![pin];
        tls.next_protocol = vec!["h3".into()];
        echo(
            registry.dial(dial(addr, make(&tls))).await.unwrap(),
            listener.accept().await.unwrap(),
            100,
        )
        .await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn user_set_precedes_config_and_udp_times_out_then_reopens() {
    timeout(LIMIT, async {
        let (server, mut client) = pair(Config {
            udp_idle_timeout: 2,
            ..settings("fallback")
        });
        let mut listen = bind(server);
        listen.hysteria_users = Some(vec!["alice".into(), "bob".into()]);
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(listen).await.unwrap();
        let addr = ip(listener.local_addr());
        assert!(matches!(
            registry.dial(dial(addr, client.clone())).await,
            Err(TransportError::HttpStatus(404))
        ));
        client.transport_settings = Some(TransportSettings::Typed(TypedMessage::pack(&settings(
            "bob",
        ))));
        let mut ctx = dial(addr, client);
        ctx.hysteria_datagram = true;
        let mut session = registry.dial(ctx).await.unwrap();
        session.write_all(b"xxxxhi").await.unwrap();
        let mut peer = listener.accept().await.unwrap();
        let mut data = [0; 16];
        assert_eq!(peer.read(&mut data).await.unwrap(), 6);
        assert_eq!(peer.read(&mut data).await.unwrap(), 0);
        assert_eq!(
            peer.write(b"xxxx").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        session.write_all(b"xxxxtwo").await.unwrap();
        let mut other = listener.accept().await.unwrap();
        assert_eq!(other.read(&mut data).await.unwrap(), 7);
        assert_eq!(&data[..7], b"\0\0\0\x01two");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_modes_and_minimal_windows() {
    timeout(LIMIT, async {
        for mode in ["reno", "bbr", "brutal", "force-brutal"] {
            let (mut server, mut client) = pair(settings("right"));
            let q = QuicParams {
                congestion: mode.into(),
                bbr_profile: "standard".into(),
                brutal_up: 4_000_000,
                brutal_down: 2_000_000,
                brutal_disable_loss_compensation: mode == "force-brutal",
                init_stream_receive_window: 16384,
                max_stream_receive_window: 32768,
                init_conn_receive_window: 16384,
                max_conn_receive_window: 65536,
                disable_stateless_reset: true,
                max_idle_timeout: 4,
                keep_alive_period: 2,
                disable_gso: true,
                disable_chrome_parrot: true,
                disable_path_mtu_discovery: true,
                max_incoming_streams: 8,
            };
            server.quic_params = Some(q.clone());
            client.quic_params = Some(q);
            let registry = TransportRegistry::new();
            let mut listener = registry.listen(bind(server)).await.unwrap();
            let addr = ip(listener.local_addr());
            let ctx = dial(addr, client);
            echo(
                registry.dial(ctx).await.unwrap(),
                listener.accept().await.unwrap(),
                120_003,
            )
            .await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_bbr_profiles_validate_and_transfer() {
    timeout(LIMIT, async {
        for profile in ["standard", "conservative", "aggressive"] {
            let (mut server, mut client) = pair(settings("secret"));
            let q = QuicParams {
                congestion: "bbr".into(),
                bbr_profile: profile.into(),
                disable_chrome_parrot: true,
                ..Default::default()
            };
            server.quic_params = Some(q.clone());
            client.quic_params = Some(q);
            assert!(client.validate_hysteria_settings().is_ok());
            assert!(server.validate_hysteria_settings().is_ok());
            let registry = TransportRegistry::new();
            let mut listener = registry.listen(bind(server)).await.unwrap();
            let ctx = dial(ip(listener.local_addr()), client);
            echo(
                registry.dial(ctx).await.unwrap(),
                listener.accept().await.unwrap(),
                120_003,
            )
            .await;
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn brutal_pacing_limits_loopback() {
    timeout(LIMIT, async {
        let q = QuicParams {
            congestion: "brutal".into(),
            brutal_up: 400_000,
            brutal_down: 400_000,
            disable_chrome_parrot: true,
            ..Default::default()
        };
        let (mut server, mut client) = pair(settings("secret"));
        server.quic_params = Some(q.clone());
        client.quic_params = Some(q);
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let mut stream = registry
            .dial(dial(ip(listener.local_addr()), client))
            .await
            .unwrap();
        let mut peer = listener.accept().await.unwrap();
        let data = vec![0x5au8; 200_000];
        let start = Instant::now();
        let write = async {
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let read = async {
            let mut got = Vec::with_capacity(data.len());
            peer.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, data);
        };
        tokio::join!(write, read);
        let elapsed = start.elapsed();
        // 200_000 bytes at 400_000 B/s after a 12 KiB burst is ~470 ms.
        assert!(
            elapsed >= Duration::from_millis(250),
            "Brutal pacing sent too fast: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5));
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn keepalive_preserves_idle_loopback_connection() {
    timeout(LIMIT, async {
        let q = QuicParams {
            max_idle_timeout: 4,
            keep_alive_period: 2,
            disable_chrome_parrot: true,
            ..Default::default()
        };
        let (mut server, mut client) = pair(settings("secret"));
        server.quic_params = Some(q.clone());
        client.quic_params = Some(q);
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let mut stream = registry
            .dial(dial(ip(listener.local_addr()), client))
            .await
            .unwrap();
        let mut peer = listener.accept().await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut ping = [0; 4];
        peer.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        // Both sides would time out after 4 s without the client's 2 s
        // keepalive pings.
        sleep(Duration::from_millis(5_000)).await;
        echo(stream, peer, 4096).await;
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn transport_parameters_respect_chrome_parrot_toggle() {
    timeout(LIMIT, async {
        for disable_chrome_parrot in [false, true] {
            let (server, mut client) = pair(settings("opaque-token"));
            let material = tls_config(&server).certificate.remove(0);
            #[allow(deprecated)]
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![material.certificate.into()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(material.key).into(),
            )
            .unwrap();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
            let endpoint = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            client.quic_params = Some(QuicParams {
                disable_chrome_parrot,
                ..Default::default()
            });
            let registry = TransportRegistry::new();
            let send = async {
                let stream = registry
                    .dial(dial(endpoint.local_addr().unwrap(), client))
                    .await
                    .unwrap();
                drop(stream);
            };
            let receive = async {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                // ChromeParrot advertises max_datagram_frame_size=65536;
                // with disableChromeParrot the client omits the parameter.
                assert_eq!(conn.max_datagram_size().is_some(), !disable_chrome_parrot);
                let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(
                    conn.clone(),
                ))
                .await
                .unwrap();
                let (request, mut stream) = h3
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(request.method(), "POST");
                assert_eq!(request.headers()["hysteria-auth"], "opaque-token");
                stream
                    .send_response(
                        Response::builder()
                            .status(233)
                            .header("hysteria-udp", "false")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                let (_tx, mut rx) = conn.accept_bi().await.unwrap();
                let mut prefix = [0u8; 2];
                rx.read_exact(&mut prefix).await.unwrap();
                assert_eq!(&prefix, &[0x44, 0x01]);
            };
            tokio::join!(send, receive);
            endpoint.close(0u32.into(), b"");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancel_one_stream_and_close_listener_with_live_handles() {
    timeout(LIMIT, async {
        let (server, client) = pair(settings("secret"));
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let mut ctx = dial(addr, client);
        let mut first = registry.dial(ctx.clone()).await.unwrap();
        let _one = listener.accept().await.unwrap();
        let cancel = ctx.cancel;
        ctx.cancel = CancellationToken::new();
        let mut second = registry.dial(ctx.clone()).await.unwrap();
        let mut two = listener.accept().await.unwrap();
        let (_, read) = tokio::join!(
            async {
                tokio::task::yield_now().await;
                cancel.cancel()
            },
            first.read_u8()
        );
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            first.write_u8(0).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        second.write_all(b"A").await.unwrap();
        assert_eq!(two.read_u8().await.unwrap(), b'A');
        listener.close().await;
        assert!(two.read_u8().await.is_err());
        let _rebound = UdpSocket::bind(addr).await.unwrap();
        ctx.timeout = Duration::ZERO;
        assert!(matches!(
            registry.dial(ctx.clone()).await,
            Err(TransportError::TimedOut(_))
        ));
        ctx.cancel.cancel();
        assert!(matches!(
            registry.dial(ctx).await,
            Err(TransportError::Cancelled)
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancel_during_quic_handshake_and_timeout_silent_peer() {
    timeout(LIMIT, async {
        let (_, client) = pair(settings("secret"));
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut ctx = dial(silent.local_addr().unwrap(), client);
        let registry = TransportRegistry::new();
        let cancel = ctx.cancel.clone();
        let (dialed, ()) = tokio::join!(registry.dial(ctx.clone()), async {
            silent.recv_from(&mut [0; 1500]).await.unwrap();
            cancel.cancel();
        });
        assert!(matches!(dialed, Err(TransportError::Cancelled)));
        ctx.cancel = CancellationToken::new();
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
async fn listener_cancellation_ends_udp_sessions_and_releases_both_ports() {
    timeout(LIMIT, async {
        let (server, client) = pair(settings("secret"));
        let mut listen = bind(server);
        let cancel = listen.cancel.clone();
        listen.hysteria_users = Some(vec![]);
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(listen).await.unwrap();
        let addr = ip(listener.local_addr());
        let mut ctx = dial(addr, client);
        ctx.hysteria_datagram = true;
        let mut session = registry.dial(ctx).await.unwrap();
        let client_addr = local(&session);
        session.write_all(b"xxxxhi").await.unwrap();
        let mut peer = listener.accept().await.unwrap();
        let mut data = [0; 16];
        assert_eq!(peer.read(&mut data).await.unwrap(), 6);
        cancel.cancel();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::Cancelled)
        ));
        assert_eq!(
            peer.read(&mut data).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(session.read(&mut data).await.unwrap(), 0);
        assert!(session.write(b"xxxx").await.is_err());
        listener.close().await;
        let _server = UdpSocket::bind(addr).await.unwrap();
        drop((registry, session));
        // The last client handle starts Quinn's asynchronous drain period.
        loop {
            match UdpSocket::bind(client_addr).await {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(e) => panic!("client rebind: {e}"),
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_settings_rejected_before_io() {
    let registry = TransportRegistry::new();
    let (server, client) = pair(settings("right"));
    let mut invalid = Vec::new();
    for q in [
        QuicParams {
            max_idle_timeout: -1,
            ..Default::default()
        },
        QuicParams {
            keep_alive_period: 1,
            ..Default::default()
        },
        QuicParams {
            max_incoming_streams: 7,
            ..Default::default()
        },
        QuicParams {
            init_conn_receive_window: 100,
            ..Default::default()
        },
        QuicParams {
            init_stream_receive_window: u64::MAX,
            ..Default::default()
        },
        QuicParams {
            brutal_down: 65535,
            ..Default::default()
        },
        QuicParams {
            congestion: "force-brutal".into(),
            ..Default::default()
        },
        QuicParams {
            bbr_profile: "invalid".into(),
            ..Default::default()
        },
        QuicParams {
            init_stream_receive_window: 32768,
            max_stream_receive_window: 16383,
            ..Default::default()
        },
        QuicParams {
            congestion: "invalid".into(),
            ..Default::default()
        },
    ] {
        invalid.push(MemoryStreamConfig {
            quic_params: Some(q),
            ..client.clone()
        });
    }
    for c in [
        settings("bad\r\nheader"),
        Config {
            udp_idle_timeout: 601,
            ..settings("right")
        },
        Config {
            masq_type: "other".into(),
            ..settings("right")
        },
        Config {
            masq_type: "string".into(),
            masq_string_status_code: 233,
            ..settings("right")
        },
        Config {
            masq_type: "string".into(),
            masq_string_headers: [("bad".into(), "\n".into())].into(),
            ..settings("right")
        },
        Config {
            masq_type: "string".into(),
            masq_string_headers: [("bad name".into(), "valid value".into())].into(),
            ..settings("right")
        },
        Config {
            masq_type: "proxy".into(),
            masq_url: "file:///etc".into(),
            ..settings("right")
        },
    ] {
        invalid.push(config(c, tls_config(&client)));
    }
    for tls in [
        tls::Config {
            max_version: "1.2".into(),
            ..Default::default()
        },
        tls::Config {
            next_protocol: vec!["h3".into(), "fromMitm".into()],
            ..Default::default()
        },
        tls::Config {
            ech_config_list: "invalid".into(),
            ..Default::default()
        },
    ] {
        invalid.push(config(settings("right"), tls));
    }
    let mut mask = client.clone();
    mask.finalmask.udp.push(TypedMessage::default());
    invalid.push(mask);
    invalid.push(MemoryStreamConfig {
        security_type: SecurityType::None,
        security_settings: None,
        ..client.clone()
    });
    invalid.push(MemoryStreamConfig {
        transport_settings: Some(TransportSettings::Typed(TypedMessage::pack(
            &tls::Config::default(),
        ))),
        ..client.clone()
    });
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    for memory in invalid {
        assert!(memory.validate_hysteria_settings().is_err());
        assert!(registry.dial(dial(addr, memory.clone())).await.is_err());
        assert!(registry.listen(bind(memory)).await.is_err());
    }
    assert!(matches!(
        registry.listen(bind(client)).await,
        Err(TransportError::Certificate(_))
    ));
    assert!(
        registry
            .listen(bind(config(settings(""), tls_config(&server))))
            .await
            .is_err()
    );
}

#[path = "common/quic.rs"]
mod peer;
use peer::quic;

async fn h3(
    addr: SocketAddr,
    client: &MemoryStreamConfig,
    req: Request<Bytes>,
) -> Response<Vec<u8>> {
    let (_endpoint, conn) = quic(addr, client).await;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let exchange = async {
        let (parts, body) = req.into_parts();
        let mut stream = sender
            .send_request(Request::from_parts(parts, ()))
            .await
            .unwrap();
        if !body.is_empty() {
            stream.send_data(body).await.unwrap();
        }
        stream.finish().await.unwrap();
        let mut resp = stream.recv_response().await.unwrap();
        while resp.status().is_informational() {
            resp = stream.recv_response().await.unwrap();
        }
        let mut bytes = vec![];
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        resp.map(|_| bytes)
    };
    tokio::select! {
        response = exchange => response,
        error = driver.wait_idle() => panic!("unexpected H3 close: {error}"),
    }
}

#[tokio::test]
async fn malformed_streams_and_short_datagrams_are_isolated_after_auth() {
    timeout(LIMIT, async {
        let (server, client) = pair(settings("secret"));
        let mut listen = bind(server);
        listen.hysteria_users = Some(vec![]);
        let mut listener = TransportRegistry::new().listen(listen).await.unwrap();
        let (_endpoint, conn) = quic(ip(listener.local_addr()), &client).await;
        let (_driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let req = Request::post("https://hysteria/auth")
            .header("hysteria-auth", "secret")
            .body(())
            .unwrap();
        let mut stream = sender.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status(), 233);
        assert_eq!(resp.headers()["hysteria-udp"], "true");
        assert!((1100..=1197).contains(&conn.max_datagram_size().unwrap()));
        for (request, expected) in [
            (Request::post("https://hysteria/auth"), 233),
            (Request::get("https://hysteria/other"), 404),
        ] {
            let mut request = sender
                .send_request(request.body(()).unwrap())
                .await
                .unwrap();
            request.finish().await.unwrap();
            let response = request.recv_response().await.unwrap();
            assert_eq!(response.status(), expected);
            if expected == 233 {
                assert_eq!(response.headers()["hysteria-udp"], "true");
            }
        }
        let (mut stalled, _rx) = conn.open_bi().await.unwrap();
        stalled.write_all(&[0xc0]).await.unwrap();
        for bytes in [&[0x44][..], &[0x00], &[0x44, 0x02], &[0x80, 0, 1]] {
            let (mut tx, _rx) = conn.open_bi().await.unwrap();
            tx.write_all(bytes).await.unwrap();
            tx.finish().unwrap();
        }
        for len in 0..4 {
            conn.send_datagram(Bytes::from(vec![1; len])).unwrap();
        }
        let (mut tx, _rx) = conn.open_bi().await.unwrap();
        // Valid 4-byte encoding of 0x401; do not consume the next byte.
        tx.write_all(b"\x80\x00\x04\x01x").await.unwrap();
        let mut tcp = listener.accept().await.unwrap();
        assert!(tcp.hysteria_datagram().is_none());
        assert_eq!(tcp.read_u8().await.unwrap(), b'x');
        conn.send_datagram(Bytes::from_static(b"\x12\x34\x56\x78body"))
            .unwrap();
        let mut udp = listener.accept().await.unwrap();
        assert_eq!(udp.hysteria_datagram().unwrap().session_id, 0x12345678);
        udp.write_all(b"xxxxanswer").await.unwrap();
        assert_eq!(
            conn.read_datagram().await.unwrap(),
            &b"\x12\x34\x56\x78answer"[..]
        );
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_auth_headers_and_string_masquerade() {
    timeout(LIMIT, async {
        let (mut server, client) = pair(Config {
            masq_type: "String".into(),
            masq_string: "cover page".into(),
            masq_string_status_code: 418,
            masq_string_headers: [
                ("x-cover".into(), "yes".into()),
                ("X-Cover".into(), "replaced".into()),
                ("Content-Type".into(), "application/custom".into()),
                ("Content-Length".into(), "10".into()),
                ("Connection".into(), "close".into()),
            ]
            .into(),
            ..settings("secret")
        });
        server.quic_params = Some(QuicParams {
            brutal_down: 2_000_000,
            ..Default::default()
        });
        let mut listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let url = "https://hysteria/auth";
        for req in [
            Request::get(url).header("hysteria-auth", "secret"),
            Request::post("https://other/auth").header("hysteria-auth", "secret"),
            Request::post("https://hysteria/other").header("hysteria-auth", "secret"),
            Request::post(url),
            Request::post(url).header("hysteria-auth", "wrong"),
            Request::post(url)
                .header("hysteria-auth", "secret")
                .header("hysteria-auth", "other"),
        ] {
            let resp = h3(addr, &client, req.body(Bytes::new()).unwrap()).await;
            assert_eq!(resp.status(), 418);
            assert_eq!(resp.headers()["x-cover"], "yes");
            assert_eq!(resp.headers().get_all("x-cover").iter().count(), 1);
            assert_eq!(resp.headers()["content-type"], "application/custom");
            assert_eq!(resp.headers()["content-length"], "10");
            assert!(!resp.headers().contains_key("connection"));
            assert_eq!(resp.body(), b"cover page");
            assert!(!resp.headers().contains_key("hysteria-udp"));
        }
        let req = Request::post(url)
            .header("hysteria-auth", "secret")
            .header("hysteria-cc-rx", "999999999999999999999")
            .body(Bytes::new())
            .unwrap();
        let resp = h3(addr, &client, req).await;
        assert_eq!(resp.status(), 233);
        assert_eq!(resp.headers()["hysteria-cc-rx"], "2000000");
        assert_eq!(resp.headers()["hysteria-udp"], "false");
        let padding = resp.headers()["hysteria-padding"].as_bytes();
        assert!((256..2048).contains(&padding.len()));
        assert!(padding.iter().all(u8::is_ascii_alphanumeric));
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_wire_is_post_then_an_unframed_quic_stream() {
    timeout(LIMIT, async {
        let (server, mut client) = pair(settings("opaque-token"));
        let material = tls_config(&server).certificate.remove(0);
        #[allow(deprecated)]
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![material.certificate.into()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(material.key).into(),
        )
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(tls)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let registry = TransportRegistry::new();
        client.quic_params = Some(QuicParams {
            brutal_down: 8_000_000,
            ..Default::default()
        });
        let send = async {
            let mut stream = registry
                .dial(dial(endpoint.local_addr().unwrap(), client))
                .await
                .unwrap();
            stream.write_all(b"one").await.unwrap();
            stream.write_all(b"two").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let receive = async {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            // ChromeParrot is on by default and advertises Chrome's 65536
            // DATAGRAM frame limit even when the peer is unmodified Quinn.
            assert!(conn.max_datagram_size().is_some());
            let mut h3 =
                h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone()))
                    .await
                    .unwrap();
            let (request, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(request.method(), "POST");
            assert_eq!(request.uri(), "https://hysteria/auth");
            assert_eq!(request.headers()["hysteria-auth"], "opaque-token");
            assert_eq!(request.headers()["hysteria-cc-rx"], "8000000");
            assert!(!request.headers().contains_key("hysteria-cc-tx"));
            let padding = request.headers()["hysteria-padding"].as_bytes();
            assert!((256..2048).contains(&padding.len()));
            assert!(padding.iter().all(u8::is_ascii_alphanumeric));
            assert!(stream.recv_data().await.unwrap().is_none());
            stream
                .send_response(
                    Response::builder()
                        .status(233)
                        .header("hysteria-udp", "false")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.finish().await.unwrap();
            let (_tx, mut rx) = conn.accept_bi().await.unwrap();
            assert_eq!(rx.read_to_end(100).await.unwrap(), b"\x44\x01onetwo");
        };
        tokio::join!(send, receive);
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn file_masquerade_stays_beneath_root() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("site");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), "welcome").unwrap();
        std::fs::write(dir.path().join("private"), "private").unwrap();
        std::os::unix::fs::symlink("../private", root.join("link")).unwrap();
        let (server, client) = pair(Config {
            masq_type: "file".into(),
            masq_file: root.to_str().unwrap().into(),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        for path in ["/", "/%2e%2e/private", "/link", "/unknown"] {
            let req = Request::get(format!("https://example.test{path}"))
                .body(Bytes::new())
                .unwrap();
            let resp = h3(addr, &client, req).await;
            if path == "/" {
                assert_eq!(resp.status(), 200);
                assert_eq!(resp.body(), b"welcome");
            } else {
                assert_eq!(resp.status(), 404);
                assert_eq!(resp.body(), b"404 page not found\n");
            }
        }
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn file_masquerade_directories_redirects_and_sniffing() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("a b/sub")).unwrap();
        std::fs::write(root.join("a b/Z:'?&#\"<>"), "test").unwrap();
        std::fs::write(root.join("a b/ä #"), "test").unwrap();
        std::fs::write(root.join("index.html"), "welcome").unwrap();
        std::fs::write(root.join("magic"), b"\x89PNG\r\n\x1a\n").unwrap();
        std::fs::write(root.join("markup"), b" \t<hTmL>").unwrap();
        let (server, client) = pair(Config {
            masq_type: "file".into(),
            masq_file: root.to_str().unwrap().into(),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let get = |path: &str| {
            Request::get(format!("https://example.test{path}"))
                .body(Bytes::new())
                .unwrap()
        };
        for (path, location) in [
            ("/index.html?x=1", "./?x=1"),
            ("/absent/index%2Ehtml", "./"),
            ("/a%20b?x=%2F", "a b/?x=%2F"),
            ("/magic/", "../magic"),
        ] {
            let r = h3(addr, &client, get(path)).await;
            assert_eq!(r.status(), 301);
            assert_eq!(r.headers()["location"], location);
            assert_eq!(r.headers()["content-length"], "0");
            assert!(r.body().is_empty());
        }
        for path in ["/missing", "/%00", "/a%20b%2findex.html", "/invalid%zz"] {
            let r = h3(addr, &client, get(path)).await;
            assert_eq!(r.status(), 404);
            assert_eq!(r.headers()["x-content-type-options"], "nosniff");
            assert_eq!(r.body(), b"404 page not found\n");
        }
        for (path, kind) in [
            ("/", "text/html; charset=utf-8"),
            ("/../a%20b//../magic", "image/png"),
            ("/markup", "text/html; charset=utf-8"),
        ] {
            let r = h3(addr, &client, get(path)).await;
            assert_eq!(r.status(), 200);
            assert_eq!(r.headers()["content-type"], kind);
        }
        let r = h3(addr, &client, get("/a%20b/")).await;
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.body(),
            concat!(
                "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
                "<a href=\"./Z:%27%3F&%23%22%3C%3E\">Z:&#39;?&amp;#&#34;&lt;&gt;</a>\n",
                "<a href=\"sub/\">sub/</a>\n",
                "<a href=\"%C3%A4%20%23\">ä #</a>\n</pre>\n"
            )
            .as_bytes()
        );
        let mut req = get("/a%20b/");
        req.headers_mut()
            .insert("if-modified-since", r.headers()["last-modified"].clone());
        let r = h3(addr, &client, req).await;
        assert_eq!(r.status(), 304);
        assert!(!r.headers().contains_key("last-modified"));
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn file_masquerade_cancellation_and_truncation_are_stream_local() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(dir.path().join("sparse")).unwrap();
        file.set_len(64 << 20).unwrap();
        let (server, client) = pair(Config {
            masq_type: "file".into(),
            masq_file: dir.path().to_str().unwrap().into(),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let (_endpoint, conn) = quic(ip(listener.local_addr()), &client).await;
        let (_driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        for cancel in [true, false] {
            let request = Request::get("https://example.test/sparse")
                .body(())
                .unwrap();
            let mut stream = sender.send_request(request).await.unwrap();
            stream.finish().await.unwrap();
            let r = stream.recv_response().await.unwrap();
            assert_eq!(r.headers()["content-length"], "67108864");
            assert!(stream.recv_data().await.unwrap().is_some());
            if cancel {
                stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            } else {
                file.set_len(0).unwrap();
                loop {
                    match stream.recv_data().await {
                        Ok(Some(_)) => (),
                        Err(_) => break,
                        Ok(None) => panic!("short file completed without a reset"),
                    }
                }
            }
        }
        let request = Request::get("https://example.test/sparse")
            .header("range", "bytes=1-")
            .body(())
            .unwrap();
        let mut stream = sender.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-length"], "0");
        assert!(stream.recv_data().await.unwrap().is_none());
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn file_masquerade_serve_content_ranges_and_conditions() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("test.txt"), "0123456789").unwrap();
        let big = vec![b'x'; 5 * 1024 * 1024 + 1];
        std::fs::write(dir.path().join("big"), &big).unwrap();
        let (server, client) = pair(Config {
            masq_type: "file".into(),
            masq_file: dir.path().to_str().unwrap().into(),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let addr = ip(listener.local_addr());
        let r = h3(
            addr,
            &client,
            Request::get("https://example.test/big")
                .body(Bytes::new())
                .unwrap(),
        )
        .await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["content-length"], big.len().to_string());
        assert_eq!(r.body(), &big);
        let request = |method: &str, headers: &[(&str, &str)]| {
            let mut req = Request::builder()
                .method(method)
                .uri("https://example.test/test.txt");
            for &(name, value) in headers {
                req = req.header(name, value);
            }
            h3(addr, &client, req.body(Bytes::new()).unwrap())
        };
        let r = request("HEAD", &[]).await;
        assert_eq!(r.headers()["content-length"], "10");
        assert!(r.body().is_empty());
        let modified = r.headers()["last-modified"].to_str().unwrap();
        let old = "Sun, 09 Sep 2001 01:46:40 GMT";
        for (method, key, value, status) in [
            ("GET", "if-modified-since", modified, 304),
            ("HEAD", "if-none-match", "*", 304),
            ("PUT", "if-none-match", "*", 412),
            ("GET", "if-match", "\"x\"", 412),
            ("GET", "if-match", "*", 200),
            ("GET", "if-unmodified-since", old, 412),
            ("POST", "if-modified-since", modified, 200),
        ] {
            let r = request(method, &[(key, value)]).await;
            assert_eq!(r.status(), status);
            if status != 200 {
                assert!(r.body().is_empty());
                assert!(!r.headers().contains_key("content-type"));
                assert_eq!(r.headers().contains_key("content-length"), status == 412);
            }
        }
        for (v, status, body) in [
            (old, 200, "0123456789"),
            (modified, 206, "89"),
            ("\"tag\"", 200, "0123456789"),
        ] {
            let r = request("GET", &[("range", "bytes=-2"), ("if-range", v)]).await;
            assert_eq!(r.status(), status);
            assert_eq!(r.body(), body.as_bytes());
        }
        for method in ["HEAD", "GET", "POST"] {
            let r = request(method, &[("range", "bytes=1-3")]).await;
            assert_eq!(r.status(), 206);
            assert_eq!(r.headers()["content-range"], "bytes 1-3/10");
            assert_eq!(r.headers()["accept-ranges"], "bytes");
            assert_eq!(r.headers()["content-length"], "3");
            assert_eq!(
                r.body(),
                if method == "HEAD" {
                    b"".as_slice()
                } else {
                    b"123"
                }
            );
        }
        for (range, msg) in [
            ("bytes=99-", "invalid range: failed to overlap\n"),
            ("bytes=4-1", "invalid range\n"),
        ] {
            let r = request("GET", &[("range", range)]).await;
            assert_eq!(r.status(), 416);
            assert_eq!(r.body(), msg.as_bytes());
            assert!(!r.headers().contains_key("last-modified"));
            if range == "bytes=99-" {
                assert_eq!(r.headers()["content-range"], "bytes */10");
            } else {
                assert!(!r.headers().contains_key("content-range"));
            }
        }
        let r = request("HEAD", &[("range", "bytes=99-")]).await;
        assert_eq!(r.status(), 416);
        assert_eq!(
            r.headers()["content-length"],
            "invalid range: failed to overlap\n".len().to_string()
        );
        assert!(r.body().is_empty());
        let r = request("GET", &[("range", "bytes=0-8,0-5")]).await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.body(), b"0123456789");
        let r = request("GET", &[("range", "bytes=0-1,4-5")]).await;
        let boundary = r.headers()["content-type"]
            .to_str()
            .unwrap()
            .strip_prefix("multipart/byteranges; boundary=")
            .unwrap();
        assert_eq!(r.status(), 206);
        assert_eq!(boundary.len(), 60);
        assert_eq!(r.headers()["content-length"], "346");
        let part = |range: &str, data: &str| {
            let kind = "text/plain; charset=utf-8";
            let line = format!("Content-Range: bytes {range}/10");
            format!("--{boundary}\r\n{line}\r\nContent-Type: {kind}\r\n\r\n{data}\r\n")
        };
        assert_eq!(
            r.body(),
            format!(
                "{}{}--{boundary}--\r\n",
                part("0-1", "01"),
                part("4-5", "45")
            )
            .as_bytes()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_masquerade_forwards_put_to_fixed_origin() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (server, client) = pair(Config {
            masq_type: "proxy".into(),
            masq_url: format!("http://{origin_addr}/base//?a=b"),
            masq_url_x_forwarded: true,
            masq_url_rewrite_host: true,
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let req = Request::put("https://example.test//page?x=y")
            .header("x-forwarded-for", "fake")
            .header("content-length", "7")
            .body(Bytes::from_static(b"content"))
            .unwrap();
        let serve = async {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut bytes = vec![];
            while !bytes.ends_with(b"\r\n\r\ncontent") {
                bytes.push(socket.read_u8().await.unwrap());
            }
            let req = String::from_utf8(bytes).unwrap();
            assert!(req.starts_with("PUT /base///page?a=b&x=y HTTP/1.1\r\n"));
            assert!(req.contains(&format!("host: {origin_addr}\r\n")));
            assert!(req.contains("x-forwarded-host: example.test\r\n"));
            assert!(req.contains("x-forwarded-for: 127.0.0.1\r\n"));
            assert!(!req.contains("fake"));
            socket
                .write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close, x-hop\r\nX-Hop: no\r\n\r\nok",
                )
                .await
                .unwrap();
        };
        let (_, resp) = tokio::join!(serve, h3(ip(listener.local_addr()), &client, req));
        assert_eq!(resp.status(), 201);
        assert_eq!(resp.body(), b"ok");
        assert!(!resp.headers().contains_key("connection"));
        assert!(!resp.headers().contains_key("x-hop"));
    })
    .await
    .unwrap();
}

// Keep the request half open so the test can inspect the STOP_SENDING code.
async fn raw_h3_request(
    conn: &quinn::Connection,
    request: Request<&'static [u8]>,
) -> (quinn::SendStream, quinn::RecvStream) {
    let (parts, body) = request.into_parts();
    let headers =
        Header::request(parts.method, parts.uri, parts.headers, parts.extensions).unwrap();
    raw_h3_headers(conn, headers, body).await
}

async fn raw_h3_headers(
    conn: &quinn::Connection,
    headers: impl IntoIterator<Item = h3::qpack::HeaderField>,
    body: &'static [u8],
) -> (quinn::SendStream, quinn::RecvStream) {
    let mut block = BytesMut::new();
    h3::qpack::encode_stateless(&mut block, headers).unwrap();
    let mut wire = BytesMut::new();
    let block = block.freeze();
    Frame::<Bytes>::Headers(block.clone()).encode(&mut wire);
    wire.extend_from_slice(&block);
    if !body.is_empty() {
        Frame::Data(Bytes::from_static(body)).encode(&mut wire);
        wire.extend_from_slice(body);
    }
    let (mut tx, rx) = conn.open_bi().await.unwrap();
    tx.write_all(&wire).await.unwrap();
    (tx, rx)
}

async fn expect_bad_gateway(mut rx: quinn::RecvStream) {
    // EOF after one HEADERS frame: no 101 headers, DATA or reset.
    let mut wire = Bytes::from(rx.read_to_end(1024).await.unwrap());
    let Frame::Headers(mut block) = Frame::decode(&mut wire).unwrap() else {
        panic!("expected response headers");
    };
    assert!(wire.is_empty());
    let fields = h3::qpack::decode_stateless(&mut block, 1024)
        .unwrap()
        .fields;
    let (status, headers) = Header::try_from(fields)
        .unwrap()
        .into_response_parts()
        .unwrap();
    assert_eq!(status, 502);
    assert_eq!(headers.len(), 2);
    assert_eq!(headers["content-length"], "0");
    assert!(httpdate::parse_http_date(headers["date"].to_str().unwrap()).is_ok());
}

#[tokio::test]
async fn proxy_masquerade_rejects_connect_without_reading_or_dialing() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (server, client) = pair(Config {
            masq_type: "proxy".into(),
            masq_url: format!("http://{}", origin.local_addr().unwrap()),
            ..settings("secret")
        });
        let mut ctx = bind(server);
        let (errors, mut logged) = tokio::sync::mpsc::unbounded_channel();
        ctx.hysteria_masquerade_error = Some(Arc::new(move |error| {
            errors.send(error.to_string()).unwrap()
        }));
        let listener = TransportRegistry::new().listen(ctx).await.unwrap();
        let (_endpoint, conn) = quic(ip(listener.local_addr()), &client).await;
        let (_driver, _sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        for (length, code) in [
            (None, Code::H3_REQUEST_CANCELLED),
            (Some("0"), Code::H3_NO_ERROR),
            (Some("4"), Code::H3_REQUEST_CANCELLED),
        ] {
            let mut request = Request::connect("example.test:443");
            let mut data = &b""[..];
            if let Some(length) = length {
                request = request.header("content-length", length);
                if length == "4" {
                    data = b"test";
                }
            }
            let (tx, rx) = raw_h3_request(&conn, request.body(data).unwrap()).await;
            expect_bad_gateway(rx).await;
            assert_eq!(
                tx.stopped().await.unwrap().unwrap().into_inner(),
                code.value()
            );
            assert_eq!(
                logged.try_recv().unwrap(),
                "client sent unsupported CONNECT request"
            );
        }
        let request = Request::connect("https://example.test/websocket")
            .extension(h3::ext::Protocol::WEBSOCKET)
            .body(&b""[..])
            .unwrap();
        let (tx, rx) = raw_h3_request(&conn, request).await;
        expect_bad_gateway(rx).await;
        assert_eq!(
            tx.stopped().await.unwrap().unwrap().into_inner(),
            Code::H3_REQUEST_CANCELLED.value()
        );
        assert_eq!(
            logged.try_recv().unwrap(),
            "client sent unsupported CONNECT request"
        );
        let fields = [
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "example.test"),
            (":path", "/custom"),
            (":protocol", "example-protocol"),
        ]
        .map(h3::qpack::HeaderField::from);
        let (tx, rx) = raw_h3_headers(&conn, fields, b"").await;
        expect_bad_gateway(rx).await;
        assert_eq!(
            tx.stopped().await.unwrap().unwrap().into_inner(),
            Code::H3_REQUEST_CANCELLED.value()
        );
        assert_eq!(
            logged.try_recv().unwrap(),
            "client sent unsupported CONNECT request"
        );
        assert!(
            timeout(Duration::from_millis(50), origin.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_masquerade_rejects_http1_upgrade_fields_on_h3() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (server, client) = pair(Config {
            masq_type: "proxy".into(),
            masq_url: format!("http://{}", origin.local_addr().unwrap()),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let (_endpoint, conn) = quic(ip(listener.local_addr()), &client).await;
        let (_driver, _sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let message_error = quinn::VarInt::from_u64(Code::H3_MESSAGE_ERROR.value()).unwrap();
        for fields in [
            &[("connection", "Upgrade"), ("upgrade", "websocket")][..],
            &[("upgrade", "websocket")],
            &[("connection", "x-cover")],
        ] {
            let mut request = Request::post("https://example.test/upgrade")
                .header("content-length", "4")
                .header("x-cover", "yes");
            for &(name, value) in fields {
                request = request.header(name, value);
            }
            let (tx, mut rx) = raw_h3_request(&conn, request.body(&b"test"[..]).unwrap()).await;
            assert!(matches!(
                rx.read_to_end(1024).await,
                Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) if code == message_error
            ));
            assert_eq!(tx.stopped().await.unwrap(), Some(message_error));
        }
        assert!(timeout(Duration::from_millis(50), origin.accept()).await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_masquerade_rejects_origin_101_and_forwards_normal_response() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (server, client) = pair(Config {
            masq_type: "proxy".into(),
            masq_url: format!("http://{}", origin.local_addr().unwrap()),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let (_endpoint, conn) = quic(ip(listener.local_addr()), &client).await;
        let (_driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let exchange = async {
            for (length, data, stop) in [
                ("4", &b"a"[..], Code::H3_REQUEST_CANCELLED),
                ("0", &b""[..], Code::H3_NO_ERROR),
            ] {
                let request = Request::post("https://example.test/switch")
                    .header("x-cover", "yes")
                    .header("content-length", length)
                    .body(data)
                    .unwrap();
                let (tx, rx) = raw_h3_request(&conn, request).await;
                expect_bad_gateway(rx).await;
                assert_eq!(
                    timeout(Duration::from_secs(2), tx.stopped())
                        .await
                        .expect("101 did not stop the open upload")
                        .unwrap()
                        .unwrap()
                        .into_inner(),
                    stop.value()
                );
            }

            let mut stream = sender
                .send_request(Request::get("https://example.test/normal").body(()).unwrap())
                .await
                .unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), 201);
            assert_eq!(response.headers()["x-cover"], "normal");
            let mut body = Vec::new();
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                body.extend(data.copy_to_bytes(data.remaining()));
            }
            assert_eq!(body, b"ok");
        };
        let serve = async {
            for length in ["4", "0"] {
                let (mut socket, _) = origin.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with("POST /switch HTTP/1.1\r\n"));
                assert!(request.contains("\r\nx-cover: yes\r\n"));
                assert!(request.contains(&format!("\r\ncontent-length: {length}\r\n")));
                assert!(!request.contains("\r\nupgrade:"));
                if length == "4" {
                    assert_eq!(socket.read_u8().await.unwrap(), b'a');
                }
                socket
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Cover: hidden\r\n\r\nupgraded",
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    timeout(Duration::from_secs(2), socket.read(&mut [0]))
                        .await
                        .expect("origin connection remained open after rejecting 101")
                        .unwrap(),
                    0
                );
            }

            let (mut socket, _) = origin.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /normal HTTP/1.1\r\n"));
            socket
                .write_all(b"HTTP/1.1 201 Created\r\nX-Cover: normal\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        };
        tokio::join!(exchange, serve);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_masquerade_cancels_origin_when_client_abandons_response() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (server, client) = pair(Config {
            masq_type: "proxy".into(),
            masq_url: format!("http://{}", origin.local_addr().unwrap()),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let (_endpoint, conn) = quic(ip(listener.local_addr()), &client).await;
        let (_driver, _sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let request = Request::post("https://example.test/stream")
            .header("content-length", "4")
            .body(&b"a"[..])
            .unwrap();
        let (tx, mut rx) = raw_h3_request(&conn, request).await;
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(socket.read_u8().await.unwrap());
        }
        assert_eq!(socket.read_u8().await.unwrap(), b'a');
        let cancelled = quinn::VarInt::from_u64(Code::H3_REQUEST_CANCELLED.value()).unwrap();
        rx.stop(cancelled).unwrap();
        assert_eq!(tx.stopped().await.unwrap(), Some(cancelled));
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_masquerade_streams_request_and_response() {
    timeout(LIMIT, async {
        const CHUNK: usize = 32 * 1024;
        const COUNT: usize = 160;
        let payload = Bytes::from(vec![b'x'; CHUNK]);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (server, client) = pair(Config {
            masq_type: "proxy".into(),
            masq_url: format!("http://{origin_addr}"),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let (_endpoint, conn) = quic(ip(listener.local_addr()), &client).await;
        let (_driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let (request_started, read_started) = tokio::sync::oneshot::channel();
        let (response_started, continue_response) = tokio::sync::oneshot::channel();
        let exchange = async {
            let mut stream = sender
                .send_request(
                    Request::post("https://example.test/stream")
                        .header("content-length", CHUNK * COUNT)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.send_data(payload.clone()).await.unwrap();
            // The origin must receive DATA before it can read the entire upload.
            read_started.await.unwrap();
            for _ in 1..COUNT {
                stream.send_data(payload.clone()).await.unwrap();
            }
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                response.headers()["content-length"],
                (CHUNK * COUNT).to_string()
            );
            let first = stream.recv_data().await.unwrap().unwrap();
            let mut received = first.remaining();
            // The origin waits for this acknowledgement before sending the rest.
            response_started.send(()).unwrap();
            while let Some(data) = stream.recv_data().await.unwrap() {
                received += data.remaining();
            }
            assert_eq!(received, CHUNK * COUNT);
        };
        let serve = async {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(socket.read_u8().await.unwrap());
            }
            let mut buf = vec![0; CHUNK];
            socket.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, payload);
            request_started.send(()).unwrap();
            for _ in 1..COUNT {
                socket.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, payload);
            }
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        CHUNK * COUNT
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            socket.write_all(&payload).await.unwrap();
            continue_response.await.unwrap();
            for _ in 1..COUNT {
                socket.write_all(&payload).await.unwrap();
            }
        };
        tokio::join!(exchange, serve);
        drop(origin);
        let request = Request::get("https://example.test/")
            .body(Bytes::new())
            .unwrap();
        assert_eq!(
            h3(ip(listener.local_addr()), &client, request)
                .await
                .status(),
            502
        );
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn proxy_masquerade_unix_rewrites_url_and_reuses_origin_connection() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let path = dir.path().join("cover origin.sock");
        let origin = tokio::net::UnixListener::bind(&path).unwrap();
        let escaped = path.to_str().unwrap().replace(' ', "%20");
        for (url, rewrite) in [
            (format!("unix://ignored{escaped}?not=forwarded"), true),
            (format!("{escaped}?not=forwarded"), false),
        ] {
            let (server, client) = pair(Config {
                masq_type: "proxy".into(),
                masq_url: url,
                masq_url_rewrite_host: rewrite,
                masq_url_x_forwarded: rewrite,
                ..settings("secret")
            });
            let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
            let cover = async {
                for method in ["DELETE", "OPTIONS"] {
                    let body = if method == "DELETE" {
                        Bytes::from_static(b"test")
                    } else {
                        Bytes::new()
                    };
                    let req = Request::builder()
                        .method(method)
                        .uri("https://cover.example:443/a%2Fb//?q=x%20y")
                        .header("forwarded", "fake")
                        .header("x-forwarded-host", "fake")
                        .body(body)
                        .unwrap();
                    let resp = h3(ip(listener.local_addr()), &client, req).await;
                    assert_eq!(resp.status(), 202);
                    assert_eq!(resp.headers()["x-origin"], "unix");
                    assert_eq!(resp.body(), b"hello");
                }
            };
            let serve = async {
                let (mut socket, _) = origin.accept().await.unwrap();
                for method in ["DELETE", "OPTIONS"] {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(socket.read_u8().await.unwrap());
                    }
                    let request = String::from_utf8(request).unwrap();
                    assert!(request.starts_with(&format!("{method} /a%2Fb//?q=x%20y HTTP/1.1\r\n")));
                    assert!(!request.contains("fake"));
                    if method == "DELETE" {
                        assert!(request.contains("\r\ntransfer-encoding: chunked\r\n"));
                        let mut body = [0; 14];
                        socket.read_exact(&mut body).await.unwrap();
                        assert_eq!(&body, b"4\r\ntest\r\n0\r\n\r\n");
                    }
                    if rewrite {
                        assert!(request.contains("\r\nhost: localhost\r\n"));
                        assert!(request.contains("\r\nx-forwarded-host: cover.example:443\r\n"));
                        assert!(request.contains("\r\nx-forwarded-proto: https\r\n"));
                        assert!(request.contains("\r\nx-forwarded-for: 127.0.0.1\r\n"));
                    } else {
                        assert!(request.contains("\r\nhost: cover.example:443\r\n"));
                        assert!(!request.contains("forwarded"));
                    }
                    socket
                        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 5\r\nX-Origin: unix\r\n\r\nhello")
                        .await
                        .unwrap();
                }
            };
            tokio::join!(cover, serve);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_masquerade_gzip_and_framing() {
    use std::io::Write;
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (server, client) = pair(Config {
            masq_type: "proxy".into(),
            masq_url: format!("http://{}", origin.local_addr().unwrap()),
            ..settings("secret")
        });
        let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let plain = vec![b'x'; 200_000];
        gzip.write_all(&plain).unwrap();
        let encoded = gzip.finish().unwrap();
        for (method, status, ae, range) in [
            ("GET", 200, None, false),
            ("GET", 200, Some("gzip"), false),
            ("GET", 200, None, true),
            ("HEAD", 200, None, false),
            ("GET", 204, None, false),
            ("GET", 304, None, false),
        ] {
            let mut req = Request::builder()
                .method(method)
                .uri("https://cover.example/")
                .header("forwarded", "bad")
                .header("te", "trailers");
            if let Some(ae) = ae {
                req = req.header("accept-encoding", ae);
            }
            if range {
                req = req.header("range", "bytes=0-");
            }
            let serve = async {
                let (mut socket, _) = origin.accept().await.unwrap();
                let headers = read_headers(&mut socket).await;
                assert_eq!(
                    headers.contains("\r\naccept-encoding: gzip\r\n"),
                    method != "HEAD" && !range
                );
                assert!(headers.contains("\r\nte: trailers\r\n"));
                assert!(!headers.contains("user-agent:"));
                assert!(!headers.contains("forwarded"));
                let coding = "Connection: close\r\nContent-Encoding: gzip";
                let head = format!(
                    "HTTP/1.1 {status} Cover\r\n{coding}\r\nContent-Length: {}\r\n\r\n",
                    encoded.len()
                );
                socket.write_all(head.as_bytes()).await.unwrap();
                if method != "HEAD" && status == 200 {
                    socket.write_all(&encoded).await.unwrap();
                }
            };
            let (_, r) = tokio::join!(
                serve,
                h3(
                    ip(listener.local_addr()),
                    &client,
                    req.body(Bytes::new()).unwrap()
                )
            );
            assert_eq!(r.status(), status);
            if status == 204 {
                assert!(r.body().is_empty());
                assert!(!r.headers().contains_key("content-length"));
            } else if status == 304 || method == "HEAD" {
                assert!(r.body().is_empty());
                assert_eq!(r.headers()["content-length"], encoded.len().to_string());
            } else if range || ae.is_some() {
                assert_eq!(r.body(), &encoded);
                assert_eq!(r.headers()["content-encoding"], "gzip");
            } else {
                assert_eq!(r.body(), &plain);
                assert!(!r.headers().contains_key("content-encoding"));
                assert!(!r.headers().contains_key("content-length"));
            }
        }
    })
    .await
    .unwrap();
}

async fn read_headers(socket: &mut tokio::net::TcpStream) -> String {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(socket.read_u8().await.unwrap());
    }
    String::from_utf8(request).unwrap()
}

#[tokio::test]
async fn proxy_masquerade_continue_hints_timeout_and_trailers() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (server, client) = pair(Config {
            masq_type: "proxy".into(),
            masq_url: format!("http://{}", origin.local_addr().unwrap()),
            ..settings("secret")
        });
        let mut ctx = bind(server);
        // A cover response may legitimately take longer than authentication.
        ctx.handshake_timeout = Duration::from_millis(750);
        let listener = TransportRegistry::new().listen(ctx).await.unwrap();
        let (_endpoint,conn) = quic(ip(listener.local_addr()),&client).await;
        let (_driver,mut sender) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        for respond in [true,false] {
            let exchange = async {
                let request = Request::post("https://cover.example/a")
                    .header("expect","100-continue")
                    .header("trailer","x-digest")
                    .body(()).unwrap();
                let mut stream = sender.send_request(request).await.unwrap();
                stream.send_data(Bytes::from_static(b"test")).await.unwrap();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("x-digest","ok".parse().unwrap());
                stream.send_trailers(trailers).await.unwrap();
                stream.finish().await.unwrap();
                if respond {
                    let early = stream.recv_response().await.unwrap();
                    assert_eq!(early.status(),103);
                    assert_eq!(early.headers()["link"],"</test>");
                    assert_eq!(stream.recv_response().await.unwrap().status(),100);
                }
                let response = stream.recv_response().await.unwrap();
                assert_eq!(response.status(),200);
                assert!(!response.headers().contains_key("link"));
                assert_eq!(response.headers()["trailer"],"X-Result");
                let mut data = Vec::new();
                while let Some(mut chunk)=stream.recv_data().await.unwrap(){
                    data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                }
                assert_eq!(data,b"ok");
                assert_eq!(stream.recv_trailers().await.unwrap().unwrap()["x-result"],"passed");
            };
            let serve = async {
                let (mut socket,_)=origin.accept().await.unwrap();
                let headers = read_headers(&mut socket).await;
                assert!(headers.contains("\r\nexpect: 100-continue\r\n"));
                let start = Instant::now();
                if respond {
                    assert!(timeout(Duration::from_millis(50),socket.read_u8()).await.is_err());
                    socket.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </test>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
                }
                let data=read_headers(&mut socket).await;
                if !respond {assert!(start.elapsed()>=Duration::from_millis(800));}
                assert_eq!(data,"4\r\ntest\r\n0\r\nx-digest: ok\r\n\r\n");
                let reply = concat!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n",
                    "Connection: close\r\nTrailer: X-Result\r\n\r\n2\r\nok\r\n0\r\nX-Result: passed\r\n\r\n");
                socket.write_all(reply.as_bytes()).await.unwrap();
            };
            tokio::join!(exchange,serve);
        }
    }).await.unwrap();
}

#[tokio::test]
async fn proxy_masquerade_environment_and_h2_origin() {
    // Keep process-wide environment changes out of concurrent tests.
    const CHILD: &str = "XRUST_TEST_HYSTERIA_PROXY_CHILD";
    if std::env::var_os(CHILD).is_some() {
        for secure in [false, true] {
            let (server, client) = pair(Config {
                masq_type: "proxy".into(),
                masq_url: if secure {
                    "https://origin.invalid/base".into()
                } else {
                    "http://origin.invalid/base".into()
                },
                masq_url_insecure: true,
                ..settings("secret")
            });
            let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
            let (_endpoint, conn) = quic(ip(listener.local_addr()), &client).await;
            let (_driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
            let mut stream = sender
                .send_request(
                    Request::post("https://cover.example/a%2Fb?z")
                        .header("content-length", "6")
                        .header("te", "trailers")
                        .header("proxy-authorization", "not forwarded")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream
                .send_data(Bytes::from_static(b"upload"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            if secure {
                assert_eq!(stream.recv_response().await.unwrap().status(), 103);
            }
            let r = stream.recv_response().await.unwrap();
            assert_eq!(r.status(), 200);
            let mut data = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            assert_eq!(data, b"cover");
            if secure {
                assert_eq!(
                    stream.recv_trailers().await.unwrap().unwrap()["x-result"],
                    "passed"
                );
            }
        }
        return;
    }
    timeout(LIMIT, async {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://foo:abc%20xyz@{}", proxy.local_addr().unwrap());
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "proxy_masquerade_environment_and_h2_origin",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env_remove("HTTP_PROXY")
            .env_remove("REQUEST_METHOD")
            .env("http_proxy", &url)
            .env("HTTPS_PROXY", &url)
            .env("NO_PROXY", ".bypass.test")
            .kill_on_drop(true);
        let serve = async {
            for secure in [false, true] {
                let (mut socket, _) = proxy.accept().await.unwrap();
                let headers = read_headers(&mut socket).await;
                let lower = headers.to_ascii_lowercase();
                assert!(
                    lower.contains("\r\nproxy-authorization: basic zm9vomfiyyb4exo=\r\n"),
                    "{headers}"
                );
                if !secure {
                    assert!(
                        headers.starts_with("POST http://cover.example/base/a%2Fb?z HTTP/1.1\r\n"),
                        "{headers}"
                    );
                    let mut data = [0; 6];
                    socket.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"upload");
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ncover")
                        .await
                        .unwrap();
                    continue;
                }
                assert!(headers.starts_with("CONNECT origin.invalid:443 HTTP/1.1\r\n"));
                socket
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let material = generate_simple_self_signed(vec!["origin.invalid".into()]).unwrap();
                #[allow(deprecated)]
                let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![material.cert.der().clone()],
                    rustls_pki_types::PrivatePkcs8KeyDer::from(
                        material.signing_key.serialize_der(),
                    )
                    .into(),
                )
                .unwrap();
                tls.alpn_protocols = vec![b"h2".to_vec()];
                let socket = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                    .accept(socket)
                    .await
                    .unwrap();
                assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let mut conn = h2::server::handshake(socket).await.unwrap();
                let (mut request, mut respond) = conn.accept().await.unwrap().unwrap();
                assert_eq!(request.uri(), "https://cover.example/base/a%2Fb?z");
                assert_eq!(request.headers()["accept-encoding"], "gzip");
                assert_eq!(request.headers()["te"], "trailers");
                assert!(!request.headers().contains_key("proxy-authorization"));
                assert!(!request.headers().contains_key("user-agent"));
                let mut data = Vec::new();
                let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
                while let Some(chunk) = request.body_mut().data().await {
                    data.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(data, b"upload");
                respond
                    .send_informational(Response::builder().status(103).body(()).unwrap())
                    .unwrap();
                let mut stream = respond
                    .send_response(
                        Response::builder()
                            .header("trailer", "X-Result")
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                stream
                    .send_data(Bytes::from_static(b"cover"), false)
                    .unwrap();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("x-result", "passed".parse().unwrap());
                stream.send_trailers(trailers).unwrap();
                drop(stream);
                driver.await.unwrap();
            }
        };
        let (status, _) = tokio::join!(child.status(), serve);
        assert!(status.unwrap().success());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_masquerade_https_honors_insecure_origin_setting() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let material = generate_simple_self_signed(vec!["origin.test".into()]).unwrap();
        #[allow(deprecated)]
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![material.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(material.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        for insecure in [false, true] {
            let (server, client) = pair(Config {
                masq_type: "proxy".into(),
                masq_url: format!("https://{origin_addr}/"),
                masq_url_insecure: insecure,
                ..settings("secret")
            });
            let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
            let req = Request::get("https://cover.example/")
                .body(Bytes::new())
                .unwrap();
            let serve = async {
                let (socket, _) = origin.accept().await.unwrap();
                let accepted = acceptor.accept(socket).await;
                if !insecure {
                    assert!(accepted.is_err());
                    return;
                }
                let mut socket = accepted.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await.unwrap());
                }
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            };
            let (_, response) = tokio::join!(serve, h3(ip(listener.local_addr()), &client, req));
            if insecure {
                assert_eq!(response.status(), 200);
                assert_eq!(response.body(), b"ok");
            } else {
                assert_eq!(response.status(), 502);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn string_masquerade_normalizes_response_framing() {
    timeout(LIMIT, async {
        for (code, expected, length, wire_length, expected_body) in [
            (0, 200, "invalid", Some("5"), &b"hello"[..]),
            (103, 200, "05", Some("05"), &b"hello"[..]),
            (703, 703, "1", Some("5"), &b"hello"[..]),
            (204, 204, "5", None, &b""[..]),
            (304, 304, "9", Some("9"), &b""[..]),
        ] {
            let (server, client) = pair(Config {
                masq_type: "string".into(),
                masq_string: "hello".into(),
                masq_string_status_code: code,
                masq_string_headers: [
                    ("Content-Length".into(), length.into()),
                    ("X-Large".into(), "a".repeat(17_000)),
                ]
                .into(),
                ..settings("secret")
            });
            let listener = TransportRegistry::new().listen(bind(server)).await.unwrap();
            for method in ["GET", "HEAD"] {
                let req = Request::builder()
                    .method(method)
                    .uri("https://cover.example/")
                    .body(Bytes::new())
                    .unwrap();
                let resp = h3(ip(listener.local_addr()), &client, req).await;
                assert_eq!(resp.status(), expected);
                assert_eq!(resp.headers()["x-large"].len(), 17_000);
                assert_eq!(
                    resp.headers()
                        .get("content-length")
                        .map(|v| v.to_str().unwrap()),
                    wire_length
                );
                assert_eq!(
                    resp.body(),
                    if method == "HEAD" { b"" } else { expected_body }
                );
            }
        }
    })
    .await
    .unwrap();
}
