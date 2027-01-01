use bytes::Bytes;
use http::{Request, StatusCode};
use tokio::net::UdpSocket;
use xrustcore_proto::xray::transport::internet::{QuicParams, SocketConfig};
use xrustcore_transport::tls::{PeerVerification, TlsVersion};

use super::*;

#[tokio::test]
async fn h3_uses_standalone_custom_scripted_noise_and_client_hop() {
    use xrustcore_proto::xray::transport::internet::finalmask::{
        header::custom::{UdpItem, UdpStandaloneConfig},
        noise, udphop,
    };

    timeout(LIMIT, async {
        let script = tempfile::Builder::new().suffix(".lua").tempfile().unwrap();
        std::fs::write(
            script.path(),
            "function HandleNoise(plan) plan:Add('noise', 10) end",
        )
        .unwrap();
        let masks = vec![
            TypedMessage::pack(&UdpStandaloneConfig {
                client: vec![UdpItem {
                    packet: b"handshake".to_vec(),
                    ..Default::default()
                }],
                server: vec![UdpItem {
                    packet: b"ack".to_vec(),
                    ..Default::default()
                }],
            }),
            TypedMessage::pack(&noise::Config {
                script: script.path().to_str().unwrap().into(),
                ..Default::default()
            }),
        ];
        let (mut server, mut client) = pair(config("stream-one"), "h3");
        server.finalmask.udp = masks.clone();
        let mut listener = listen(server).await;
        let client_masks = &mut Arc::make_mut(&mut client).finalmask.udp;
        *client_masks = masks;
        client_masks.push(TypedMessage::pack(&udphop::Config {
            local: true,
            interval_min: 5,
            interval_max: 5,
            ..Default::default()
        }));
        let mut stream = TransportRegistry::new()
            .dial(dial(tcp(listener.local_addr()), client))
            .await
            .unwrap();
        let mut peer = listener.accept().await.unwrap();
        stream.write_u8(1).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 1);
        tokio::time::sleep(Duration::from_millis(5100)).await;
        echo(stream, peer, 32 * 1024, true).await;
        let addr = tcp(listener.local_addr());
        listener.close().await;
        UdpSocket::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

fn tls_config(memory: &MemoryStreamConfig) -> tls::Config {
    memory.security_settings.as_ref().unwrap().unpack().unwrap()
}

fn set_tls(memory: &mut MemoryStreamConfig, edit: impl FnOnce(&mut tls::Config)) {
    let mut tls = tls_config(memory);
    edit(&mut tls);
    memory.security_settings = Some(TypedMessage::pack(&tls));
}

#[test]
fn fail_closed_for_invalid_tls_and_quic_options() {
    let (_, client) = pair(config("stream-one"), "h3");
    for (min, max, alpn) in [
        ("1.2", "1.2", "h3"),
        ("", "1.2", "h3"),
        ("1.3", "1.2", "h3"),
        ("", "", "h3-29"),
    ] {
        let mut bad = (*client).clone();
        set_tls(&mut bad, |tls| {
            tls.next_protocol = vec![alpn.into()];
            tls.min_version = min.into();
            tls.max_version = max.into();
        });
        assert!(bad.validate_xhttp_settings().is_err());
    }
    let mut bad = (*client).clone();
    bad.security_type = SecurityType::None;
    assert!(bad.validate_xhttp_settings().is_err());
    for q in [
        QuicParams {
            congestion: "brutal".into(),
            brutal_up: 100_000,
            ..Default::default()
        },
        QuicParams {
            congestion: "force-brutal".into(),
            ..Default::default()
        },
        QuicParams {
            init_stream_receive_window: 16383,
            max_stream_receive_window: 32768,
            ..Default::default()
        },
        QuicParams {
            max_conn_receive_window: u64::MAX,
            ..Default::default()
        },
        QuicParams {
            max_incoming_streams: -1,
            ..Default::default()
        },
        QuicParams {
            max_idle_timeout: 121,
            ..Default::default()
        },
        QuicParams {
            keep_alive_period: 1,
            ..Default::default()
        },
    ] {
        let mut invalid = (*client).clone();
        invalid.quic_params = Some(q);
        assert!(invalid.validate_xhttp_settings().is_err());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn h3_applies_udp_sockopt_on_both_carriers() {
    use xrustcore_proto::xray::transport::internet::CustomSockopt;

    timeout(LIMIT, async {
        let (mut server, mut client) = pair(config("stream-one"), "h3");
        let config = SocketConfig {
            tcp_window_clamp: 60000,
            tfo: 256,
            custom_sockopt: vec![CustomSockopt {
                network: "tcp4".into(),
                opt: "1".into(),
                value: "invalid".into(),
                r#type: "int".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        server.sockopt = Some(config.clone());
        Arc::make_mut(&mut client).sockopt = Some(config.clone());
        let mut listener = listen(server.clone()).await;
        let addr = tcp(listener.local_addr());
        let registry = TransportRegistry::new();
        let stream = registry.dial(dial(addr, client.clone())).await.unwrap();
        echo(stream, listener.accept().await.unwrap(), 100, false).await;

        server.sockopt.as_mut().unwrap().custom_sockopt[0].network = "udp4".into();
        let error = registry.listen(bind(server)).await.err().unwrap();
        assert!(error.to_string().contains("customSockopt"), "{error}");

        Arc::make_mut(&mut client)
            .sockopt
            .as_mut()
            .unwrap()
            .interface = "nonexistent-device".into();
        let error = registry.dial(dial(addr, client)).await.err().unwrap();
        assert!(
            error.to_string().contains("failed to bind to interface"),
            "{error}"
        );
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mixed_alpn_selects_tcp_and_h3_selects_only_udp() {
    timeout(LIMIT, async {
        let (mut server, mut client) = pair(config("stream-one"), "h3");
        let mut udp = listen(server.clone()).await;
        let addr = tcp(udp.local_addr());
        for memory in [&mut server, Arc::make_mut(&mut client)] {
            set_tls(memory, |tls| tls.next_protocol.push("h2".into()));
        }
        let mut ctx = bind(server);
        ctx.bind = addr.to_string().parse().unwrap();
        let registry = TransportRegistry::new();
        let mut tcp = registry.listen(ctx).await.unwrap();
        let stream = registry.dial(dial(addr, client)).await.unwrap();
        assert_eq!(stream.tls_info().unwrap().alpn, Some(&b"h2"[..]));
        echo(stream, tcp.accept().await.unwrap(), 100, false).await;
        assert!(
            timeout(Duration::from_millis(50), udp.accept())
                .await
                .is_err()
        );
        udp.close().await;
        tcp.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_policy_pins_dns_override_and_sni() {
    timeout(LIMIT, async {
        let cfg = config("stream-one");
        let (server, client) = pair(cfg.clone(), "h3");
        let mut listener = listen(server).await;
        let addr = tcp(listener.local_addr());
        let registry = TransportRegistry::new();
        let mut tls = tls_config(&client);
        let pin = ring::digest::digest(&ring::digest::SHA256, &tls.certificate[0].certificate)
            .as_ref()
            .to_vec();
        let make = |tls: &tls::Config, insecure: bool| {
            let security = TypedMessage::pack(tls);
            let mut client = MemoryStreamConfig::try_from(StreamConfig {
                protocol_name: "xhttp".into(),
                transport_settings: vec![TransportConfig {
                    protocol_name: "splithttp".into(),
                    settings: Some(TypedMessage::pack(&cfg)),
                }],
                security_type: security.r#type.clone(),
                security_settings: vec![security],
                quic_params: Some(QuicParams::default()),
                ..Default::default()
            })
            .unwrap();
            if insecure {
                client.tls.verification = PeerVerification::AllowInsecure;
            }
            let mut ctx = dial(addr, Arc::new(client));
            ctx.destination = format!("loop.test:{}", addr.port()).parse().unwrap();
            ctx.resolved_addr = Some(addr.ip());
            ctx
        };
        tls.server_name = "wrong.test".into();
        assert!(matches!(
            registry.dial(make(&tls, false)).await,
            Err(TransportError::Quic(_))
        ));
        tls.server_name.clear();
        let ca = registry.dial(make(&tls, false)).await.unwrap();
        let accepted = listener.accept().await.unwrap();
        assert_eq!(ca.tls_info().unwrap().version, TlsVersion::Tls13);
        assert_eq!(accepted.tls_info().unwrap().server_name, Some("loop.test"));
        echo(ca, accepted, 711, false).await;
        tls.certificate.clear();
        assert!(matches!(
            registry.dial(make(&tls, false)).await,
            Err(TransportError::Quic(_))
        ));
        let insecure = registry.dial(make(&tls, true)).await.unwrap();
        echo(insecure, listener.accept().await.unwrap(), 79, false).await;
        tls.pinned_peer_cert_sha256 = vec![vec![0; 32]];
        assert!(matches!(
            registry.dial(make(&tls, true)).await,
            Err(TransportError::Quic(_))
        ));
        tls.pinned_peer_cert_sha256 = vec![pin];
        let pinned = registry.dial(make(&tls, false)).await.unwrap();
        echo(pinned, listener.accept().await.unwrap(), 88, false).await;
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn small_windows_congestion_and_packet_upload_rotation() {
    timeout(LIMIT, async {
        for congestion in ["bbr", "reno", "force-brutal"] {
            let cfg = Config {
                sc_max_each_post_bytes: fixed(48117),
                xmux: Some(XmuxConfig {
                    h_max_request_times: fixed(2),
                    ..Default::default()
                }),
                ..config("packet-up")
            };
            let (mut server, mut client) = pair(cfg, "h3");
            let q = QuicParams {
                congestion: congestion.into(),
                brutal_up: 4_000_000,
                init_stream_receive_window: 16384,
                max_stream_receive_window: 32768,
                init_conn_receive_window: 16384,
                max_conn_receive_window: 32768,
                max_incoming_streams: 8,
                max_idle_timeout: 4,
                keep_alive_period: 2,
                disable_chrome_parrot: true,
                disable_gso: true,
                disable_path_mtu_discovery: true,
                ..Default::default()
            };
            server.quic_params = Some(q.clone());
            Arc::make_mut(&mut client).quic_params = Some(q);
            let mut listener = listen(server).await;
            let registry = TransportRegistry::new();
            let c = registry
                .dial(dial(tcp(listener.local_addr()), client))
                .await
                .unwrap();
            echo(c, listener.accept().await.unwrap(), 159007, true).await;
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_during_handshake_and_shutdown_with_live_streams() {
    timeout(LIMIT, async {
        let (server, client) = pair(config("stream-up"), "h3");
        let registry = TransportRegistry::new();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut ctx = dial(silent.local_addr().unwrap(), client.clone());
        let (result, ()) = tokio::join!(registry.dial(ctx.clone()), async {
            silent.recv_from(&mut [0; 1500]).await.unwrap();
            ctx.cancel.cancel();
        });
        assert!(matches!(result, Err(TransportError::Cancelled)));
        ctx.cancel = CancellationToken::new();
        ctx.timeout = Duration::from_millis(80);
        assert!(matches!(
            registry.dial(ctx).await,
            Err(TransportError::TimedOut(_))
        ));

        let cancelled = dial(silent.local_addr().unwrap(), client.clone());
        cancelled.cancel.cancel();
        assert!(matches!(
            registry.dial(cancelled).await,
            Err(TransportError::Cancelled)
        ));
        let cancelled = bind(server.clone());
        cancelled.cancel.cancel();
        assert!(matches!(
            registry.listen(cancelled).await,
            Err(TransportError::Cancelled)
        ));

        let mut listener = listen(server).await;
        let addr = tcp(listener.local_addr());
        let ctx = dial(addr, client.clone());
        let mut first = registry.dial(ctx.clone()).await.unwrap();
        let _one = listener.accept().await.unwrap();
        let mut second = registry.dial(dial(addr, client)).await.unwrap();
        let mut two = listener.accept().await.unwrap();
        assert_eq!(
            tcp(&first.local_addr().unwrap().unwrap()),
            tcp(&second.local_addr().unwrap().unwrap())
        );
        ctx.cancel.cancel();
        assert!(first.read_u8().await.is_err());
        assert!(first.write_u8(0).await.is_err());
        second.write_all(b"hi").await.unwrap();
        assert_eq!(two.read_u16().await.unwrap(), u16::from_be_bytes(*b"hi"));
        listener.close().await;
        assert!(two.read_u8().await.is_err());
        assert!(second.read_u8().await.is_err());
        let _rebound = UdpSocket::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn first_header_deadline_and_status_errors_do_not_poison_listener() {
    timeout(LIMIT, async {
        let (server, client) = pair(config("stream-one"), "h3");
        let mut ctx = bind(server);
        ctx.handshake_timeout = Duration::from_millis(750);
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(ctx).await.unwrap();
        let addr = tcp(listener.local_addr());
        let (_ep, conn) = peer::quic(addr, &client).await;
        let (mut tx, _rx) = conn.open_bi().await.unwrap();
        tx.write_all(&[0x01]).await.unwrap();
        timeout(Duration::from_secs(3), conn.closed())
            .await
            .unwrap();

        let mut wrong = (*client).clone();
        let mut settings = config("stream-one");
        settings.path = "/other".into();
        wrong.transport_settings = Some(TransportSettings::Typed(TypedMessage::pack(&settings)));
        assert!(matches!(
            registry.dial(dial(addr, Arc::new(wrong))).await,
            Err(TransportError::HttpStatus(404))
        ));

        let stream = registry.dial(dial(addr, client)).await.unwrap();
        echo(stream, listener.accept().await.unwrap(), 100, false).await;
        listener.close().await;
    })
    .await
    .unwrap();
}

type H3 = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

async fn request(sender: &mut H3, req: Request<Bytes>) -> StatusCode {
    let (parts, data) = req.into_parts();
    let mut stream = sender
        .send_request(Request::from_parts(parts, ()))
        .await
        .unwrap();
    if !data.is_empty() {
        stream.send_data(data).await.unwrap();
    }
    stream.finish().await.unwrap();
    stream.recv_response().await.unwrap().status()
}

#[tokio::test]
async fn malformed_frames_headers_and_posts_are_isolated() {
    timeout(LIMIT, async {
        let cfg = Config {
            server_max_header_bytes: 4096,
            sc_max_each_post_bytes: fixed(3),
            ..config("auto")
        };
        let (mut server, client) = pair(cfg, "h3");
        server.sockopt = Some(SocketConfig {
            trusted_x_forwarded_for: vec!["x-trust".into()],
            ..Default::default()
        });
        let mut listener = listen(server).await;
        let addr = tcp(listener.local_addr());

        let (_ep, invalid) = peer::quic(addr, &client).await;
        let (mut send, _recv) = invalid.open_bi().await.unwrap();
        // DATA before HEADERS is a connection error, not a listener error.
        send.write_all(&[0x00, 0x01, b'A']).await.unwrap();
        send.finish().unwrap();
        invalid.closed().await;

        let (_ep, conn) = peer::quic(addr, &client).await;
        assert_eq!(conn.max_datagram_size(), None);
        let (_driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let (mut slow, _reader) = conn.open_bi().await.unwrap();
        slow.write_all(&[0x01]).await.unwrap(); // incomplete HEADERS
        let url = "https://edge.test/tunnel/id/0?x_padding=XXXXX";
        for (req, expected) in [
            (
                Request::post("https://no.test/tunnel/id/0?x_padding=XXXXX"),
                404,
            ),
            (Request::post("https://edge.test/tunnel/id/0"), 400),
            (
                Request::post("https://edge.test/tunnel/%ff/0?x_padding=XXXXX"),
                400,
            ),
            (
                Request::post("https://edge.test/tunnel/id/18446744073709551616?x_padding=XXXXX"),
                400,
            ),
            (Request::post(url).header("content-length", "-1"), 400),
            (Request::post(url).header("content-length", "1"), 400),
            (Request::post(url).header("content-length", "4"), 413),
            (Request::post(url).header("te", "chunked"), 400),
            (Request::post(url).header("connection", "keep-alive"), 400),
            (Request::post(url).header("x-long", "A".repeat(4096)), 431),
        ] {
            assert_eq!(
                request(&mut sender, req.body(Bytes::new()).unwrap())
                    .await
                    .as_u16(),
                expected
            );
        }
        let data = Bytes::from_static(b"four");
        assert_eq!(
            request(&mut sender, Request::post(url).body(data).unwrap()).await,
            413
        );
        for (seq, data) in [(1, "xyz"), (0, "abc")] {
            let packet =
                Request::post(format!("https://edge.test/tunnel/id/{seq}?x_padding=XXXXX"))
                    .body(Bytes::from_static(data.as_bytes()))
                    .unwrap();
            assert_eq!(request(&mut sender, packet).await, 200);
        }
        let get = || {
            Request::get("https://edge.test/tunnel/id?x_padding=XXXXX")
                .header("x-forwarded-for", "192.0.2.1, 127.0.0.1")
                .header("x-trust", "1")
        };
        let mut stream = sender.send_request(get().body(()).unwrap()).await.unwrap();
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-padding"], "XXXXX");
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        assert_eq!(
            request(&mut sender, get().body(Bytes::new()).unwrap()).await,
            403
        );
        let mut accepted = listener.accept().await.unwrap();
        assert_eq!(
            tcp(&accepted.peer_addr().unwrap().unwrap()),
            "192.0.2.1:0".parse().unwrap()
        );
        let mut body = [0; 6];
        accepted.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"abcxyz");
        listener.close().await;
    })
    .await
    .unwrap();
}
