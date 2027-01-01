use xrustcore_proto::xray::common::net::{IpOrDomain, ip_or_domain::Address};
use xrustcore_proto::xray::transport::internet::finalmask::proxyprotocol;

use super::*;

fn nested(addr: SocketAddr, settings: Config, tls: Option<TypedMessage>) -> StreamConfig {
    StreamConfig {
        protocol_name: "splithttp".into(),
        address: Some(IpOrDomain {
            address: Some(Address::Ip(vec![127, 0, 0, 1])),
        }),
        port: addr.port().into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "xhttp".into(),
            settings: Some(TypedMessage::pack(&settings)),
        }],
        security_type: tls.as_ref().map(|t| t.r#type.clone()).unwrap_or_default(),
        security_settings: tls.into_iter().collect(),
        ..Default::default()
    }
}

#[tokio::test]
async fn upload_owns_id_and_seq_but_get_has_its_own_cookie_path_host_and_padding() {
    timeout(LIMIT, async {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let down = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = up.local_addr().unwrap();
        let edge = down.local_addr().unwrap();
        let get = Config {
            session_id_placement: "cookie".into(),
            session_id_key: "sid".into(),
            seq_placement: "header".into(),
            path: "/get?q=edge".into(),
            host: "cdn.test".into(),
            x_padding_bytes: fixed(7),
            x_padding_obfs_mode: true,
            x_padding_placement: "header".into(),
            x_padding_header: "X-Pad".into(),
            headers: [("X-Edge".into(), "down".into())].into(),
            ..config("stream-one")
        };
        let mut endpoint = nested(edge, get, None);
        endpoint
            .tcpmasks
            .push(TypedMessage::pack(&proxyprotocol::Config { version: 1 }));
        let cfg = Arc::new(memory(Config {
            session_id_table: "hex".into(),
            session_id_length: fixed(12),
            seq_placement: "query".into(),
            uplink_http_method: "OPTIONS".into(),
            sc_max_each_post_bytes: fixed(3),
            download_settings: Some(endpoint),
            ..config("packet-up")
        }));
        let client = async {
            let registry = TransportRegistry::new();
            for n in 0..2 {
                let mut ctx = dial(addr, cfg.clone());
                ctx.proxy_source = Some(format!("192.0.2.1:111{n}").parse().unwrap());
                let mut stream = registry.dial(ctx).await.unwrap();
                assert_eq!(tcp(&stream.peer_addr().unwrap().unwrap()), edge);
                stream.write_all(b"abcdef").await.unwrap();
                stream.shutdown().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), n);
            }
        };
        let peer = async {
            let mut socket = None;
            for n in 0..2 {
                let mut download = BufReader::new(down.accept().await.unwrap().0);
                let mut proxy = String::new();
                download.read_line(&mut proxy).await.unwrap();
                assert_eq!(
                    proxy,
                    format!("PROXY TCP4 192.0.2.1 127.0.0.1 111{n} {}\r\n", edge.port())
                );
                let get = headers(&mut download).await;
                assert!(get.starts_with("GET /get?q=edge HTTP/1.1\r\n"));
                assert!(get.contains("host: cdn.test\r\n"));
                assert!(get.contains("x-edge: down\r\n"));
                assert!(get.contains("x-pad: XXXXXXX\r\n"));
                assert!(!get.contains("x-seq:"));
                let id = get
                    .lines()
                    .find_map(|s| s.strip_prefix("cookie: sid="))
                    .unwrap();
                assert_eq!(id.len(), 12);
                assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
                download
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                    .await
                    .unwrap();
                for (seq, bytes) in [b"abc", b"def"].iter().enumerate() {
                    if socket.is_none() {
                        socket = Some(BufReader::new(up.accept().await.unwrap().0));
                    }
                    let upload = socket.as_mut().unwrap();
                    let post = headers(upload).await;
                    let line = format!("OPTIONS /tunnel/{id}?q=one&x_seq={seq} HTTP/1.1\r\n");
                    assert!(post.starts_with(&line), "{post}");
                    assert!(post.contains("host: edge.test\r\n"));
                    assert!(post.contains("referer: http://edge.test/tunnel/?x_padding=XXXXX\r\n"));
                    assert!(!post.contains("x-edge:"));
                    let mut data = [0; 3];
                    upload.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, *bytes);
                    // Reuse across sessions, then rotate a stale h1 sender
                    // between packets without losing or replaying a sequence.
                    if n == 1 && seq == 0 {
                        let close =
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                        upload.write_all(close).await.unwrap();
                        socket = None;
                    } else {
                        upload
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                    }
                }
                download.write_u8(n).await.unwrap();
            }
        };
        tokio::join!(client, peer);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_h2_stream_limit_accounts_for_both_get_and_post() {
    timeout(LIMIT, async {
        for mode in ["stream-up", "packet-up"] {
            for limit in 1..=4 {
                let (mut server, base) = pair(
                    Config {
                        h2_params: br#"{"StrictMaxConcurrentRequests":true}"#.to_vec(),
                        ..config(mode)
                    },
                    "h2",
                );
                let mut cfg = config(mode);
                cfg.h2_params = format!(r#"{{"maxConcurrentStreams":{limit}}}"#).into_bytes();
                server.transport_settings = memory(cfg).transport_settings;
                let mut listener = listen(server).await;
                let addr = tcp(listener.local_addr());
                let registry = TransportRegistry::new();
                let first = registry.dial(dial(addr, base.clone())).await.unwrap();
                let second = registry.dial(dial(addr, base)).await.unwrap();
                let a = listener.accept().await.unwrap();
                let b = listener.accept().await.unwrap();
                let peers = [
                    tcp(&a.peer_addr().unwrap().unwrap()),
                    tcp(&b.peer_addr().unwrap().unwrap()),
                ];
                assert_eq!(peers[0] == peers[1], limit == 4);
                let packets = mode == "packet-up";
                tokio::join!(
                    echo(first, a, 131_079, packets),
                    echo(second, b, 75_321, packets)
                );
                listener.close().await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn separate_h2_h3_pools_rotate_independently_on_the_same_endpoint() {
    timeout(LIMIT, async {
        for alpn in ["h2", "h3"] {
            let (mut server, base) = pair(
                Config {
                    // GET + POST cannot share a connection even for the first dial.
                    h2_params: br#"{"MaxConcurrentStreams":1}"#.to_vec(),
                    ..config("auto")
                },
                alpn,
            );
            server.sockopt = Some(xrustcore_proto::xray::transport::internet::SocketConfig {
                trusted_x_forwarded_for: vec!["x-cdn".into()],
                ..Default::default()
            });
            let mut listener = listen(server).await;
            let addr = tcp(listener.local_addr());
            let down = Config {
                headers: [
                    ("X-Cdn".into(), "yes".into()),
                    ("X-Forwarded-For".into(), "192.0.2.1".into()),
                ]
                .into(),
                xmux: Some(XmuxConfig {
                    max_connections: fixed(1),
                    h_max_request_times: fixed(2),
                    ..Default::default()
                }),
                ..config("packet-up")
            };
            let mut upload = memory(Config {
                download_settings: Some(nested(addr, down, base.security_settings.clone())),
                xmux: Some(XmuxConfig {
                    c_max_reuse_times: fixed(1),
                    ..Default::default()
                }),
                ..config("stream-up")
            });
            upload.security_type = SecurityType::Tls;
            upload.security_settings = base.security_settings.clone();
            let profile = Arc::new(upload);
            let registry = TransportRegistry::new();
            let mut ports = vec![];
            for _ in 0..3 {
                let client = registry.dial(dial(addr, profile.clone())).await.unwrap();
                let server = listener.accept().await.unwrap();
                assert_eq!(
                    tcp(&server.peer_addr().unwrap().unwrap()),
                    "192.0.2.1:0".parse().unwrap()
                );
                assert_eq!(client.tls_info().unwrap().alpn, Some(alpn.as_bytes()));
                ports.push(tcp(&client.local_addr().unwrap().unwrap()).port());
                echo(client, server, 1_100_103, false).await;
            }
            assert_eq!(ports[0], ports[1]);
            assert_ne!(ports[1], ports[2]);
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_stream_upload_rolls_back_get_and_cancel_interrupts_both_legs() {
    timeout(LIMIT, async {
        let (server, base) = pair(config("auto"), "h2");
        let mut listener = listen(server).await;
        let addr = tcp(listener.local_addr());
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = up.local_addr().unwrap();
        let profile = Arc::new(memory(Config {
            download_settings: Some(nested(addr, config("auto"), base.security_settings.clone())),
            ..config("stream-up")
        }));
        let registry = TransportRegistry::new();
        drop(up);
        assert!(registry.dial(dial(port, profile.clone())).await.is_err());
        let mut failed = listener.accept().await.unwrap();
        assert!(failed.read_u8().await.is_err());

        let up = TcpListener::bind(port).await.unwrap();
        let ctx = dial(port, profile);
        let cancel = ctx.cancel.clone();
        let mut client = registry.dial(ctx).await.unwrap();
        assert_eq!(tcp(&client.peer_addr().unwrap().unwrap()), addr);
        assert_eq!(client.tls_info().unwrap().alpn, Some(&b"h2"[..]));
        let mut stream = listener.accept().await.unwrap();
        assert_eq!(stream.tls_info().unwrap().server_name, Some("loop.test"));
        let mut post = BufReader::new(up.accept().await.unwrap().0);
        assert!(headers(&mut post).await.starts_with("POST /tunnel/"));
        cancel.cancel();
        assert!(client.read_u8().await.is_err());
        assert!(client.write_u8(0).await.is_err());
        assert!(stream.read_u8().await.is_err());
        assert!(!matches!(post.read(&mut [0]).await, Ok(1)));
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bad_download_does_not_open_an_upload() {
    timeout(LIMIT, async {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let down = listen(memory(config("auto"))).await;
        let addr = tcp(down.local_addr());
        let mut ctx = dial(
            up.local_addr().unwrap(),
            Arc::new(memory(Config {
                download_settings: Some(nested(
                    addr,
                    Config {
                        host: "bad.test".into(),
                        ..config("auto")
                    },
                    None,
                )),
                ..config("stream-up")
            })),
        );
        ctx.destination = format!("up.test:{}", up.local_addr().unwrap().port())
            .parse()
            .unwrap();
        ctx.resolved_addr = Some("127.0.0.1".parse().unwrap());
        assert!(matches!(
            TransportRegistry::new().dial(ctx).await,
            Err(TransportError::HttpStatus(404))
        ));
        assert!(
            timeout(Duration::from_millis(50), up.accept())
                .await
                .is_err()
        );
        down.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_params_reach_both_settings_frames() {
    timeout(LIMIT, async {
        let cfg = Config {
            h2_params: br#"{
                "maxConcurrentStreams": 7,
                "MaxReadFrameSize": 32768,
                "MaxReceiveBufferPerStream": 123456,
                "MaxDecoderHeaderTableSize": 2048
            }"#
            .to_vec(),
            ..config("stream-one")
        };
        let plain = listen(memory(cfg.clone())).await;
        let (mut raw, client) = pair(cfg, "h2");
        raw.protocol_name = "raw".into();
        raw.transport_settings = None;
        let mut tls = listen(raw).await;
        let addr = tcp(tls.local_addr());
        let registry = TransportRegistry::new();
        let capture = async {
            let mut client = tls.accept().await.unwrap();
            let mut preface = [0; 24];
            client.read_exact(&mut preface).await.unwrap();
            let mut server: BoxStream =
                Box::new(TcpStream::connect(tcp(plain.local_addr())).await.unwrap());
            server.write_all(&preface).await.unwrap();
            server
                .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            for (mut peer, inbound) in [(client, false), (server, true)] {
                let (kind, _, bytes) = frame(&mut peer).await;
                assert_eq!(kind, 4);
                let (pairs, rest) = bytes.as_chunks::<6>();
                assert!(rest.is_empty());
                let settings: Vec<_> = pairs
                    .iter()
                    .map(|p| {
                        (
                            u16::from_be_bytes([p[0], p[1]]),
                            u32::from_be_bytes(p[2..].try_into().unwrap()),
                        )
                    })
                    .collect();
                if inbound {
                    assert!(settings.contains(&(3, 7)));
                    assert!(settings.contains(&(4, 123456)));
                    assert!(settings.contains(&(5, 32768)));
                } else {
                    assert_eq!(
                        settings,
                        [(1, 2048), (2, 0), (4, 123456), (5, 32768), (6, 262144)]
                    );
                }
            }
        };
        tokio::select! {
            _ = registry.dial(dial(addr, client)) => panic!("unexpected response"),
            () = capture => {}
        }
        plain.close().await;
        tls.close().await;
    })
    .await
    .unwrap();
}
