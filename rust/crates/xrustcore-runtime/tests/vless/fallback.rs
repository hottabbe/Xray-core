use tokio::{net::UdpSocket, time::sleep};
use xrustcore_proxy::vless::{PROXY_V2_SIGNATURE, connect_vless_udp};

use super::*;

const GET: &[u8] = b"GET /foo?query=1 HTTP/1.1\r\nHost: localhost\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn config(fallbacks: Value) -> Value {
    let mut handler = inbound("incoming", "vless");
    handler["settings"]["fallbacks"] = fallbacks;
    json!({"inbounds": [handler], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]})
}

async fn serve_http(origin: TcpListener, request: &[u8], reply: &[u8]) {
    let (mut stream, _) = origin.accept().await.unwrap();
    let mut received = vec![0; request.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, request);
    stream.write_all(reply).await.unwrap();
    stream.shutdown().await.unwrap();
}

async fn expect_response(mut stream: impl AsyncRead + Unpin, expected: &[u8]) {
    let mut response = vec![0; expected.len()];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response, expected);
}

#[tokio::test]
async fn http_path_routes_fragmented_requests_directly_and_preserves_valid_vless() {
    timeout(LIMIT, async {
        let default = listener().await;
        let path = listener().await;
        let upstream = listener().await;
        let default_addr = default.local_addr().unwrap();
        let path_addr = path.local_addr().unwrap();
        let mut settings = config(json!([
            {"dest": default_addr.to_string()},
            {"path": "/this-is-a-fragmented-path", "dest": path_addr.port()}
        ]));
        settings["inbounds"][0]["sniffing"] = json!({"enabled":true, "destOverride":["http"]});
        settings["outbounds"] = json!([
            {"tag": "direct", "protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}},
            {"tag": "block", "protocol": "blackhole"}
        ]);
        settings["routing"] = json!({"rules": [{
            "inboundTag": ["incoming"], "port": path_addr.port().to_string(), "outboundTag":"block"
        }]});
        let runtime = runtime(settings);
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let target = upstream.local_addr().unwrap().to_string().parse().unwrap();
        let path_request =
            b"GET /this-is-a-fragmented-path?x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n";
        tokio::join!(
            serve_http(default, GET, RESPONSE),
            serve_http(path, path_request, RESPONSE),
            echo(upstream, 1),
            async {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                stream.write_all(GET).await.unwrap();
                expect_response(stream, RESPONSE).await;
            },
            async {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                stream.write_all(&path_request[..18]).await.unwrap();
                sleep(Duration::from_millis(50)).await;
                stream.write_all(&path_request[18..]).await.unwrap();
                expect_response(stream, RESPONSE).await;
            },
            async {
                let stream = TcpStream::connect(addr).await.unwrap();
                round_trip(vless_dial(stream, ID, target).await, b"authenticated").await;
            },
        );
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_version_uuid_and_short_stream_preserve_bytes_and_half_close() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let runtime = runtime(config(
            json!([{"dest": origin.local_addr().unwrap().to_string()}]),
        ));
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let unknown_uuid = [0; 18];
        let invalid_version = [42; 32];
        let short = b"\0\x12\x34";
        let cases: [&[u8]; 3] = [&unknown_uuid, &invalid_version, short];
        let clients = async {
            for input in cases {
                let mut client = TcpStream::connect(addr).await.unwrap();
                for chunk in input.chunks(5) {
                    client.write_all(chunk).await.unwrap();
                }
                client.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(&reply[..input.len()], input);
                assert_eq!(&reply[input.len()..], b"!");
            }
        };
        tokio::join!(echo(origin, cases.len()), clients);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_dial_keeps_listener_running_and_shutdown_closes_fallback() {
    timeout(LIMIT, async {
        // A bound, non-listening TCP port stays unavailable throughout the test.
        let unavailable = tokio::net::TcpSocket::new_v4().unwrap();
        unavailable.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let origin = listener().await;
        let runtime = runtime(config(json!([
            {"path": "/foo", "dest": unavailable.local_addr().unwrap().to_string()},
            {"dest": origin.local_addr().unwrap().to_string()}
        ])));
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(GET).await.unwrap();
        match client.read_u8().await.unwrap_err().kind() {
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset => {}
            kind => panic!("unexpected fallback dial error: {kind:?}"),
        }

        let mut live = TcpStream::connect(addr).await.unwrap();
        let payload = b"GET / TCP/1.0\r\n\r\nbody";
        live.write_all(payload).await.unwrap();
        let (mut backend, _) = origin.accept().await.unwrap();
        expect_response(&mut backend, payload).await;
        runtime.shutdown().await.unwrap();
        assert_eq!(live.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(backend.read(&mut [0]).await.unwrap(), 0);
        TcpListener::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

async fn tls_fallback_client(
    addr: SocketAddr,
    key: &CertifiedKey<KeyPair>,
    name: &str,
    alpn: &[&str],
) -> Result<BoxStream, TransportError> {
    let mut tls = tls_client(key).unpack::<tls::Config>().unwrap();
    tls.server_name = name.into();
    tls.next_protocol = alpn.iter().map(|value| (*value).to_owned()).collect();
    let tls = TypedMessage::pack(&tls);
    transport_dial(
        addr,
        StreamConfig {
            security_type: tls.r#type.clone(),
            security_settings: vec![tls],
            ..Default::default()
        },
    )
    .await
}

#[tokio::test]
async fn tls_fallback_matches_negotiated_alpn_sni_and_path_with_stats_enabled() {
    timeout(LIMIT, async {
        let key =
            generate_simple_self_signed(vec!["example.com".into(), "other.test".into()]).unwrap();
        let target = listener().await;
        let default = listener().await;
        let upstream = listener().await;
        let upstream_addr = upstream.local_addr().unwrap().to_string().parse().unwrap();
        let default_addr = default.local_addr().unwrap();
        let mut settings = config(json!([
            {"dest": default_addr.to_string()},
            {"name": "example.com", "alpn": "http/1.1", "path": "/foo",
             "dest": target.local_addr().unwrap().to_string()}
        ]));
        settings["stats"] = json!({});
        settings["policy"] = json!({"system":{"statsInboundUplink":true}});
        let mut stream = tls_server(&key);
        stream["tlsSettings"]["alpn"] = json!(["h2", "http/1.1"]);
        settings["inbounds"][0]["streamSettings"] = stream;
        let runtime = runtime(settings);
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        assert!(matches!(
            tls_fallback_client(addr, &identity(), "example.com", &["http/1.1"]).await,
            Err(TransportError::TlsHandshake(_))
        ));
        let default_reply = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let defaults = async {
            for _ in 0..2 {
                let (mut stream, _) = default.accept().await.unwrap();
                expect_response(&mut stream, GET).await;
                stream.write_all(default_reply).await.unwrap();
            }
        };
        let requests = async {
            for (name, offered, negotiated, reply) in [
                ("example.com", &["http/1.1"][..], &b"http/1.1"[..], RESPONSE),
                (
                    "other.test",
                    &["http/1.1"][..],
                    &b"http/1.1"[..],
                    &default_reply[..],
                ),
                (
                    "example.com",
                    &["http/1.1", "h2"][..],
                    &b"h2"[..],
                    &default_reply[..],
                ),
            ] {
                let mut stream = tls_fallback_client(addr, &key, name, offered)
                    .await
                    .unwrap();
                assert_eq!(stream.tls_info().unwrap().alpn, Some(negotiated));
                stream.write_all(GET).await.unwrap();
                expect_response(stream, reply).await;
            }
            let stream = tls_fallback_client(addr, &key, "other.test", &["http/1.1"])
                .await
                .unwrap();
            round_trip(
                vless_dial(stream, ID, upstream_addr).await,
                b"VLESS over TLS",
            )
            .await;
        };
        tokio::join!(
            serve_http(target, GET, RESPONSE),
            defaults,
            echo(upstream, 1),
            requests
        );
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_protocol_uses_real_tcp_addresses_and_ports() {
    timeout(LIMIT, async {
        let origin = listener().await;
        for xver in 0..=2 {
            let runtime = runtime(config(json!([
                {"dest": origin.local_addr().unwrap().to_string(), "xver": xver}
            ])));
            runtime.start().await.unwrap();
            let local = runtime.local_addrs()[0].addr;
            let mut client = TcpStream::connect(local).await.unwrap();
            let source = client.local_addr().unwrap();
            let mut expected = match xver {
                1 => format!(
                    "PROXY TCP4 {} {} {} {}\r\n",
                    source.ip(),
                    local.ip(),
                    source.port(),
                    local.port()
                )
                .into_bytes(),
                2 => {
                    let mut header = PROXY_V2_SIGNATURE.to_vec();
                    header.extend_from_slice(&[0x21, 0x11, 0, 12, 127, 0, 0, 1, 127, 0, 0, 1]);
                    header.extend_from_slice(&source.port().to_be_bytes());
                    header.extend_from_slice(&local.port().to_be_bytes());
                    header
                }
                _ => Vec::new(),
            };
            expected.extend_from_slice(GET);
            client.write_all(GET).await.unwrap();
            client.shutdown().await.unwrap();
            let (mut backend, _) = origin.accept().await.unwrap();
            let mut actual = Vec::new();
            backend.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, expected);
            backend.write_all(RESPONSE).await.unwrap();
            expect_response(client, RESPONSE).await;
            runtime.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn httpupgrade_payload_falls_back_to_unix_socket() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fallback.sock");
        let origin = tokio::net::UnixListener::bind(&path).unwrap();
        let mut settings = config(json!([
            {"type": "unix", "dest": format!("unix://{}", path.display()), "path": "/foo"}
        ]));
        settings["inbounds"][0]["streamSettings"] = upgrade_json("httpupgrade", "/transport", NAME);
        let runtime = runtime(settings);
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let mut client = transport_dial(
            addr,
            upgrade_proto("httpupgrade", "/transport", NAME, "vless"),
        )
        .await
        .unwrap();
        client.write_all(GET).await.unwrap();
        let (mut backend, _) = origin.accept().await.unwrap();
        expect_response(&mut backend, GET).await;
        backend.write_all(RESPONSE).await.unwrap();
        expect_response(client, RESPONSE).await;
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fallback_keeps_standalone_udp_and_xudp_routed() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut settings = config(json!([{"dest": "127.0.0.1:9"}]));
        settings["inbounds"][0]["sniffing"] = json!({"enabled":true, "destOverride":["quic","http"]});
        settings["outbounds"] = json!([
            {"tag": "deny", "protocol": "blackhole"},
            {"tag": "udp", "protocol": "freedom", "settings": {"firewall":[{"action":"allow"}],"redirect": echo.local_addr().unwrap().to_string()}}
        ]);
        settings["routing"] = json!({"rules": [
            {"inboundTag": ["incoming"], "network": "udp", "outboundTag": "udp"}
        ]});
        let runtime = runtime(settings);
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let client = VlessClientConfig::new(ID.parse().unwrap());
        let target: Destination = "udp:127.0.0.1:1".parse().unwrap();
        let mut udp = connect_vless_udp(TcpStream::connect(addr).await.unwrap(), &client, target.clone()).await.unwrap();
        let mux = connect_vless_mux(TcpStream::connect(addr).await.unwrap(), &client).await.unwrap();
        let xudp = mux.open_udp_session_with_global_id(target.clone(), *b"fallback").await.unwrap();
        udp.send_packet(b"standalone").await.unwrap();
        let mut buf = [0; 32];
        let (size, source) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..size], b"standalone");
        echo.send_to(&buf[..size], source).await.unwrap();
        assert_eq!(udp.recv_packet().await.unwrap(), b"standalone");
        xudp.send_to(target, b"XUDP").await.unwrap();
        let (size, source) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..size], b"XUDP");
        echo.send_to(&buf[..size], source).await.unwrap();
        assert_eq!(xudp.recv_packet().await.unwrap().unwrap().1, b"XUDP"[..]);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn malformed_fallbacks_fail_during_runtime_configuration() {
    use xrustcore_proto::xray::proxy::vless::inbound::Config;

    for (entry, expected) in [
        (json!({"dest":8080, "path":"relative"}), "path"),
        (json!({"dest":8080, "xver":3}), "xver"),
        (json!({"dest":"serve-ws-none"}), "unsupported fallback type"),
        (json!({"dest":"127.0.0.1:0"}), "valid value"),
    ] {
        let error = Runtime::from_config_value(&ConfigValue::Json(config(json!([entry]))))
            .err()
            .unwrap();
        assert!(error.to_string().contains(expected), "{error}");
    }

    let mut proto = build_config_with_env(&ConfigValue::Json(config(json!([{"dest":8080}]))))
        .unwrap()
        .config;
    let settings = proto.inbound[0].proxy_settings.as_mut().unwrap();
    let mut decoded = settings.unpack::<Config>().unwrap();
    assert_eq!(decoded.fallbacks[0].dest, "localhost:8080");
    assert_eq!(decoded.fallbacks[0].r#type, "tcp");
    decoded.decryption = "encrypted".into();
    *settings = TypedMessage::pack(&decoded);
    let error = Runtime::from_proto(&proto).err().unwrap();
    assert!(
        error.to_string().contains("can not be used together"),
        "{error}"
    );
}
