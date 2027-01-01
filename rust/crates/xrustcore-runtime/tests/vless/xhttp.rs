use xrustcore_proto::xray::transport::internet::splithttp;

#[path = "xhttp/download.rs"]
mod download;

use super::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ConfigValue, Destination, ID,
    JoinSet, LIMIT, NAME, ReceiverConfig, Runtime, SocketAddr, Socks5ReplyCode, StreamConfig,
    TcpListener, TcpStream, TransportError, TypedMessage, Value, build_config_with_env,
    client_stream, echo, http_connect_stream, identity, inbound, json, listener, outbound,
    round_trip, runtime, socks_dial, timeout, tls_client, tls_server, transport_dial, vless_dial,
};

pub(super) fn stream_json(mode: &str) -> Value {
    json!({
        "network": "xhttp",
        "xhttpSettings": {
            "mode": mode, "path": "/vless?q=loopback", "host": NAME,
            "headers": {"X-Route": "vless"}, "xPaddingBytes": 12,
            "scMaxEachPostBytes": 16384, "scMinPostsIntervalMs": 1,
            "scMaxBufferedPosts": 16, "scStreamUpServerSecs": -1,
            "noSSEHeader": true, "noGRPCHeader": true
        }
    })
}

fn replace_settings(config: &mut StreamConfig, edit: impl FnOnce(&mut splithttp::Config)) {
    let payload = config.transport_settings[0].settings.as_mut().unwrap();
    let mut settings = payload.unpack().unwrap();
    edit(&mut settings);
    *payload = TypedMessage::pack(&settings);
}

async fn http_connect(proxy: SocketAddr, target: SocketAddr) -> BufReader<TcpStream> {
    http_connect_stream(TcpStream::connect(proxy).await.unwrap(), target).await
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, byte: u8, streaming: bool) {
    let payload = vec![byte; 256 * 1024 + 17];
    if streaming {
        round_trip(stream, &payload).await;
    } else {
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut response = vec![0; payload.len()];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(response, payload);
        // Packet-up has no wire-level FIN. Drop closes the downlink/session.
        stream.shutdown().await.unwrap();
    }
}

#[test]
fn xhttp_browser_validation_uses_environment() {
    use xrustcore_util::PlatformEnv;

    let mut tunnel = outbound("127.0.0.1:8080".parse().unwrap());
    tunnel["streamSettings"] = stream_json("stream-up");
    tunnel["streamSettings"]["xhttpSettings"]["h2Params"] = json!({"MaxReadFrameSize": "wrong"});
    let config = build_config_with_env(&ConfigValue::Json(json!({"outbounds": [tunnel]})))
        .unwrap()
        .config;
    let browser = PlatformEnv::from_iter([("XRAY_BROWSER_DIALER", "127.0.0.1:0")]);
    assert!(Runtime::from_proto_with_env(&config, &browser).is_ok());
    let disabled = PlatformEnv::from_iter([
        ("XRAY_BROWSER_DIALER", "127.0.0.1:0"),
        ("xray.browser.dialer", ""),
    ]);
    let error = Runtime::from_proto_with_env(&config, &disabled)
        .err()
        .unwrap();
    assert!(error.to_string().contains("XHTTP h2Params"));
}

#[tokio::test]
#[ignore = "requires Node 22+ for the served-page WebSocket/Fetch probe"]
async fn xhttp_browser_stream_up_wires_runtime_without_local_dns() {
    use std::{path::Path, process::Stdio};
    use tokio::process::Command;
    use xrustcore_util::PlatformEnv;

    timeout(LIMIT, async {
        let mut incoming = inbound("xhttp", "vless");
        incoming["streamSettings"] = stream_json("auto");
        incoming["streamSettings"]["xhttpSettings"]["host"] = json!("127.0.0.1");
        let remote = runtime(json!({
            "inbounds": [incoming],
            "outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
        }));
        remote.start().await.unwrap();
        let carrier = remote.local_addrs()[0].addr;
        let mut tunnel = outbound(carrier);
        tunnel["settings"]["address"] = json!("browser-owned.invalid");
        tunnel["streamSettings"] = stream_json("stream-up");
        tunnel["streamSettings"]["xhttpSettings"]["host"] = json!("127.0.0.1");
        tunnel["streamSettings"]["sockopt"] = json!({"domainStrategy": "ForceIP"});
        // A browser-backed upload and independent browser-backed download
        // must not resolve the socket destination using the runtime strategy.
        tunnel["streamSettings"]["xhttpSettings"]["downloadSettings"] = json!({
            "address": "also-browser-owned.invalid",
            "port": carrier.port(),
            "network": "splithttp",
            "splithttpSettings": {
                "path": "/vless?q=loopback", "host": "127.0.0.1", "xPaddingBytes": 12
            },
            "sockopt": {"domainStrategy": "ForceIP"}
        });
        let config = build_config_with_env(&ConfigValue::Json(json!({
            "inbounds": [inbound("local", "socks")], "outbounds": [tunnel]
        })))
        .unwrap()
        .config;
        let env = PlatformEnv::from_iter([("XRAY_BROWSER_DIALER", "127.0.0.1:0")]);
        let local = Runtime::from_proto_with_env(&config, &env).unwrap();
        local.start().await.unwrap();
        let addr = local.browser_dialer_addr().await.unwrap();
        let _browser = Command::new("node")
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../xrustcore-transport/tests/browser_dialer/page_probe.mjs"),
            )
            .arg(format!("http://{addr}/"))
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let target = listener().await;
        let (client, reply) = socks_dial(
            local.local_addrs()[0].addr,
            target.local_addr().unwrap().to_string().parse().unwrap(),
        )
        .await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        tokio::join!(echo(target, 1), exchange(client, 15, true));
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn routed_round_trip(mode: &str, alpn: Option<&'static str>) {
    let key = identity();
    let mut stream = stream_json(mode);
    let mut incoming = inbound("xhttp", "vless");
    // The server accepts every client mode. Exercise both JSON aliases.
    incoming["streamSettings"] = json!({
        "network": "splithttp", "splithttpSettings": stream["xhttpSettings"]
    });
    incoming["streamSettings"]["splithttpSettings"]["mode"] = json!("auto");
    if let Some(alpn) = alpn {
        let mut tls = tls_server(&key);
        if !alpn.is_empty() {
            tls["tlsSettings"]["alpn"] = json!([alpn]);
        }
        incoming["streamSettings"]["security"] = tls["security"].clone();
        incoming["streamSettings"]["tlsSettings"] = tls["tlsSettings"].clone();
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({
            "serverName": NAME, "disableSystemRoot": true,
            "certificates": [{"usage": "verify",
                "certificate": key.cert.pem().lines().collect::<Vec<_>>()}]
        });
        if !alpn.is_empty() {
            stream["tlsSettings"]["alpn"] = json!([alpn]);
        }
    }
    let remote = runtime(json!({
        "inbounds": [incoming],
        "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    }));
    remote.start().await.unwrap();
    let proxy = remote.local_addrs()[0].addr;
    let mut tunnel = outbound(proxy);
    tunnel["streamSettings"] = stream;
    let transport = client_stream(&tunnel);
    if alpn.is_some() {
        tunnel["settings"]["address"] = json!("endpoint.test");
        tunnel["streamSettings"]["sockopt"] = json!({"domainStrategy": "ForceIP"});
    }
    let local = runtime(json!({
        "inbounds": [inbound("socks", "socks"), inbound("http", "http"),
                     inbound("blocked", "socks")],
        "outbounds": [{"protocol": "blackhole"}, tunnel],
        "routing": {"rules": [{"inboundTag": ["socks", "http"], "outboundTag": "tunnel"}]},
        "dns": {"hosts": {"endpoint.test": "127.0.0.1"}}
    }));
    local.start().await.unwrap();
    let addrs = local.local_addrs();
    let origin = listener().await;
    let origin_addr = origin.local_addr().unwrap();
    let target: Destination = origin_addr.to_string().parse().unwrap();
    let streaming = matches!(mode, "stream-one" | "stream-up");

    let (_, reply) = socks_dial(addrs[2].addr, target.clone()).await;
    assert_ne!(reply, Socks5ReplyCode::Success);
    let mut tasks = JoinSet::new();
    let origin = tokio::spawn(echo(origin, 3));
    let direct_target = target.clone();
    tasks.spawn(async move {
        let stream = transport_dial(proxy, transport).await.unwrap();
        let expected = alpn.map(|a| if a.is_empty() { "h2" } else { a });
        assert_eq!(
            stream.tls_info().and_then(|tls| tls.alpn),
            expected.map(str::as_bytes)
        );
        exchange(vless_dial(stream, ID, direct_target).await, 1, streaming).await;
    });
    let socks = addrs[0].addr;
    let socks_target = target.clone();
    tasks.spawn(async move {
        let (stream, reply) = socks_dial(socks, socks_target).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        exchange(stream, 2, streaming).await;
    });
    let http = addrs[1].addr;
    tasks.spawn(async move {
        exchange(http_connect(http, origin_addr).await, 3, streaming).await;
    });
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }

    remote.shutdown().await.unwrap();
    assert!(remote.local_addrs().is_empty());
    let (stream, reply) = socks_dial(socks, target).await;
    assert_eq!(reply, Socks5ReplyCode::Success);
    super::expect_tunnel_closed(stream).await;
    TcpListener::bind(proxy).await.unwrap();
    local.shutdown().await.unwrap();
    origin.await.unwrap();
}

#[tokio::test]
async fn routed_xhttp_modes_over_plain_and_tls() {
    for (mode, alpn) in [
        ("stream-one", None),
        ("stream-one", Some("")),
        ("stream-up", None),
        ("stream-up", Some("http/1.1")),
        ("packet-up", None),
        ("packet-up", Some("h2")),
        ("auto", Some("h2")),
    ] {
        timeout(LIMIT, routed_round_trip(mode, alpn))
            .await
            .unwrap_or_else(|_| panic!("XHTTP {mode}, ALPN {alpn:?} timed out"));
    }
}

#[tokio::test]
async fn freedom_dials_socks_and_http_inbounds_over_xhttp() {
    timeout(LIMIT, async {
        let stream = stream_json("stream-one");
        let mut socks = inbound("xhttp-socks", "socks");
        socks["streamSettings"] = stream.clone();
        let mut http = inbound("xhttp-http", "http");
        http["streamSettings"] = stream.clone();
        let remote = runtime(json!({
            "inbounds": [socks, http], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        remote.start().await.unwrap();
        let forwards: Vec<_> = remote
            .local_addrs()
            .iter()
            .map(|proxy| {
                json!({
                    "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door",
                    "settings": {
                        "network": "tcp", "address": "xhttp-carrier.invalid",
                        "port": proxy.addr.port()
                    }
                })
            })
            .collect();
        let local = runtime(json!({
            "inbounds": forwards,
            "outbounds": [{"protocol": "freedom", "streamSettings": stream,
                "settings": {"domainStrategy":"ForceIPv4", "firewall":[{"action":"allow"}]}}],
            "dns": {"hosts": {"xhttp-carrier.invalid": "127.0.0.1"}}
        }));
        local.start().await.unwrap();
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let addrs = local.local_addrs();
        let socks = async {
            let target = origin_addr.to_string().parse().unwrap();
            let (stream, reply) = socks_dial(addrs[0].addr, target).await;
            assert_eq!(reply, Socks5ReplyCode::Success);
            round_trip(stream, b"Freedom -> XHTTP -> SOCKS").await;
        };
        let http = async {
            let stream = http_connect(addrs[1].addr, origin_addr).await;
            round_trip(stream, b"Freedom -> XHTTP -> HTTP CONNECT").await;
        };
        tokio::join!(echo(origin, 2), socks, http);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_dialer_proxy_routes_server_connection_through_socks() {
    timeout(LIMIT, async {
        let stream = stream_json("stream-one");
        let mut remote_socks = inbound("xhttp-socks", "socks");
        remote_socks["streamSettings"] = stream.clone();
        let remote = runtime(json!({
            "inbounds": [remote_socks],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        remote.start().await.unwrap();
        let remote_addr = remote.local_addrs()[0].addr;

        let gateway = runtime(json!({
            "inbounds": [inbound("gateway", "socks")],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        gateway.start().await.unwrap();
        let gateway_addr = gateway.local_addrs()[0].addr;

        let mut local_stream = stream;
        local_stream["sockopt"] = json!({"dialerProxy": "chain"});
        let forward = json!({
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "dokodemo-door",
            "settings": {
                "network": "tcp",
                "address": remote_addr.ip().to_string(),
                "port": remote_addr.port()
            }
        });
        let local = runtime(json!({
            "inbounds": [forward],
            "outbounds": [
                {"protocol": "freedom", "streamSettings": local_stream,"settings":{"firewall":[{"action":"allow"}]}},
                {
                    "tag": "chain",
                    "protocol": "socks",
                    "settings": {
                        "address": gateway_addr.ip().to_string(),
                        "port": gateway_addr.port()
                    }
                }
            ]
        }));
        local.start().await.unwrap();
        let local_addr = local.local_addrs()[0].addr;

        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let (client, reply) = socks_dial(local_addr, target).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        tokio::join!(
            echo(origin, 1),
            round_trip(client, b"xhttp via dialerProxy")
        );

        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        gateway.shutdown().await.unwrap();
        TcpListener::bind(remote_addr).await.unwrap();
        TcpListener::bind(gateway_addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_survives_bad_handshakes_and_cancels_active_requests() {
    timeout(LIMIT, async {
        let key = identity();
        let mut incoming = inbound("xhttp", "vless");
        incoming["streamSettings"] = stream_json("stream-one");
        incoming["streamSettings"]["security"] = json!("tls");
        incoming["streamSettings"]["tlsSettings"] = tls_server(&key)["tlsSettings"].clone();
        let remote = runtime(json!({
            "inbounds": [incoming], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        remote.start().await.unwrap();
        let proxy = remote.local_addrs()[0].addr;
        let mut tunnel = outbound(proxy);
        tunnel["streamSettings"] = stream_json("stream-one");
        let mut config = client_stream(&tunnel);

        assert!(transport_dial(proxy, config.clone()).await.is_err());
        let untrusted = tls_client(&identity());
        config.security_type = untrusted.r#type.clone();
        config.security_settings = vec![untrusted];
        assert!(matches!(
            transport_dial(proxy, config.clone()).await,
            Err(TransportError::TlsHandshake(_))
        ));
        config.security_settings = vec![tls_client(&key)];

        for (field, status) in [("path", 404), ("host", 404), ("padding", 400)] {
            let mut bad = config.clone();
            replace_settings(&mut bad, |s| match field {
                "path" => s.path = "/wrong".into(),
                "host" => s.host = "wrong.test".into(),
                _ => s.x_padding_bytes = Some(splithttp::RangeConfig { from: 6, to: 6 }),
            });
            assert!(matches!(
                transport_dial(proxy, bad).await,
                Err(TransportError::HttpStatus(code)) if code == status
            ));
        }

        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let stream = transport_dial(proxy, config).await.unwrap();
        let mut active = vless_dial(stream, ID, target).await;
        let (mut peer, _) = origin.accept().await.unwrap();
        active.write_u8(42).await.unwrap();
        active.flush().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 42);
        let _pending_tls = TcpStream::connect(proxy).await.unwrap();
        remote.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(!matches!(active.read(&mut [0]).await, Ok(1)));
        assert!(remote.local_addrs().is_empty());
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn xhttp_validates_json_and_typed_settings_before_start() {
    let mut incoming = inbound("bad", "vless");
    incoming["streamSettings"] = stream_json("packet-up");
    for (pointer, value, expected) in [
        ("/xhttpSettings/mode", json!("bad"), "unsupported mode"),
        (
            "/xhttpSettings/headers",
            json!({"X-Bad": "\r\nbad"}),
            "invalid XHTTP header value",
        ),
        (
            "/xhttpSettings/downloadSettings",
            json!({"network": "xhttp"}),
            "XHTTP downloadSettings",
        ),
        (
            "/xhttpSettings/h2Params",
            json!({"MaxReadFrameSize": "128"}),
            "XHTTP h2Params",
        ),
        (
            "/xhttpSettings/h2Params",
            json!(["not", "an", "object"]),
            "XHTTP h2Params",
        ),
        (
            "/xhttpSettings/xmux",
            json!({"maxConnections": 2, "maxConcurrency": 2}),
            "maxConnections",
        ),
        (
            "/xhttpSettings/xmux",
            json!({"hKeepAlivePeriod": 2147483648_i64}),
            "hKeepAlivePeriod too large",
        ),
    ] {
        let mut candidate = incoming.clone();
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        candidate["streamSettings"].pointer_mut(parent).unwrap()[field] = value;
        let error = Runtime::from_config_value(&ConfigValue::Json(json!({
            "inbounds": [candidate], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
        })))
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains(expected), "{pointer}: {error}");
    }

    // Go's HTTP2Config normalization substitutes defaults for out-of-range
    // integer fields such as MaxReadFrameSize instead of rejecting them.
    for h2_params in [
        json!({"MaxReadFrameSize": 128}),
        json!({"MaxReadFrameSize": -1}),
        json!({"MaxConcurrentStreams": 0, "MaxReceiveBufferPerConnection": -1}),
    ] {
        let mut candidate = incoming.clone();
        candidate["streamSettings"]["xhttpSettings"]["h2Params"] = h2_params.clone();
        assert!(
            Runtime::from_config_value(&ConfigValue::Json(json!({
                "inbounds": [candidate], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
            })))
            .is_ok(),
            "out-of-range h2Params should normalize to defaults: {h2_params}"
        );
    }

    let mut tunnel = outbound("127.0.0.1:12345".parse().unwrap());
    tunnel["streamSettings"] = stream_json("stream-one");
    tunnel["streamSettings"]["security"] = json!("tls");
    tunnel["streamSettings"]["tlsSettings"] = json!({"alpn": ["h3"]});
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds": [tunnel]}))).is_ok(),
        "XHTTP HTTP/3 config should be accepted"
    );

    let mut proto = build_config_with_env(&ConfigValue::Json(json!({
        "inbounds": [incoming], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
    })))
    .unwrap()
    .config;
    let payload = proto.inbound[0].receiver_settings.as_mut().unwrap();
    let mut receiver = payload.unpack::<ReceiverConfig>().unwrap();
    let stream = receiver.stream_settings.as_mut().unwrap();
    stream.protocol_name = "splithttp".into();
    stream.transport_settings[0].protocol_name = "splithttp".into();
    replace_settings(stream, |s| s.mode = "bad".into());
    *payload = TypedMessage::pack(&receiver);
    let error = Runtime::from_proto(&proto).err().unwrap().to_string();
    assert!(error.contains("invalid XHTTP mode"), "{error}");
}
