use tokio::net::UdpSocket;
use xrustcore_proto::xray::proxy::vless as proto;
use xrustcore_proxy::vless::{
    Addons, RequestCommand, RequestHeader, VLESS_VERSION, XRV_FLOW, connect_vless_with_flow,
    encode_request_header,
    vision::{TestSeed, wrap_server},
};
use xrustcore_transport::tls::{SecurityLayer, TlsSecurity};

use super::*;

const UDP443_FLOW: &str = "xtls-rprx-vision-udp443";

fn server_tls(key: &CertifiedKey<KeyPair>, version: &str) -> Value {
    let mut stream = tls_server(key);
    stream["tlsSettings"]["minVersion"] = json!(version);
    stream["tlsSettings"]["maxVersion"] = json!(version);
    stream
}

fn client_tls(key: &CertifiedKey<KeyPair>, version: &str, alpn: &str) -> Value {
    json!({
        "security": "tls",
        "tlsSettings": {
            "serverName": NAME, "minVersion": version, "maxVersion": version,
            "alpn": [alpn], "disableSystemRoot": true,
            "certificates": [{"usage": "verify",
                "certificate": key.cert.pem().lines().collect::<Vec<_>>()}]
        }
    })
}

fn vision_inbound(stream: Value) -> Value {
    let mut incoming = inbound("vision", "vless");
    incoming["settings"]["clients"][0]["flow"] = json!(XRV_FLOW);
    incoming["streamSettings"] = stream;
    incoming
}

fn vision_outbound(address: SocketAddr, stream: Value, flow: &str) -> Value {
    let mut tunnel = outbound(address);
    tunnel["settings"]["flow"] = json!(flow);
    tunnel["settings"]["multiplex"] = Value::Null;
    tunnel["streamSettings"] = stream;
    tunnel
}

fn server_config(incoming: Value) -> Value {
    json!({"inbounds": [incoming], "outbounds": [{"protocol": "freedom"}]})
}

async fn start(config: Value) -> (Runtime, SocketAddr) {
    let runtime = runtime(config);
    runtime.start().await.unwrap();
    let addr = runtime.local_addrs()[0].addr;
    (runtime, addr)
}

async fn start_socks(tunnel: Value) -> (Runtime, SocketAddr) {
    start(json!({"inbounds": [inbound("socks", "socks")], "outbounds": [tunnel]})).await
}

async fn through_socks(proxy: SocketAddr, target: &Destination) -> TcpStream {
    let (stream, status) = socks_dial(proxy, target.clone()).await;
    assert_eq!(status, Socks5ReplyCode::Success);
    stream
}

fn merge(stream: &Value, tls: Value) -> Value {
    let mut stream = stream.clone();
    stream
        .as_object_mut()
        .unwrap()
        .extend(tls.as_object().unwrap().clone());
    stream
}

#[tokio::test]
async fn hray_vision_silent_client_sends_empty_continue_before_server_first_data() {
    timeout(LIMIT, async {
        let key = identity();
        let mut remote = vision_test_listener(&key).await;
        let StreamAddr::Ip(address) = remote.local_addr() else {
            panic!("expected IP listener")
        };
        let (local, socks) = start_socks(vision_outbound(
            *address,
            client_tls(&key, "1.3", "http/1.1"),
            XRV_FLOW,
        ))
        .await;
        let target: Destination = "127.0.0.1:1345".parse().unwrap();
        let client = async {
            let mut socket = through_socks(socks, &target).await;
            let mut banner = [0; 3];
            socket.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"hey");
        };
        let peer = async {
            let mut stream = remote.accept().await.unwrap();
            let request = super::hray::request(&mut stream).await;
            assert_eq!(request.destination, target);
            assert_eq!(request.addons.flow, XRV_FLOW);
            let mut empty = [0; 21];
            stream.read_exact(&mut empty).await.unwrap();
            assert_eq!(&empty[..16], request.uuid.as_bytes());
            assert_eq!(&empty[16..19], &[0, 0, 0]);
            let padding = usize::from(u16::from_be_bytes([empty[19], empty[20]]));
            assert!(padding > 0);
            stream.read_exact(&mut vec![0; padding]).await.unwrap();
            stream.write_all(&[0, 0]).await.unwrap();
            let mut vision = wrap_server(stream, request.uuid.into_bytes(), TestSeed::DEFAULT);
            vision.write_all(b"hey").await.unwrap();
            vision.flush().await.unwrap();
        };
        tokio::join!(client, peer);
        local.shutdown().await.unwrap();
        remote.close().await;
    })
    .await
    .unwrap();
}

async fn vision_test_listener(
    key: &CertifiedKey<KeyPair>,
) -> Box<dyn xrustcore_transport::Listener> {
    let config = build_config_with_env(&ConfigValue::Json(server_config(vision_inbound(
        server_tls(key, "1.3"),
    ))))
    .unwrap()
    .config
    .inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack::<ReceiverConfig>()
        .unwrap()
        .stream_settings
        .unwrap();
    TransportRegistry::new()
        .listen(ListenContext::new(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(config.try_into().unwrap()),
            CancellationToken::new(),
        ))
        .await
        .unwrap()
}

#[tokio::test]
async fn hray_flow_counts_vision_direct_and_large_tails_without_padding() {
    timeout(LIMIT, async {
        let key = identity();
        let mut remote = vision_test_listener(&key).await;
        let StreamAddr::Ip(address) = remote.local_addr() else {
            panic!("expected IP listener")
        };
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("error.log");
        let (local, socks) = start(json!({
            "log": {"error": log, "loglevel": "info"},
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [vision_outbound(*address, client_tls(&key, "1.3", "http/1.1"), XRV_FLOW)],
        }))
        .await;
        let target: Destination = "127.0.0.1:1345".parse().unwrap();
        // Minimal complete records for Vision's inner TLS classifier.
        let client_hello = [0x16, 3, 3, 0, 1, 1];
        let mut server_hello = [0; 87];
        server_hello[..9].copy_from_slice(&[0x16, 3, 3, 0, 82, 2, 0, 0, 78]);
        server_hello[43] = 32;
        server_hello[76..78].copy_from_slice(&[0x13, 1]);
        server_hello[81..].copy_from_slice(&[0, 0x2b, 0, 2, 3, 4]);
        let record = [0x17, 3, 3, 0, 1, 7];
        let up = vec![0x51; 120_000];
        let down = vec![0x53; 145_000];
        let client = async {
            let mut socket = through_socks(socks, &target).await;
            socket.write_all(&client_hello).await.unwrap();
            let mut greeting = [0; 87];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, server_hello);
            socket.write_all(&record).await.unwrap();
            let mut first = [0; 6];
            socket.read_exact(&mut first).await.unwrap();
            assert_eq!(first, record);
            socket.write_all(&up).await.unwrap();
            socket.shutdown().await.unwrap();
            let mut response = Vec::new();
            socket.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, down);
        };
        let peer = async {
            let mut stream = remote.accept().await.unwrap();
            let request = super::hray::request(&mut stream).await;
            stream.write_all(&[0, 0]).await.unwrap();
            let mut vision = wrap_server(stream, request.uuid.into_bytes(), TestSeed::DEFAULT);
            let mut hello = [0; 6];
            vision.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, client_hello);
            vision.write_all(&server_hello).await.unwrap();
            vision.flush().await.unwrap();
            let mut first = [0; 6];
            vision.read_exact(&mut first).await.unwrap();
            assert_eq!(first, record);
            vision.write_all(&record).await.unwrap();
            vision.flush().await.unwrap();
            let mut bytes = Vec::new();
            vision.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, up);
            assert!(vision.is_reader_direct());
            vision.write_all(&down).await.unwrap();
            assert!(vision.is_writer_direct());
            vision.shutdown().await.unwrap();
        };
        tokio::join!(client, peer);
        local.shutdown().await.unwrap();
        remote.close().await;
        let log = std::fs::read_to_string(log).unwrap();
        let rx = server_hello.len() + record.len() + down.len();
        let tx = client_hello.len() + record.len() + up.len();
        assert!(
            log.lines()
                .any(|line| line.contains("hray.flow")
                    && line.ends_with(&format!("rx={rx} tx={tx}"))),
            "{log}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_over_tls_transports_and_parallel_mixed_users() {
    let key = identity();
    for (stream, alpn, half_close) in [
        (json!({"network": "raw"}), "http/1.1", true),
        (
            upgrade_json("ws", "/vision?ed=128", NAME),
            "http/1.1",
            false,
        ),
        (
            upgrade_json("httpupgrade", "/vision?ed=128", NAME),
            "http/1.1",
            true,
        ),
        (grpc_json("vision/tunnel", true), "h2", true),
        (super::xhttp::stream_json("stream-one"), "h2", true),
        (super::mkcp::stream_json("kcp", "", ""), "http/1.1", true),
        (super::hysteria::stream_json(), "h3", true),
    ] {
        timeout(LIMIT, async {
            let mut security = server_tls(&key, "1.3");
            security["tlsSettings"]["alpn"] = json!([alpn]);
            let mut incoming = vision_inbound(merge(&stream, security));
            incoming["settings"]["testseed"] = json!([900, 2, 900, 1]);
            incoming["settings"]["clients"][0]["testseed"] = json!([17, 7]); // inherit
            let (remote, proxy) = start(server_config(incoming)).await;
            let mut tunnel = vision_outbound(
                proxy,
                merge(&stream, client_tls(&key, "1.3", alpn)),
                UDP443_FLOW,
            );
            tunnel["settings"]["testseed"] = json!([10, 4, 20, 2, 999]);
            let direct = client_stream(&tunnel);
            let (local, socks) = start_socks(tunnel).await;
            let origin = listener().await;
            let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
            let mut tasks = JoinSet::new();
            for byte in 0..3 {
                let target = target.clone();
                tasks.spawn(async move {
                    let mut stream = through_socks(socks, &target).await;
                    let body = vec![byte; 256 * 1024 + 17];
                    if half_close {
                        round_trip(stream, &body).await;
                    } else {
                        stream.write_all(&body).await.unwrap();
                        stream.flush().await.unwrap();
                        let mut reply = vec![0; body.len()];
                        stream.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply, body);
                    }
                });
            }
            let plain_target = target.clone();
            tasks.spawn(async move {
                let stream = transport_dial(proxy, direct).await.unwrap();
                let stream = vless_dial(stream, OTHER_ID, plain_target).await;
                if half_close {
                    round_trip(stream, b"plain user on the same listener").await;
                } else {
                    upgrade_round_trip(stream, "ws").await;
                }
            });
            let origin = tokio::spawn(async move {
                if half_close {
                    echo(origin, 4).await;
                } else {
                    let mut tasks = JoinSet::new();
                    for _ in 0..4 {
                        let (mut socket, _) = origin.accept().await.unwrap();
                        tasks.spawn(async move {
                            let (mut read, mut write) = socket.split();
                            tokio::io::copy(&mut read, &mut write).await.unwrap();
                        });
                    }
                    while let Some(task) = tasks.join_next().await {
                        task.unwrap();
                    }
                }
            });
            while let Some(task) = tasks.join_next().await {
                task.unwrap_or_else(|error| panic!("{}: {error}", stream["network"]));
            }
            origin.await.unwrap();
            local.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
            if matches!(stream["network"].as_str(), Some("kcp" | "hysteria")) {
                UdpSocket::bind(proxy).await.unwrap();
            } else {
                TcpListener::bind(proxy).await.unwrap();
            }
        })
        .await
        .unwrap_or_else(|error| panic!("{}: {error}", stream["network"]));
    }
}

#[tokio::test]
async fn inner_tls_12_and_13_over_vision_with_outer_tls() {
    timeout(LIMIT, async {
        let key = identity();
        let (remote, proxy) = start(server_config(vision_inbound(server_tls(&key, "1.3")))).await;
        let outbound = vision_outbound(proxy, client_tls(&key, "1.3", "http/1.1"), XRV_FLOW);
        let (local, socks) = start_socks(outbound).await;
        for version in ["1.2", "1.3"] {
            let origin = listener().await;
            let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
            let config = build_config_with_env(&ConfigValue::Json(server_config(vision_inbound(
                server_tls(&key, version),
            ))))
            .unwrap()
            .config
            .inbound[0]
                .receiver_settings
                .as_ref()
                .unwrap()
                .unpack::<ReceiverConfig>()
                .unwrap()
                .stream_settings
                .unwrap();
            let context = ListenContext::new(
                target.clone(),
                Arc::new(config.try_into().unwrap()),
                CancellationToken::new(),
            );
            let server = tokio::spawn(async move {
                let (stream, _) = origin.accept().await.unwrap();
                let mut stream = TlsSecurity
                    .accept(Box::new(stream), &context)
                    .await
                    .unwrap();
                let (mut read, mut write) = tokio::io::split(&mut stream);
                tokio::io::copy(&mut read, &mut write).await.unwrap();
                stream.write_all(b"!").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let raw = through_socks(socks, &target).await;
            let settings = client_stream(&vision_outbound(
                proxy,
                client_tls(&key, version, "http/1.1"),
                XRV_FLOW,
            ));
            let context = DialContext::new(
                target,
                Arc::new(settings.try_into().unwrap()),
                CancellationToken::new(),
            );
            let stream = TlsSecurity.connect(Box::new(raw), &context).await.unwrap();
            round_trip(stream, &vec![0x4c; 96_000]).await;
            server.await.unwrap();
        }
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_with_encryption_and_active_shutdown() {
    timeout(LIMIT, async {
        let mut incoming = vision_inbound(json!({}));
        // Public X25519 test vectors from the neighbouring encryption tests.
        incoming["settings"]["decryption"] =
            json!("mlkem768x25519plus.native.600s.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc");
        let (remote, proxy) = start(server_config(incoming)).await;
        let mut tunnel = vision_outbound(proxy, json!({}), XRV_FLOW);
        tunnel["settings"]["encryption"] =
            json!("mlkem768x25519plus.native.0rtt.E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20");
        let (local, socks) = start_socks(tunnel).await;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let server = tokio::spawn(echo(origin, 3));
        for _ in 0..2 {
            round_trip(through_socks(socks, &target).await, &vec![0x81; 52_000]).await;
        }
        let mut stream = through_socks(socks, &target).await;
        stream.write_all(b"L").await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'L');
        local.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        remote.shutdown().await.unwrap();
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_sniffs_decoded_http_with_fallback_on_the_same_listener() {
    timeout(LIMIT, async {
        let key = identity();
        let origin = listener().await;
        let cover = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mut incoming = vision_inbound(server_tls(&key, "1.3"));
        incoming["settings"]["fallbacks"] = json!([{
            "name": NAME, "path": "/cover", "dest": cover.local_addr().unwrap().port()
        }]);
        incoming["sniffing"] =
            json!({"enabled": true, "destOverride": ["http"], "routeOnly": true});
        let (remote, proxy) = start(json!({
            "inbounds": [incoming],
            "outbounds": [{"protocol": "blackhole"}, {"protocol": "freedom", "tag": "direct"}],
            "routing": {"rules": [{
                "domain": ["full:vision.test"], "protocol": ["http"], "outboundTag": "direct"
            }]}
        }))
        .await;
        let outbound = vision_outbound(proxy, client_tls(&key, "1.3", "http/1.1"), XRV_FLOW);
        let (local, socks) = start_socks(outbound).await;
        let plain_http = b"GET /vision HTTP/1.1\r\nHost: vision.test\r\n\r\n";
        tokio::join!(
            echo(origin, 1),
            round_trip(through_socks(socks, &target).await, plain_http)
        );
        tokio::join!(
            echo(cover, 1),
            round_trip(
                tls_dial(proxy, &key).await.unwrap(),
                b"GET /cover HTTP/1.1\r\nHost: cover.test\r\n\r\n"
            )
        );
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_rejects_flow_mismatch_udp_mux_reverse_and_tls12_without_fallback() {
    timeout(LIMIT, async {
        let key = identity();
        let cover = listener().await;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mut config = tls_server(&key); // Allow both outer TLS versions.
        config["tlsSettings"]["maxVersion"] = json!("1.3");
        let mut incoming = vision_inbound(config);
        incoming["settings"]["fallbacks"] = json!([{"dest": cover.local_addr().unwrap().port()}]);
        let (remote, proxy) = start(server_config(incoming)).await;
        for (command, id, wire_flow, version) in [
            (RequestCommand::Tcp, ID, "", "1.3"),
            (RequestCommand::Tcp, OTHER_ID, XRV_FLOW, "1.3"),
            (RequestCommand::Tcp, ID, XRV_FLOW, "1.2"),
            (RequestCommand::Udp, ID, XRV_FLOW, "1.3"),
            (RequestCommand::Mux, ID, XRV_FLOW, "1.3"),
            (RequestCommand::Rvs, ID, XRV_FLOW, "1.3"),
        ] {
            let mut stream = transport_dial(
                proxy,
                client_stream(&vision_outbound(
                    proxy,
                    client_tls(&key, version, "http/1.1"),
                    XRV_FLOW,
                )),
            )
            .await
            .unwrap();
            let mut request = Vec::new();
            let mut destination = target.clone();
            if command == RequestCommand::Udp {
                destination.network = xrustcore_net::Network::Udp;
            }
            encode_request_header(
                &RequestHeader {
                    version: VLESS_VERSION,
                    uuid: id.parse().unwrap(),
                    command,
                    destination,
                    addons: Addons {
                        flow: wire_flow.into(),
                        ..Addons::default()
                    },
                },
                &mut request,
            )
            .unwrap();
            stream.write_all(&request).await.unwrap();
            stream.flush().await.unwrap();
            assert_ne!(stream.read_u8().await.ok(), Some(VLESS_VERSION));
        }
        // A valid Vision request (including the alias) and a plain TLS 1.2
        // request still work on the same listener after the failures.
        let stream = tls_dial(proxy, &key).await.unwrap();
        let client = VlessClientConfig::new(ID.parse().unwrap()).with_flow(UDP443_FLOW);
        let vision = connect_vless_with_flow(stream, &client, target.clone())
            .await
            .unwrap();
        let plain = transport_dial(
            proxy,
            client_stream(&vision_outbound(
                proxy,
                client_tls(&key, "1.2", "http/1.1"),
                XRV_FLOW,
            )),
        )
        .await
        .unwrap();
        let plain = vless_dial(plain, OTHER_ID, target).await;
        tokio::join!(
            echo(origin, 2),
            round_trip(vision, b"vision"),
            round_trip(plain, b"plain")
        );
        assert!(
            timeout(Duration::from_millis(50), cover.accept())
                .await
                .is_err()
        );
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_udp_policy_rejects_before_dial_including_the_alias_without_xudp() {
    timeout(LIMIT, async {
        let key = identity();
        let server = listener().await;
        let proxy = server.local_addr().unwrap();
        let log_dir = tempfile::tempdir().unwrap();
        let log = log_dir.path().join("access.log");
        let mut config = json!({
            "log": {"access": log},
            "inbounds": [],
            "outbounds": [],
            "routing": {"rules": []}
        });
        for (tag, flow, port) in [
            ("default443", XRV_FLOW, 443),
            ("alias443", UDP443_FLOW, 443),
            ("other", XRV_FLOW, 80),
        ] {
            let mut inbound = inbound(tag, "dokodemo-door");
            inbound["settings"] = json!({"address": "127.0.0.1", "port": port, "network": "udp"});
            let mut outbound = vision_outbound(proxy, client_tls(&key, "1.3", "http/1.1"), flow);
            outbound["tag"] = json!(tag);
            config["inbounds"].as_array_mut().unwrap().push(inbound);
            config["outbounds"].as_array_mut().unwrap().push(outbound);
            config["routing"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "inboundTag": [tag], "outboundTag": tag,
                }));
        }
        let (local, _) = start(config).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for address in local.local_addrs() {
            client
                .send_to(b"must not open a carrier", address.addr)
                .await
                .unwrap();
        }
        let canonical = local.local_addrs()[0].addr;
        for _ in 0..3 {
            client
                .send_to(b"must drain this retransmission", canonical)
                .await
                .unwrap();
        }
        assert!(
            timeout(Duration::from_millis(150), server.accept())
                .await
                .is_err()
        );
        local.shutdown().await.unwrap();
        let access = std::fs::read_to_string(log).unwrap();
        assert!(
            access
                .lines()
                .filter(|line| line.contains("default443")
                    && line.contains("XTLS rejected UDP/443 traffic"))
                .count()
                == 1,
            "{access}"
        );
        for tag in ["alias443", "other"] {
            assert!(
                access
                    .lines()
                    .any(|line| line.contains(tag) && line.contains("Vision XUDP")),
                "{access}"
            );
        }
    })
    .await
    .unwrap();
}

#[test]
fn vision_validates_json_and_proto_flow_seed_and_multiplex() {
    let key = identity();
    let mut incoming = vision_inbound(server_tls(&key, "1.3"));
    // Text Build folds these settings into Account for users without overrides.
    incoming["settings"]["flow"] = json!(XRV_FLOW);
    incoming["settings"]["testseed"] = json!([1, 0, 3, 1]);
    incoming["settings"]["clients"][0]["testseed"] = json!([900, 5, 900, 1]);
    let tunnel = vision_outbound(
        "127.0.0.1:9000".parse().unwrap(),
        client_tls(&key, "1.3", "http/1.1"),
        UDP443_FLOW,
    );
    let mut config = json!({"inbounds": [incoming], "outbounds": [tunnel]});
    let error = |value| {
        Runtime::from_config_value(&ConfigValue::Json(value))
            .err()
            .unwrap()
            .to_string()
    };
    assert!(error(config.clone()).contains("testseed modulus at index 1"));
    config["inbounds"][0]["settings"]["testseed"] = json!([1, 0]); // short -> default
    runtime(config.clone());
    for (pointer, value, expected) in [
        (
            "/inbounds/0/settings/clients/0/flow",
            json!(UDP443_FLOW),
            "flow",
        ),
        ("/outbounds/0/settings/flow", json!("unknown"), "flow"),
        (
            "/outbounds/0/settings/testseed",
            json!([900, 500, 900, 0]),
            "testseed modulus",
        ),
        (
            "/outbounds/0/settings/testseed",
            json!([900, 500, -1, 256]),
            "testseed",
        ),
        (
            "/outbounds/0/settings/multiplex",
            json!({"maxInnerConns": 1}),
            "does not support multiplex",
        ),
        (
            "/outbounds/0/settings/multiplex",
            json!({"xudpMaxInnerConns": 1}),
            "does not support multiplex",
        ),
        (
            "/outbounds/0/settings/multiplex",
            json!({"hrayNoUdpMux": true}),
            "does not support multiplex",
        ),
    ] {
        let mut config = config.clone();
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        config.pointer_mut(parent).unwrap()[field] = value;
        let actual = error(config);
        assert!(actual.contains(expected), "{pointer}: {actual}");
    }
    config["outbounds"][0]["settings"]["multiplex"] = json!({"maxInnerConns": 0});
    let mut built = build_config_with_env(&ConfigValue::Json(config))
        .unwrap()
        .config;
    Runtime::from_proto(&built).unwrap();
    let settings = built.outbound[0].proxy_settings.as_mut().unwrap();
    let mut proxy = settings.unpack::<proto::outbound::Config>().unwrap();
    let user = proxy.vnext.as_mut().unwrap().user.as_mut().unwrap();
    let mut account = user
        .account
        .as_ref()
        .unwrap()
        .unpack::<proto::Account>()
        .unwrap();
    account.flow = "unknown-proto-flow".into();
    user.account = Some(TypedMessage::pack(&account));
    *settings = TypedMessage::pack(&proxy);
    let actual = Runtime::from_proto(&built).err().unwrap().to_string();
    assert!(
        actual.contains("unsupported VLESS outbound flow"),
        "{actual}"
    );
}
