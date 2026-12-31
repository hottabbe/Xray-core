use tokio::net::UdpSocket;
use xrustcore_proto::xray::proxy::vless as proto;
use xrustcore_proxy::socks::{Socks5ClientConfig, connect_socks5_udp};
use xrustcore_proxy::vless::{
    Addons, RequestCommand, RequestHeader, VLESS_VERSION, XRV_FLOW, connect_vless_with_flow,
    encode_request_header,
    vision::{TestSeed, wrap_client, wrap_server},
    xudp::connect_vless_xudp,
};
use xrustcore_transport::tls::{SecurityLayer, TlsSecurity};

use super::*;

#[path = "vision/direct.rs"]
mod direct;

const UDP443_FLOW: &str = "xtls-rprx-vision-udp443";

pub(super) fn server_tls(key: &CertifiedKey<KeyPair>, version: &str) -> Value {
    let mut stream = tls_server(key);
    stream["tlsSettings"]["minVersion"] = json!(version);
    stream["tlsSettings"]["maxVersion"] = json!(version);
    stream
}

pub(super) fn client_tls(key: &CertifiedKey<KeyPair>, version: &str, alpn: &str) -> Value {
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
    json!({"inbounds": [incoming], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]})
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
    let mut config = xrustcore_transport::MemoryStreamConfig::try_from(config).unwrap();
    config.tls.vision_direct = true;
    TransportRegistry::new()
        .listen(ListenContext::new(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(config),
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
                .any(|line| line.contains("hray.flow") && super::hray::flow_counts(line, rx, tx)),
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
async fn fake_dns_restores_the_destination_over_tls_vision() {
    use xrustcore_dns::wire::{Message, RecordData, RecordType};

    timeout(LIMIT, async {
        let host = "vision-fake.test";
        let key = identity();
        let mut remote_config = server_config(vision_inbound(server_tls(&key, "1.3")));
        remote_config["outbounds"] = json!([
            {"tag": "deny", "protocol": "blackhole"},
            {"tag": "origin", "protocol": "freedom",
             "settings": {"domainStrategy": "ForceIPv4", "firewall": [{"action": "allow"}]}}
        ]);
        remote_config["dns"] = json!({"hosts": {(host): "127.0.0.1"}});
        // The remote can reach the origin only if the VLESS request carries
        // the restored name rather than the synthetic IP.
        remote_config["routing"] = json!({"rules": [
            {"domain": [format!("full:{host}")], "outboundTag": "origin"}
        ]});
        let (remote, proxy) = start(remote_config).await;

        let tunnel = vision_outbound(proxy, client_tls(&key, "1.3", "http/1.1"), XRV_FLOW);
        let mut socks = inbound("socks", "socks");
        socks["sniffing"] =
            json!({"enabled": true, "metadataOnly": true, "destOverride": ["fakedns"]});
        let local = runtime(json!({
            "fakeDns": {"ipPool": "198.18.0.9/32", "poolSize": 1},
            "dns": {"servers": ["fakedns"], "queryStrategy": "UseIPv4"},
            "inbounds": [socks, {
                "tag": "queries", "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": 0,
                "settings": {"network": "udp", "address": "192.0.2.53", "port": 53}
            }],
            "outbounds": [tunnel, {"tag": "dns", "protocol": "dns", "settings": {}}],
            "routing": {"rules": [{"inboundTag": ["queries"], "outboundTag": "dns"}]}
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let addr = |tag| addrs.iter().find(|bound| bound.tag == tag).unwrap().addr;
        let queries = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        queries.connect(addr("queries")).await.unwrap();
        let request = Message::query(host, RecordType::A).unwrap();
        queries.send(&request.to_bytes().unwrap()).await.unwrap();
        let mut buffer = [0; 512];
        let len = queries.recv(&mut buffer).await.unwrap();
        let reply = Message::parse(&buffer[..len]).unwrap();
        assert_eq!(reply.questions, request.questions);
        assert_eq!(reply.answers[0].ttl, 1);
        assert_eq!(
            reply.answers[0].data,
            RecordData::A("198.18.0.9".parse().unwrap())
        );

        let origin = listener().await;
        let target = format!("198.18.0.9:{}", origin.local_addr().unwrap().port())
            .parse()
            .unwrap();
        let stream = through_socks(addr("socks"), &target).await;
        tokio::join!(
            round_trip(stream, b"restored FakeDNS destination"),
            echo(origin, 1)
        );
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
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
            "outbounds": [{"protocol": "blackhole"}, {"protocol": "freedom", "tag": "direct","settings":{"firewall":[{"action":"allow"}]}}],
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
async fn vision_rejects_invalid_flow_udp_reverse_and_tls12_without_fallback() {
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
            (RequestCommand::Mux, ID, UDP443_FLOW, "1.3"),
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
            if wire_flow == UDP443_FLOW {
                // The normal header encoder never emits the outbound alias.
                let addons = [0x0a, UDP443_FLOW.len() as u8]
                    .into_iter()
                    .chain(UDP443_FLOW.bytes());
                request.splice(
                    17..18,
                    [2 + UDP443_FLOW.len() as u8].into_iter().chain(addons),
                );
            }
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
async fn vision_udp443_policy_rejects_and_drains_before_dial() {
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
        for (tag, flow, mux, reason) in [
            (
                "default443",
                XRV_FLOW,
                Value::Null,
                "XTLS rejected UDP/443 traffic",
            ),
            (
                "pooled443",
                UDP443_FLOW,
                json!({"xudpMaxInnerConns": 2}),
                "XUDP policy rejected UDP/443 traffic",
            ),
        ] {
            let mut inbound = inbound(tag, "dokodemo-door");
            inbound["settings"] = json!({"address": "127.0.0.1", "port": 443, "network": "udp"});
            let mut outbound = vision_outbound(proxy, client_tls(&key, "1.3", "http/1.1"), flow);
            outbound["tag"] = json!(tag);
            outbound["settings"]["multiplex"] = mux;
            config["inbounds"] = json!([inbound]);
            config["outbounds"] = json!([outbound]);
            let (local, addr) = start(config.clone()).await;
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for _ in 0..3 {
                client
                    .send_to(b"must not open a carrier", addr)
                    .await
                    .unwrap();
            }
            assert!(
                timeout(Duration::from_millis(150), server.accept())
                    .await
                    .is_err()
            );
            local.shutdown().await.unwrap();
            let access = std::fs::read_to_string(&log).unwrap();
            let rejected = access
                .lines()
                .filter(|line| line.contains(tag) && line.contains(reason))
                .count();
            assert!(rejected > 0, "{access}");
            if tag == "default443" {
                assert_eq!(rejected, 1, "{access}");
            }
        }
    })
    .await
    .unwrap();
}

pub(super) fn socks_udp_inbound() -> Value {
    let mut socks = inbound("socks", "socks");
    socks["listen"] = json!("127.0.0.1");
    socks["settings"] = json!({"udp": true, "ip": "127.0.0.1"});
    socks
}

pub(super) async fn socks_udp_exchange(socks: SocketAddr, echo: &UdpSocket, ports: &[u16]) {
    let client = connect_socks5_udp(
        TcpStream::connect(socks).await.unwrap(),
        &Socks5ClientConfig::new(),
        socks,
    )
    .await
    .unwrap();
    for port in ports {
        let target: Destination = format!("udp:127.0.0.1:{port}").parse().unwrap();
        let payload = vec![0xe7; 7000];
        client.send_to(&target, &payload).await.unwrap();
        echo_udp(echo, &payload).await;
        assert_eq!(client.recv_from().await.unwrap().1, payload);
    }
}

async fn echo_udp(socket: &UdpSocket, payload: &[u8]) {
    let mut bytes = vec![0; 8192];
    let (size, from) = socket.recv_from(&mut bytes).await.unwrap();
    assert_eq!(&bytes[..size], payload);
    socket.send_to(&bytes[..size], from).await.unwrap();
}

fn redirect_udp(server: &mut Value, target: SocketAddr) {
    server["outbounds"][0]["settings"] = json!({
        "redirect": target.to_string(),
        "firewall": [{"action": "allow"}]
    });
}

#[tokio::test]
async fn vision_xudp_socks_udp_ports_and_pool() {
    timeout(LIMIT, async {
        let key = identity();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut server = server_config(vision_inbound(server_tls(&key, "1.3")));
        redirect_udp(&mut server, echo.local_addr().unwrap());
        let (remote, peer) = start(server).await;
        for mux in [
            Value::Null,
            json!({"xudpMaxInnerConns": 4, "xudpMaxReuseTimes": 2, "xudpProxyUDP443": "allow"}),
            json!({"maxInnerConns": 4, "xudpProxyUDP443": "skip"}),
        ] {
            let mut tunnel =
                vision_outbound(peer, client_tls(&key, "1.3", "http/1.1"), UDP443_FLOW);
            tunnel["settings"]["multiplex"] = mux;
            let (local, socks) =
                start(json!({"inbounds": [socks_udp_inbound()], "outbounds": [tunnel]})).await;
            socks_udp_exchange(socks, &echo, &[53, 443, 5555, 5556]).await;
            local.shutdown().await.unwrap();
        }
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_xudp_multiple_destinations_and_forward_mux_rejects_tcp() {
    timeout(LIMIT, async {
        let key = identity();
        let (remote, peer) = start(server_config(vision_inbound(server_tls(&key, "1.3")))).await;
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = |socket: &UdpSocket| -> Destination {
            format!("udp:{}", socket.local_addr().unwrap())
                .parse()
                .unwrap()
        };
        let config = VlessClientConfig::new(ID.parse().unwrap()).with_flow(XRV_FLOW);
        let (mut reader, mut writer) = connect_vless_xudp(
            tls_dial(peer, &key).await.unwrap(),
            &config,
            destination(&a),
            *b"visionID",
        )
        .unwrap();
        for socket in [&a, &b, &a] {
            let target = destination(socket);
            writer.send_to(&target, b"single carrier").await.unwrap();
            echo_udp(socket, b"single carrier").await;
            let mut bytes = [0; 64];
            let (size, source) = reader.recv_from(&mut bytes).await.unwrap();
            assert_eq!(source, target);
            assert_eq!(&bytes[..size], b"single carrier");
        }

        let mut malformed = tls_dial(peer, &key).await.unwrap();
        let mut header = Vec::new();
        encode_request_header(
            &RequestHeader {
                version: VLESS_VERSION,
                uuid: ID.parse().unwrap(),
                command: RequestCommand::Mux,
                destination: "v1.mux.cool:0".parse().unwrap(),
                addons: Addons {
                    flow: XRV_FLOW.into(),
                    seed: Vec::new(),
                },
            },
            &mut header,
        )
        .unwrap();
        malformed.write_all(&header).await.unwrap();
        malformed.flush().await.unwrap();
        assert_eq!(malformed.read_u16().await.unwrap(), 0);
        let mut malformed = wrap_client(
            malformed,
            ID.parse::<xrustcore_proxy::vless::Uuid>()
                .unwrap()
                .into_bytes(),
            TestSeed::default(),
        );
        malformed.write_all(&[0, 4, 0, 0, 0xff, 1]).await.unwrap();
        malformed.flush().await.unwrap();
        assert!(malformed.read_u8().await.is_err());

        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mux = connect_vless_mux(tls_dial(peer, &key).await.unwrap(), &config)
            .await
            .unwrap();
        let mut stream = mux.open_stream(target).await.unwrap();
        assert!(stream.read_u8().await.is_err());
        assert!(
            timeout(Duration::from_millis(50), origin.accept())
                .await
                .is_err()
        );
        remote.shutdown().await.unwrap();
        assert!(reader.recv_from(&mut [0; 64]).await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_xudp_encrypted_dokodemo_and_vless_udp_ingress() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let mut incoming = vision_inbound(json!({}));
        incoming["settings"]["decryption"] =
            json!("mlkem768x25519plus.native.0s.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc");
        let (remote, peer) = start(server_config(incoming)).await;
        let mut tunnel = vision_outbound(peer, json!({}), XRV_FLOW);
        tunnel["settings"]["encryption"] =
            json!("mlkem768x25519plus.native.1rtt.E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20");
        let mut door = inbound("door", "dokodemo-door");
        door["settings"] =
            json!({"address": "127.0.0.1", "port": echo_addr.port(), "network": "udp"});
        let config = runtime(json!({
            "inbounds": [door, inbound("vless-udp", "vless")],
            "outbounds": [tunnel]
        }));
        config.start().await.unwrap();
        let addrs = config.local_addrs();
        let addr = |tag| addrs.iter().find(|entry| entry.tag == tag).unwrap().addr;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(b"dokodemo", addr("door")).await.unwrap();
        echo_udp(&echo, b"dokodemo").await;
        let mut bytes = [0; 64];
        let (size, _) = udp.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..size], b"dokodemo");
        let mut vless = xrustcore_proxy::vless::client::connect_vless_udp_optimistic(
            TcpStream::connect(addr("vless-udp")).await.unwrap(),
            &VlessClientConfig::new(ID.parse().unwrap()),
            format!("udp:{echo_addr}").parse().unwrap(),
        )
        .await
        .unwrap();
        vless.send_packet(b"vless udp").await.unwrap();
        echo_udp(&echo, b"vless udp").await;
        assert_eq!(vless.recv_packet().await.unwrap(), b"vless udp");
        config.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

pub(super) async fn go_xray(config: Value, endpoint: SocketAddr) -> tokio::process::Child {
    let exe = std::env::var_os("XRUSTCORE_GO_XRAY").expect("set XRUSTCORE_GO_XRAY");
    let mut go = tokio::process::Command::new(exe)
        .args(["run", "-c", "stdin:"])
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    go.stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .await
        .unwrap();
    loop {
        assert!(go.try_wait().unwrap().is_none(), "Go Xray exited");
        if TcpStream::connect(endpoint).await.is_ok() {
            return go;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn vision_xudp_rust_outbound_to_go_inbound() {
    timeout(Duration::from_secs(30), async {
        let key = identity();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reservation = listener().await;
        let peer = reservation.local_addr().unwrap();
        let mut server = server_config(vision_inbound(server_tls(&key, "1.3")));
        server["inbounds"][0]["listen"] = json!("127.0.0.1");
        server["inbounds"][0]["port"] = json!(peer.port());
        redirect_udp(&mut server, echo.local_addr().unwrap());
        drop(reservation);
        let mut go = go_xray(server, peer).await;
        for mux in [
            Value::Null,
            json!({"xudpMaxInnerConns": 3, "xudpProxyUDP443": "allow"}),
        ] {
            let mut tunnel =
                vision_outbound(peer, client_tls(&key, "1.3", "http/1.1"), UDP443_FLOW);
            tunnel["settings"]["multiplex"] = mux;
            let (local, socks) =
                start(json!({"inbounds": [socks_udp_inbound()], "outbounds": [tunnel]})).await;
            socks_udp_exchange(socks, &echo, &[53, 443, 5555]).await;
            local.shutdown().await.unwrap();
        }
        go.kill().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn vision_xudp_go_outbound_to_rust_inbound() {
    timeout(Duration::from_secs(30), async {
        let key = identity();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut server = server_config(vision_inbound(server_tls(&key, "1.3")));
        redirect_udp(&mut server, echo.local_addr().unwrap());
        let (remote, peer) = start(server).await;
        for mux in [
            Value::Null,
            json!({"xudpMaxInnerConns": 3, "xudpProxyUDP443": "allow"}),
        ] {
            let mut tls = client_tls(&key, "1.3", "http/1.1");
            let hash = ring::digest::digest(&ring::digest::SHA256, key.cert.der());
            tls["tlsSettings"]["pinnedPeerCertSha256"] =
                json!(data_encoding::HEXLOWER.encode(hash.as_ref()));
            let mut tunnel = vision_outbound(peer, tls, UDP443_FLOW);
            tunnel["settings"]["multiplex"] = mux;
            let reservation = listener().await;
            let socks = reservation.local_addr().unwrap();
            let mut inbound = socks_udp_inbound();
            inbound["port"] = json!(socks.port());
            drop(reservation);
            let mut go =
                go_xray(json!({"inbounds": [inbound], "outbounds": [tunnel]}), socks).await;
            socks_udp_exchange(socks, &echo, &[53, 443, 5555]).await;
            go.kill().await.unwrap();
        }
        remote.shutdown().await.unwrap();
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
            json!({"xudpMaxInnerConns": 1, "hrayNoUdpMux": true}),
            "cannot be combined",
        ),
    ] {
        let mut config = config.clone();
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        config.pointer_mut(parent).unwrap()[field] = value;
        let actual = error(config);
        assert!(actual.contains(expected), "{pointer}: {actual}");
    }
    config["outbounds"][0]["settings"]["multiplex"] =
        json!({"maxInnerConns": 2, "xudpMaxInnerConns": 3});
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

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn timers_go_server_and_rust_server_policy_interop_smoke() {
    timeout(Duration::from_secs(30), async {
        // Go VLESS inbound + freedom applies Go policy timers to the relay.
        let reserve = listener().await;
        let go_addr = reserve.local_addr().unwrap();
        drop(reserve);
        let go_config = json!({
            "log": {"loglevel": "warning"},
            "policy": {"levels": {"0": {"connIdle": 1, "uplinkOnly": 1, "downlinkOnly": 1}}},
            "inbounds": [{
                "tag": "vless-in", "listen": "127.0.0.1", "port": go_addr.port(),
                "protocol": "vless",
                "settings": {"decryption": "none", "clients": [{"id": ID}]}
            }],
            "outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
        });
        let mut go = go_xray(go_config, go_addr).await;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut buffer = [0u8; 128];
            loop {
                match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(size) => {
                        if socket.write_all(&buffer[..size]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let client_config = VlessClientConfig::new(ID.parse().unwrap());
        let mut stream = xrustcore_proxy::vless::client::connect_vless_with_flow_optimistic(
            TcpStream::connect(go_addr).await.unwrap(),
            &client_config,
            target.clone(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        for value in *b"abc" {
            stream.write_all(&[value]).await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 1];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[0], value);
            if value != b'c' {
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(1400)).await;
        let mut byte = [0u8; 1];
        assert!(matches!(
            timeout(Duration::from_secs(3), stream.read(&mut byte))
                .await
                .unwrap(),
            Ok(0) | Err(_)
        ));
        echo.abort();
        go.kill().await.unwrap();

        // Rust VLESS inbound policy timers against a Go SOCKS client.
        let config = runtime(json!({
            "inbounds": [inbound("incoming", "vless")],
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "policy": {"levels": {"0": {"connIdle": 1, "uplinkOnly": 1, "downlinkOnly": 1}}}
        }));
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        let socks_port = {
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            socket.local_addr().unwrap().port()
        };
        let socks_addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
        let go_client = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": socks_port,
                "protocol": "socks", "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {"address": "127.0.0.1", "port": proxy.port(), "id": ID, "encryption": "none"}
            }]
        });
        let mut go = go_xray(go_client, socks_addr).await;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut buffer = [0u8; 128];
            loop {
                match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(size) => {
                        if socket.write_all(&buffer[..size]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let (mut stream, status) = socks_dial(socks_addr, target).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        for value in *b"123" {
            stream.write_all(&[value]).await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 1];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[0], value);
            if value != b'3' {
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(1400)).await;
        let mut byte = [0u8; 1];
        assert!(matches!(
            timeout(Duration::from_secs(3), stream.read(&mut byte))
                .await
                .unwrap(),
            Ok(0) | Err(_)
        ));
        echo.abort();
        go.kill().await.unwrap();
        config.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
