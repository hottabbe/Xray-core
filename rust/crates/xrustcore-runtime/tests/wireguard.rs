use std::{net::SocketAddr, process::Stdio, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::{sleep, timeout},
};
use xrustcore_api::{ApiClient, handler::GetInboundUserRequest};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_dns::wire::{Header, Message, Record, RecordClass, RecordData, RecordType};
use xrustcore_net::{Destination, Network};
use xrustcore_proto::xray::proxy::wireguard;
use xrustcore_proxy::{
    socks::{
        Socks5ClientConfig, Socks5ReplyCode, SocksCommand, SocksRequest, connect_socks5,
        decode_reply, decode_udp_packet, encode_request, encode_udp_packet,
    },
    vless::{VlessClientConfig, connect_vless},
};
use xrustcore_runtime::Runtime;
use xrustcore_wireguard::SecretKey;

const LIMIT: Duration = Duration::from_secs(15);
const UUID: &str = "7495b8d7-9c61-4876-b49a-6b790c964b96";

fn key(seed: u8) -> SecretKey {
    SecretKey::from_bytes([seed; 32]).unwrap()
}

fn peer(seed: u8) -> Value {
    json!({
        "publicKey": key(seed).public_key().to_base64(),
        "preSharedKey": key(7).to_base64().as_str(),
        "allowedIPs": [format!("10.7.0.{seed}/32"), format!("fd07::{seed}/128")],
        "email": format!("peer{seed}@test"),
        "keepAlive": 1,
        "level": seed,
    })
}

fn server(seed: u8, port: u16, peers: Value) -> Value {
    json!({
        "tag": "wg-in", "protocol": "wireguard", "listen": "127.0.0.1", "port": port,
        "settings": {
            "secretKey": key(seed).to_base64().as_str(), "peers": peers,
            "address": ["10.7.0.1/24", "fd07::1/64"], "noKernelTun": true, "mtu": 0
        }
    })
}

fn client(seed: u8, server_seed: u8, endpoint: impl ToString) -> Value {
    json!({
        "tag": "wg-out", "protocol": "wireguard",
        "settings": {
            "secretKey": key(seed).to_base64().as_str(), "noKernelTun": true, "reserved":[1,2,3],
            "address":[format!("10.7.0.{seed}/24"), format!("fd07::{seed}/64")],
            "peers":[{
                "publicKey":key(server_seed).public_key().to_base64(),
                "preSharedKey":key(7).to_base64().as_str(), "endpoint":endpoint.to_string(),
                "keepAlive": 1, "allowedIPs": ["0.0.0.0/0", "::/0"]
            }]
        }
    })
}

fn freedom(port: u16) -> Value {
    // Go Freedom blocks private destinations reached from these inbounds by
    // default. The echo socket is intentionally local.
    json!({"tag":"echo","protocol":"freedom","settings":{
        "redirect":format!("127.0.0.1:{port}"),"firewall":[{"action":"allow"}]
    }})
}

fn socks(port: u16) -> Value {
    json!({"tag":"socks","protocol":"socks","listen":"127.0.0.1","port":port,"settings":{"udp":true}})
}

fn config(inbounds: Value, outbounds: Value) -> Value {
    json!({"log":{"loglevel":"none"},"inbounds":inbounds,"outbounds":outbounds})
}

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

async fn start(value: Value) -> Runtime {
    let runtime = runtime(value);
    runtime.start().await.unwrap();
    runtime
}

fn target(v6: bool, port: u16) -> Destination {
    if v6 {
        format!("[2001:db8::9]:{port}")
    } else {
        format!("192.0.2.9:{port}")
    }
    .parse()
    .unwrap()
}

async fn echo(listener: TcpListener, count: usize) {
    let mut tasks = JoinSet::new();
    for _ in 0..count {
        let (mut stream, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            let mut payload = Vec::new();
            stream.read_to_end(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
}

async fn via_socks(proxy: SocketAddr, target: Destination) -> TcpStream {
    connect_socks5(
        TcpStream::connect(proxy).await.unwrap(),
        &Socks5ClientConfig::default(),
        target,
    )
    .await
    .unwrap()
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply.len(), payload.len());
    assert!(reply == payload);
}

async fn via_udp(proxy: SocketAddr, mut dest: Destination, payload: &[u8]) {
    let mut control = TcpStream::connect(proxy).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut wire = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::UdpAssociate,
            destination: format!("udp:{}", socket.local_addr().unwrap())
                .parse()
                .unwrap(),
        },
        &mut wire,
    )
    .unwrap();
    control.write_all(&wire).await.unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    let (reply, _) = decode_reply(&reply).unwrap();
    assert_eq!(reply.code, Socks5ReplyCode::Success);
    let relay: SocketAddr = format!("{}:{}", reply.address, reply.port).parse().unwrap();
    dest.network = Network::Udp;
    wire.clear();
    encode_udp_packet(&dest, payload, &mut wire).unwrap();
    socket.send_to(&wire, relay).await.unwrap();
    let mut buf = vec![0; 65536];
    let (n, source) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(source, relay);
    let (source, response) = decode_udp_packet(&buf[..n]).unwrap();
    assert_eq!(source, dest);
    assert_eq!(response, payload);
}

#[test]
fn schema_and_proto_validate_wireguard_before_start() {
    let base = config(
        json!([server(1, 0, json!([peer(2)]))]),
        json!([client(2, 1, "example.test:1234")]),
    );
    let built = build_config(&ConfigValue::Json(base.clone())).unwrap();
    let server = built.inbound[0]
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack::<wireguard::DeviceConfig>()
        .unwrap();
    let client = built.outbound[0]
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack::<wireguard::DeviceConfig>()
        .unwrap();
    assert!(!server.is_client && server.peers.is_empty());
    assert_eq!(server.users[0].email, "peer2@test");
    assert_eq!(server.mtu, 1420);
    assert!(client.is_client && client.users.is_empty());
    assert_eq!(client.peers[0].endpoint, "example.test:1234");
    assert_eq!(client.reserved, [1, 2, 3]);
    Runtime::from_proto(&built).unwrap();
    for (field, invalid) in [
        ("/outbounds/0/settings/secretKey", json!("AQID")),
        (
            "/outbounds/0/settings/peers/0/publicKey",
            json!("00".repeat(32)),
        ),
        (
            "/outbounds/0/settings/peers/0/preSharedKey",
            json!("invalid"),
        ),
        ("/outbounds/0/settings/peers/0/endpoint", json!("[::1]:0")),
        ("/outbounds/0/settings/peers/0/keepAlive", json!(65536)),
        (
            "/outbounds/0/settings/peers/0/allowedIPs",
            json!(["::/129"]),
        ),
        ("/outbounds/0/settings/peers/0/allowedIPs", json!([])),
        ("/outbounds/0/settings/peers", json!([])),
        ("/outbounds/0/settings/address", json!([])),
        ("/outbounds/0/settings/reserved", json!([1, 2])),
        ("/inbounds/0/settings/mtu", json!(67)),
        ("/inbounds/0/settings/mtu", json!(65504)),
        ("/inbounds/0/settings/peers", json!([peer(2), peer(2)])),
    ] {
        let mut bad = base.clone();
        *bad.pointer_mut(field)
            .unwrap_or_else(|| panic!("missing schema fixture {field}")) = invalid;
        assert!(build_config(&ConfigValue::Json(bad)).is_err(), "{field}");
    }
    let mut invalid_proto = built;
    invalid_proto.outbound[0].proxy_settings = invalid_proto.inbound[0].proxy_settings.clone();
    assert!(Runtime::from_proto(&invalid_proto).is_err());
}

#[tokio::test]
async fn runtime_tcp_udp_ipv6_multiple_peers_vless_finalmask_and_stats() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = listener.local_addr().unwrap();
        let udp_origin = UdpSocket::bind(origin).await.unwrap();
        let udp_echo = async {
            let mut buffer = vec![0; 65536];
            let (n, source) = udp_origin.recv_from(&mut buffer).await.unwrap();
            udp_origin.send_to(&buffer[..n], source).await.unwrap();
        };
        let mask =
            json!({"finalmask":{"udp":[{"type":"mkcp-legacy","settings":{"header":"wireguard"}}]}});
        let mut wg_server = server(1, 0, json!([peer(2), peer(3)]));
        wg_server["streamSettings"] = mask.clone();
        let mut remote = config(json!([wg_server]), json!([freedom(origin.port())]));
        remote["policy"] = json!({
            "system":{"statsInboundUplink":true,"statsInboundDownlink":true},
            "levels":{"2":{"statsUserUplink":true,"statsUserDownlink":true,"statsUserOnline":true}}
        });
        remote["stats"] = json!({});
        remote["api"] = json!({"tag":"api", "listen":"127.0.0.1:0", "services":["HandlerService"]});
        let remote = start(remote).await;
        let bind = remote.local_addrs()[0].clone();
        assert_eq!(bind.network, Network::Udp);
        let malformed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for garbage in [b"".as_slice(), b"\x01", &[1; 148]] {
            malformed.send_to(garbage, bind.addr).await.unwrap();
        }
        let mut wg_client = client(2, 1, format!("localhost:{}", bind.addr.port()));
        wg_client["streamSettings"] = mask.clone();
        let mut local = config(
            json!([socks(0), {
                "tag":"vless", "protocol":"vless", "listen":"127.0.0.1","port":0,
                "settings":{"clients":[{"id":UUID}],"decryption":"none"}
            }]),
            json!([wg_client]),
        );
        local["dns"] = json!({"hosts":{"localhost":"127.0.0.1"}});
        let local = start(local).await;
        let mut wg_client = client(3, 1, bind.addr);
        wg_client["streamSettings"] = mask;
        let other = start(config(json!([socks(0)]), json!([wg_client]))).await;
        let proxy = local.local_addrs()[0].addr;
        let vless = local.local_addrs()[1].addr;
        let large = (0..384 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let clients = async {
            let client_a =
                async { exchange(via_socks(proxy, target(false, 80)).await, &large).await };
            let client_b = async {
                let stream = TcpStream::connect(vless).await.unwrap();
                let stream = connect_vless(
                    stream,
                    &VlessClientConfig::new(UUID.parse().unwrap()),
                    target(true, 80),
                )
                .await
                .unwrap();
                exchange(stream, b"VLESS through IPv6 WireGuard").await;
            };
            let client_c = async {
                exchange(
                    via_socks(other.local_addrs()[0].addr, target(false, 80)).await,
                    b"second peer",
                )
                .await;
            };
            let datagrams = async { via_udp(proxy, target(true, 53), &[0x7d; 6144]).await };
            tokio::join!(client_a, client_b, client_c, datagrams);
        };
        tokio::join!(echo(listener, 3), udp_echo, clients);
        let mut api = ApiClient::connect(&remote.api_addrs()[0].to_string(), LIMIT)
            .await
            .unwrap();
        let users = api
            .handler
            .get_inbound_users(GetInboundUserRequest {
                tag: "wg-in".into(),
                email: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .users;
        assert_eq!(users.len(), 2);
        assert_eq!(
            api.handler
                .get_inbound_users_count(GetInboundUserRequest {
                    tag: "wg-in".into(),
                    email: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .count,
            2
        );
        assert!(
            users
                .iter()
                .any(|u| u.email == "peer2@test" && u.level == 2)
        );
        assert!(
            remote
                .stats()
                .unwrap()
                .get("inbound>>>wg-in>>>traffic>>>uplink")
                .unwrap()
                .value()
                > large.len() as i64
        );
        assert!(
            remote
                .stats()
                .unwrap()
                .get("user>>>peer2@test>>>traffic>>>uplink")
                .unwrap()
                .value()
                >= large.len() as i64
        );
        local.shutdown().await.unwrap();
        other.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        UdpSocket::bind(bind.addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn multiple_outbound_endpoints_use_lpm_with_tunnel_dns_and_sniffed_user_routes() {
    timeout(LIMIT, async {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut dns_out = freedom(dns.local_addr().unwrap().port());
        dns_out["tag"] = json!("dns");
        let mut server_a = server(1, 0, json!([peer(2)]));
        server_a["sniffing"] = json!({"enabled":true,"destOverride":["http"],"routeOnly":true});
        let mut first_config = config(
            json!([server_a]),
            json!([{"tag":"deny","protocol":"blackhole"}, freedom(first.local_addr().unwrap().port()), dns_out]),
        );
        first_config["routing"] = json!({"rules":[
            {"inboundTag":["wg-in"],"user":["peer2@test"],"network":"udp","ip":["192.0.2.53"],"port":53,"outboundTag":"dns"},
            {"inboundTag":["wg-in"],"user":["peer2@test"],"sourceIP":["10.7.0.2"],"domain":["full:allowed.wg.test"],"outboundTag":"echo"}
        ]});
        let server_a = start(first_config).await;
        let server_b = start(config(
            json!([server(4, 0, json!([peer(2)]))]),
            json!([freedom(second.local_addr().unwrap().port())]),
        )).await;
        let mut outbound = client(2, 1, server_a.local_addrs()[0].addr);
        outbound["settings"]["remoteDNS"] = json!(["192.0.2.53"]);
        let other = client(2, 4, server_b.local_addrs()[0].addr);
        let mut narrow = other["settings"]["peers"][0].clone();
        narrow["allowedIPs"] = json!(["198.51.100.0/24"]);
        outbound["settings"]["peers"].as_array_mut().unwrap().push(narrow);
        let client = start(config(json!([socks(0)]), json!([outbound]))).await;
        let proxy = client.local_addrs()[0].addr;
        let dns_task = tokio::spawn(async move {
            let mut buffer = vec![0; 65536];
            loop {
                let (size, source) = dns.recv_from(&mut buffer).await.unwrap();
                let mut answer = Message::parse(&buffer[..size]).unwrap();
                let question = &answer.questions[0];
                assert_eq!(question.name, "via-dns.wg.test".parse().unwrap());
                answer.header.flags |= Header::RESPONSE;
                if question.qtype == RecordType::A {
                    answer.answers.push(Record {
                        class: RecordClass::IN, name: question.name.clone(), ttl: 30,
                        data: RecordData::A("192.0.2.9".parse().unwrap()),
                    });
                }
                dns.send_to(&answer.to_bytes().unwrap(), source).await.unwrap();
            }
        });
        let traffic = async {
            let via_dns: Destination = "via-dns.wg.test:80".parse().unwrap();
            exchange(via_socks(proxy, via_dns).await, b"GET / HTTP/1.1\r\nHost: allowed.wg.test\r\n\r\n").await;
            let narrow: Destination = "198.51.100.9:80".parse().unwrap();
            exchange(via_socks(proxy, narrow).await, b"longest prefix selected the second endpoint").await;
            let mut denied = via_socks(proxy, target(false, 80)).await;
            denied.write_all(b"GET / HTTP/1.1\r\nHost: denied.wg.test\r\n\r\n").await.unwrap();
            denied.shutdown().await.unwrap();
            assert!(denied.read_u8().await.is_err());
        };
        tokio::join!(echo(first, 1), echo(second, 1), traffic);
        dns_task.abort();
        let _ = dns_task.await;
        client.shutdown().await.unwrap();
        server_b.shutdown().await.unwrap();
        server_a.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn inbound_roams_to_authenticated_new_udp_source() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut ipv6 = server(1, 0, json!([peer(2)]));
        ipv6["listen"] = json!("::1");
        let remote = start(config(
            json!([ipv6]),
            json!([freedom(origin.local_addr().unwrap().port())]),
        ))
        .await;
        let server = remote.local_addrs()[0].addr;
        let client_side = UdpSocket::bind("[::1]:0").await.unwrap();
        let first = UdpSocket::bind("[::1]:0").await.unwrap();
        let second = UdpSocket::bind("[::1]:0").await.unwrap();
        let endpoint = client_side.local_addr().unwrap();
        let (switch, mut change) = tokio::sync::oneshot::channel::<()>();
        let (changed, switched) = tokio::sync::oneshot::channel::<()>();
        let relay = tokio::spawn(async move {
            let mut packet = vec![0; 65536];
            let mut response = vec![0; 65536];
            let mut client = None;
            let mut active = &first;
            let mut changed = Some(changed);
            loop {
                tokio::select! {
                    result = &mut change, if changed.is_some() => {
                        result.unwrap();
                        active = &second;
                        changed.take().unwrap().send(()).unwrap();
                    }
                    received = client_side.recv_from(&mut packet) => {
                        let (len, from) = received.unwrap();
                        client = Some(from);
                        active.send_to(&packet[..len], server).await.unwrap();
                    }
                    received = active.recv_from(&mut response) => {
                        let (len, _) = received.unwrap();
                        client_side.send_to(&response[..len], client.unwrap()).await.unwrap();
                    }
                }
            }
        });
        let local = start(config(json!([socks(0)]), json!([client(2, 1, endpoint)]))).await;
        let proxy = local.local_addrs()[0].addr;
        let traffic = async {
            exchange(via_socks(proxy, target(false, 80)).await, b"first endpoint").await;
            switch.send(()).unwrap();
            switched.await.unwrap();
            exchange(via_socks(proxy, target(false, 80)).await, b"after roaming").await;
        };
        tokio::join!(echo(origin, 2), traffic);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        relay.abort();
        let _ = relay.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bind_rollback_and_wrong_key_timeout() {
    timeout(LIMIT, async {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_port = first.local_addr().unwrap().port();
        let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();
        drop(first);
        let config = config(
            json!([server(1, first_port, json!([peer(2)])), {
                "tag":"busy", "protocol":"wireguard","listen":"127.0.0.1","port":port,
                "settings":server(4, port, json!([peer(2)]))["settings"]
            }]),
            json!([{"protocol":"blackhole"}]),
        );
        let failed = runtime(config.clone());
        assert!(failed.start().await.is_err());
        assert!(failed.local_addrs().is_empty());
        drop(occupied);
        let remote = start(config).await;
        let mut cfg = self::config(
            json!([socks(0)]),
            json!([client(2, 4, remote.local_addrs()[0].addr)]),
        );
        cfg["policy"] = json!({"levels":{"0":{"handshake":1}}});
        let local = start(cfg).await;
        let proxy = TcpStream::connect(local.local_addrs()[0].addr)
            .await
            .unwrap();
        assert!(
            connect_socks5(proxy, &Socks5ClientConfig::default(), target(false, 80))
                .await
                .is_err()
        );
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

struct Go {
    child: std::process::Child,
    _directory: tempfile::TempDir,
}

impl Drop for Go {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn go_runtime(config: Value, readiness: SocketAddr) -> Go {
    let executable = std::env::var_os("XRUSTCORE_GO_XRAY").expect("set XRUSTCORE_GO_XRAY");
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let child = std::process::Command::new(executable)
        .args(["run", "-c"])
        .arg(path)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut go = Go {
        child,
        _directory: directory,
    };
    while TcpStream::connect(readiness).await.is_err() {
        assert!(
            go.child.try_wait().unwrap().is_none(),
            "Go Xray exited before binding"
        );
        sleep(Duration::from_millis(20)).await;
    }
    go
}

async fn go_interop(go_server: bool) {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp_origin = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
        let readiness = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let server_config = config(
            json!([
                server(1, udp.port(), json!([peer(2)])),
                socks(readiness.port())
            ]),
            json!([freedom(port)]),
        );
        let client_config = config(json!([socks(readiness.port())]), json!([client(2, 1, udp)]));
        let (_go, rust, proxy) = if go_server {
            let go = go_runtime(server_config, readiness).await;
            let mut client_config = client_config;
            client_config["inbounds"][0]["port"] = json!(0);
            let rust = start(client_config).await;
            let proxy = rust.local_addrs()[0].addr;
            (go, rust, proxy)
        } else {
            let mut server_config = server_config;
            server_config["inbounds"]
                .as_array_mut()
                .unwrap()
                .truncate(1);
            let rust = start(server_config).await;
            let go = go_runtime(client_config, readiness).await;
            (go, rust, readiness)
        };
        let payload = b"Go WireGuard interop";
        let (done, wait) = tokio::sync::oneshot::channel();
        let client = async {
            let mut stream = via_socks(proxy, target(false, 80)).await;
            stream.write_all(payload).await.unwrap();
            let mut received = [0; 20];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, payload);
            done.send(()).unwrap();
        };
        let echo = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = [0; 20];
            stream.read_exact(&mut received).await.unwrap();
            stream.write_all(&received).await.unwrap();
            wait.await.unwrap();
        };
        let udp_echo = async {
            let mut payload = [0; 64];
            let (len, source) = udp_origin.recv_from(&mut payload).await.unwrap();
            udp_origin.send_to(&payload[..len], source).await.unwrap();
        };
        tokio::join!(
            echo,
            client,
            udp_echo,
            via_udp(proxy, target(false, 53), b"Go WireGuard UDP")
        );
        rust.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn rust_client_go_server() {
    go_interop(true).await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_client_rust_server() {
    go_interop(false).await;
}
