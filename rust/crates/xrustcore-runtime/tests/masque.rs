use std::{
    fs::File,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use xrustcore_api::{
    ApiClient,
    handler::{
        AddUserOperation, AlterInboundRequest, GetInboundUserRequest, ListInboundsRequest,
        RemoveUserOperation,
    },
};
use xrustcore_config::ConfigValue;
use xrustcore_dns::wire::{Message, Record, RecordClass, RecordData, RecordType};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::{common::protocol::User, proxy::masque as masque_proto},
};
use xrustcore_proxy::connect_socks5;
use xrustcore_proxy::socks::{
    Socks5ClientConfig, Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply,
    decode_udp_packet, encode_request, encode_udp_packet,
};
use xrustcore_runtime::Runtime;
use xrustcore_util::base64;

const NAME: &str = "masque.runtime.test";
const LIMIT: Duration = Duration::from_secs(25);

fn key() -> CertifiedKey<KeyPair> {
    generate_simple_self_signed(vec![NAME.to_owned()]).unwrap()
}

fn server_config(key: &CertifiedKey<KeyPair>, alpn: &[&str], redirect: SocketAddr) -> Value {
    json!({
        "inbounds": [{
            "tag": "masque",
            "protocol": "masque",
            "listen": "127.0.0.1",
            "port": 0,
            "settings": {
                "users": [{"email": "u@example.com", "pass": "secret"}],
                "address": ["10.13.0.1/24", "fd13::1/64"],
                "mtu": 1300
            },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "masqueSettings": {"path": "/connect-ip"},
                "tlsSettings": {
                    "alpn": alpn,
                    "certificates": [{
                        "certificate": key.cert.pem().lines().map(str::to_owned).collect::<Vec<_>>(),
                        "key": key.signing_key.serialize_pem().lines().map(str::to_owned).collect::<Vec<_>>()
                    }]
                }
            }
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"redirect": redirect.to_string()}
        }]
    })
}

fn client_config(
    server: SocketAddr,
    key: &CertifiedKey<KeyPair>,
    alpn: &[&str],
    password: &str,
) -> Value {
    json!({
        "inbounds": [
            {
                "tag": "socks",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": 0,
                "settings": {"udp": true}
            },
            {
                "tag": "http",
                "protocol": "http",
                "listen": "127.0.0.1",
                "port": 0,
                "settings": {}
            }
        ],
        "outbounds": [{
            "tag": "masque",
            "protocol": "masque",
            "settings": {
                "address": server.ip().to_string(),
                "port": server.port(),
                "remoteDNS": ["198.51.100.53"]
            },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "masqueSettings": {
                    "path": "/connect-ip",
                    "user": "u@example.com",
                    "pass": password
                },
                "tlsSettings": {
                    "serverName": NAME,
                    "disableSystemRoot": true,
                    "alpn": alpn,
                    "certificates": [{
                        "usage": "verify",
                        "certificate": key.cert.pem().lines().map(str::to_owned).collect::<Vec<_>>()
                    }]
                }
            }
        }]
    })
}

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

async fn start(value: Value) -> Runtime {
    let runtime = runtime(value);
    runtime.start().await.unwrap();
    runtime
}

fn address_of(runtime: &Runtime, tag: &str) -> SocketAddr {
    runtime
        .local_addrs()
        .into_iter()
        .find(|bound| bound.tag == tag)
        .unwrap_or_else(|| panic!("missing inbound {tag}"))
        .addr
}

fn destination(addr: SocketAddr) -> Destination {
    Destination::new(
        Network::Tcp,
        addr.ip().to_canonical().into(),
        Port::new(addr.port()),
    )
    .unwrap()
}

fn spawn_tcp_echo(listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    tasks.spawn(async move {
                        let mut data = Vec::new();
                        if stream.read_to_end(&mut data).await.is_ok() {
                            let _ = stream.write_all(&data).await;
                            let _ = stream.shutdown().await;
                        }
                    });
                }
            }
        }
    })
}

fn spawn_immediate_tcp_echo(listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    })
}

fn spawn_udp_echo(socket: UdpSocket) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    })
}

async fn spawn_echoes() -> (SocketAddr, JoinHandle<()>, JoinHandle<()>) {
    loop {
        let Ok(tcp) = TcpListener::bind("127.0.0.1:0").await else {
            continue;
        };
        let Ok(addr) = tcp.local_addr() else {
            continue;
        };
        if let Ok(udp) = UdpSocket::bind(addr).await {
            return (addr, spawn_tcp_echo(tcp), spawn_udp_echo(udp));
        }
    }
}

async fn socks_connect(proxy: SocketAddr, target: Destination) -> TcpStream {
    connect_socks5(
        TcpStream::connect(proxy).await.unwrap(),
        &Socks5ClientConfig::default(),
        target,
    )
    .await
    .unwrap()
}

async fn http_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "unexpected HTTP reply: {}",
        String::from_utf8_lossy(&head)
    );
    stream
}

async fn expect_echo(mut stream: impl AsyncRead + AsyncWrite + Unpin, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, payload);
}

async fn socks_udp_associate(proxy: SocketAddr) -> (TcpStream, UdpSocket, SocketAddr) {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client.local_addr().unwrap();
    let mut control = TcpStream::connect(proxy).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let request = SocksRequest {
        command: SocksCommand::UdpAssociate,
        destination: Destination::new(
            Network::Udp,
            client_addr.ip().to_canonical().into(),
            Port::new(client_addr.port()),
        )
        .unwrap(),
    };
    let mut wire = Vec::new();
    encode_request(&request, &mut wire).unwrap();
    control.write_all(&wire).await.unwrap();
    let mut reply = vec![0u8; 4];
    control.read_exact(&mut reply).await.unwrap();
    let size = match reply[3] {
        1 => 4,
        4 => 16,
        other => panic!("unexpected relay ATYP {other}"),
    };
    reply.resize(4 + size + 2, 0);
    control.read_exact(&mut reply[4..]).await.unwrap();
    let (parsed, _) = decode_reply(&reply).unwrap();
    assert_eq!(parsed.code, Socks5ReplyCode::Success);
    let relay: SocketAddr = format!("{}:{}", parsed.address, parsed.port)
        .parse()
        .unwrap();
    (control, client, relay)
}

async fn run_e2e(alpn: &[&str]) {
    let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
    let key = key();
    let server = start(server_config(&key, alpn, redirect)).await;
    let server_addr = address_of(&server, "masque");
    let client = start(client_config(server_addr, &key, alpn, "secret")).await;
    let socks = address_of(&client, "socks");
    let http = address_of(&client, "http");
    let target: SocketAddr = "203.0.113.10:80".parse().unwrap();

    let stream = socks_connect(socks, destination(target)).await;
    expect_echo(stream, b"hello over masque").await;

    let stream = http_connect(http, target).await;
    expect_echo(stream, b"hello over http connect").await;

    let large: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
    let stream = socks_connect(socks, destination(target)).await;
    expect_echo(stream, &large).await;

    let mut parallel = JoinSet::new();
    for task_id in 0..4 {
        let proxy = socks;
        parallel.spawn(async move {
            let payload: Vec<u8> = (0..64 * 1024)
                .map(|i| ((i + task_id * 17) % 251) as u8)
                .collect();
            let stream = socks_connect(proxy, destination(target)).await;
            expect_echo(stream, &payload).await;
        });
    }
    while let Some(result) = parallel.join_next().await {
        result.unwrap();
    }

    let (_control, udp_client, relay) = socks_udp_associate(socks).await;
    let udp_target = Destination::new(
        Network::Udp,
        IpAddr::from([203, 0, 113, 10]).into(),
        Port::new(53),
    )
    .unwrap();
    for payload in [b"udp one".as_slice(), b"udp two".as_slice()] {
        let mut wire = Vec::new();
        encode_udp_packet(&udp_target, payload, &mut wire).unwrap();
        udp_client.send_to(&wire, relay).await.unwrap();
        let mut buffer = vec![0u8; 65_535];
        let (size, from) = timeout(LIMIT, udp_client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, relay);
        let (source, reply) = decode_udp_packet(&buffer[..size]).unwrap();
        assert_eq!(source, udp_target);
        assert_eq!(reply, payload);
    }

    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
    tcp_echo.abort();
    udp_echo.abort();
    let _ = TcpListener::bind(server_addr).await;
}

#[tokio::test]
async fn h2_e2e_socks_http_large_parallel_half_close_and_udp() {
    timeout(Duration::from_secs(30), run_e2e(&["h2"]))
        .await
        .unwrap();
}

#[tokio::test]
async fn h3_e2e_socks_http_large_parallel_half_close_and_udp() {
    timeout(Duration::from_secs(30), run_e2e(&["h3"]))
        .await
        .unwrap();
}

#[tokio::test]
async fn wrong_password_is_rejected() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let server = start(server_config(&key, &["h2"], redirect)).await;
        let server_addr = address_of(&server, "masque");
        let client = start(client_config(server_addr, &key, &["h2"], "wrong")).await;
        let socks = address_of(&client, "socks");
        let target = destination("203.0.113.10:80".parse().unwrap());
        let result = timeout(
            Duration::from_secs(10),
            connect_socks5(
                TcpStream::connect(socks).await.unwrap(),
                &Socks5ClientConfig::default(),
                target,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "wrong password was accepted");
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn address_pool_releases_on_tunnel_close() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let mut config = server_config(&key, &["h2"], redirect);
        config["inbounds"][0]["settings"]["address"] = json!(["10.13.0.1/30"]);
        let server = start(config).await;
        let server_addr = address_of(&server, "masque");
        let target = destination("203.0.113.10:80".parse().unwrap());
        for _ in 0..2 {
            let client = start(client_config(server_addr, &key, &["h2"], "secret")).await;
            let socks = address_of(&client, "socks");
            let stream = socks_connect(socks, target.clone()).await;
            expect_echo(stream, b"pool address").await;
            client.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_and_h3_shutdown_release_listening_ports() {
    timeout(LIMIT, async {
        for (alpn, want_udp) in [(&["h2"][..], false), (&["h3"][..], true)] {
            let port = if want_udp {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                socket.local_addr().unwrap().port()
            } else {
                let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                socket.local_addr().unwrap().port()
            };
            let key = key();
            let mut config = server_config(&key, alpn, "127.0.0.1:9".parse().unwrap());
            config["inbounds"][0]["port"] = json!(port);
            let server = start(config).await;
            let bound = server.local_addrs().remove(0);
            assert_eq!(bound.addr.port(), port);
            assert_eq!(bound.network == Network::Udp, want_udp);
            server.shutdown().await.unwrap();
            if want_udp {
                let _ = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
            } else {
                let _ = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rollback_releases_bound_masque_listener() {
    timeout(LIMIT, async {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let key = key();
        let mut first = server_config(&key, &["h2"], "127.0.0.1:9".parse().unwrap());
        first["inbounds"][0]["port"] = json!(port);
        let mut second = first["inbounds"][0].clone();
        second["tag"] = json!("masque-2");
        let mut config = first;
        config["inbounds"].as_array_mut().unwrap().push(second);
        let runtime = runtime(config);
        assert!(runtime.start().await.is_err());
        let _ = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    })
    .await
    .unwrap();
}

async fn expect_no_echo(mut stream: TcpStream, payload: &[u8]) {
    let _ = stream.write_all(payload).await;
    let _ = stream.shutdown().await;
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply).await;
    assert_ne!(reply, payload);
}

async fn spawn_dns_responder() -> (SocketAddr, Arc<Mutex<Vec<RecordType>>>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_task = seen.clone();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 2048];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let Ok(query) = Message::parse(&buffer[..size]) else {
                continue;
            };
            let Some(question) = query.questions.first().cloned() else {
                continue;
            };
            seen_task.lock().unwrap().push(question.qtype);
            let mut response = Message::default();
            response.header.id = query.header.id;
            response.header.flags = 0x8180;
            response.questions = vec![question.clone()];
            let data = match question.qtype {
                RecordType::A => Some(RecordData::A(Ipv4Addr::new(203, 0, 113, 77))),
                RecordType::AAAA => Some(RecordData::Aaaa(Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77,
                ))),
                _ => None,
            };
            if let Some(data) = data {
                response.answers.push(Record {
                    name: question.name,
                    class: RecordClass::IN,
                    ttl: 60,
                    data,
                });
            }
            if let Ok(bytes) = response.to_bytes() {
                let _ = socket.send_to(&bytes, peer).await;
            }
        }
    });
    (addr, seen, task)
}

#[tokio::test]
async fn multiple_clients_and_ipv6_target() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let server = start(server_config(&key, &["h2"], redirect)).await;
        let server_addr = address_of(&server, "masque");
        let client_a = start(client_config(server_addr, &key, &["h2"], "secret")).await;
        let client_b = start(client_config(server_addr, &key, &["h2"], "secret")).await;
        let socks_a = address_of(&client_a, "socks");
        let socks_b = address_of(&client_b, "socks");
        let target_v4 = destination("203.0.113.10:80".parse().unwrap());
        let target_v6 = destination("[2001:db8::1234]:80".parse().unwrap());
        let stream = socks_connect(socks_a, target_v6.clone()).await;
        expect_echo(stream, b"ipv6 target").await;
        let mut tasks = JoinSet::new();
        for (proxy, target) in [
            (socks_a, target_v4.clone()),
            (socks_b, target_v4.clone()),
            (socks_b, target_v6),
        ] {
            tasks.spawn(async move {
                let stream = socks_connect(proxy, target).await;
                expect_echo(stream, b"parallel client").await;
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        client_a.shutdown().await.unwrap();
        client_b.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn domain_target_uses_remote_dns_and_ip_strategy() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let (dns_addr, seen, dns_task) = spawn_dns_responder().await;
        let key = key();
        let mut server_cfg = server_config(&key, &["h2"], redirect);
        server_cfg["outbounds"] = json!([
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"redirect": redirect.to_string()}
            },
            {
                "tag": "dns",
                "protocol": "freedom",
                "settings": {"redirect": dns_addr.to_string()}
            }
        ]);
        server_cfg["routing"] = json!({
            "rules": [{"ip": ["198.51.100.53/32"], "outboundTag": "dns"}]
        });
        let server = start(server_cfg).await;
        let server_addr = address_of(&server, "masque");
        let target: Destination = "echo.test:80".parse().unwrap();

        let client = start(client_config(server_addr, &key, &["h2"], "secret")).await;
        let socks = address_of(&client, "socks");
        let stream = socks_connect(socks, target.clone()).await;
        expect_echo(stream, b"domain default").await;
        {
            let queries = seen.lock().unwrap();
            assert!(queries.contains(&RecordType::A), "{queries:?}");
            assert!(queries.contains(&RecordType::AAAA), "{queries:?}");
        }
        client.shutdown().await.unwrap();

        for strategy in ["ForceIPv4", "ForceIPv6"] {
            let mut cfg = client_config(server_addr, &key, &["h2"], "secret");
            cfg["outbounds"][0]["streamSettings"]["sockopt"] = json!({"domainStrategy": strategy});
            let client = start(cfg).await;
            let socks = address_of(&client, "socks");
            let stream = socks_connect(socks, target.clone()).await;
            expect_echo(stream, strategy.as_bytes()).await;
            client.shutdown().await.unwrap();
        }

        server.shutdown().await.unwrap();
        dns_task.abort();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_blackhole_user_and_http_sniffing() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let mut server_cfg = server_config(&key, &["h2"], redirect);
        server_cfg["inbounds"][0]["settings"]["users"] = json!([
            {"email": "allowed@example.com", "pass": "secret"},
            {"email": "blocked@example.com", "pass": "secret"}
        ]);
        server_cfg["inbounds"][0]["sniffing"] = json!({
            "enabled": true,
            "destOverride": ["http"]
        });
        server_cfg["outbounds"] = json!([
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"redirect": redirect.to_string()}
            },
            {"tag": "blocked", "protocol": "blackhole"}
        ]);
        server_cfg["routing"] = json!({
            "rules": [
                {"user": ["blocked@example.com"], "outboundTag": "blocked"},
                {"domain": ["blocked.test"], "outboundTag": "blocked"}
            ]
        });
        let server = start(server_cfg).await;
        let server_addr = address_of(&server, "masque");
        let target = destination("203.0.113.20:80".parse().unwrap());

        // Allowed user, sniffed HTTP Host allowed.test goes through direct.
        let mut cfg = client_config(server_addr, &key, &["h2"], "secret");
        cfg["outbounds"][0]["streamSettings"]["masqueSettings"]["user"] =
            json!("allowed@example.com");
        let client = start(cfg).await;
        let socks = address_of(&client, "socks");
        let request = b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n";
        let stream = socks_connect(socks, target.clone()).await;
        expect_echo(stream, request).await;
        // Sniffed blocked.test domain is routed to blackhole.
        let stream = socks_connect(socks, target.clone()).await;
        let blocked = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
        expect_no_echo(stream, blocked).await;
        client.shutdown().await.unwrap();

        // Blocked user is rejected by the server routing rule.
        let mut cfg = client_config(server_addr, &key, &["h2"], "secret");
        cfg["outbounds"][0]["streamSettings"]["masqueSettings"]["user"] =
            json!("blocked@example.com");
        let client = start(cfg).await;
        let socks = address_of(&client, "socks");
        let stream = socks_connect(socks, target).await;
        expect_no_echo(stream, request).await;
        client.shutdown().await.unwrap();

        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_routing_blackhole_denies_target() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let server = start(server_config(&key, &["h2"], redirect)).await;
        let server_addr = address_of(&server, "masque");
        let mut cfg = client_config(server_addr, &key, &["h2"], "secret");
        cfg["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag": "blocked", "protocol": "blackhole"}));
        cfg["routing"] = json!({
            "rules": [{"ip": ["203.0.113.66/32"], "outboundTag": "blocked"}]
        });
        let client = start(cfg).await;
        let socks = address_of(&client, "socks");
        let blocked = connect_socks5(
            TcpStream::connect(socks).await.unwrap(),
            &Socks5ClientConfig::default(),
            destination("203.0.113.66:80".parse().unwrap()),
        )
        .await;
        assert!(blocked.is_err(), "blocked target was accepted");
        let stream = socks_connect(socks, destination("203.0.113.10:80".parse().unwrap())).await;
        expect_echo(stream, b"allowed target").await;
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn malformed_traffic_does_not_break_listener() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let port = loop {
            let Ok(tcp) = TcpListener::bind("127.0.0.1:0").await else {
                continue;
            };
            let Ok(addr) = tcp.local_addr() else {
                continue;
            };
            if UdpSocket::bind(addr).await.is_ok() {
                break addr.port();
            }
        };
        let key = key();
        let mut server_cfg = server_config(&key, &["h2", "h3"], redirect);
        server_cfg["inbounds"][0]["port"] = json!(port);
        let server = start(server_cfg).await;
        let mut raw = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        raw.write_all(b"not a TLS client hello\x00\xff\x01\x02")
            .await
            .unwrap();
        drop(raw);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(b"random datagram, not QUIC", ("127.0.0.1", port))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let client = start(client_config(
            format!("127.0.0.1:{port}").parse().unwrap(),
            &key,
            &["h2"],
            "secret",
        ))
        .await;
        let socks = address_of(&client, "socks");
        let stream = socks_connect(socks, destination("203.0.113.10:80".parse().unwrap())).await;
        expect_echo(stream, b"after malformed traffic").await;
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

fn warp_spki(key: &KeyPair) -> Vec<u8> {
    let point = key.public_key_raw();
    let mut spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    spki.extend_from_slice(point);
    spki
}

async fn run_warp(alpn: &[&str]) {
    let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
    let server_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let client_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    let cert = params.self_signed(&server_key).unwrap();
    let cert_pem: Vec<String> = cert.pem().lines().map(str::to_owned).collect();
    let key_pem: Vec<String> = server_key
        .serialize_pem()
        .lines()
        .map(str::to_owned)
        .collect();
    let warp_server = json!({
        "inbounds": [{
            "tag": "masque",
            "protocol": "masque",
            "listen": "127.0.0.1",
            "port": 0,
            "settings": {
                "users": [{"email": "u@example.com", "pass": "secret"}],
                "address": ["172.16.0.1/24"],
                "mtu": 1300
            },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "masqueSettings": {"path": "/"},
                "tlsSettings": {
                    "alpn": alpn,
                    "certificates": [{"certificate": cert_pem, "key": key_pem}]
                }
            }
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"redirect": redirect.to_string()}
        }]
    });
    let server = start(warp_server).await;
    let server_addr = address_of(&server, "masque");
    let auth = base64::STANDARD.encode(b"u@example.com:secret");
    let warp_client = json!({
        "inbounds": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": 0
        }],
        "outbounds": [{
            "tag": "masque",
            "protocol": "masque",
            "settings": {
                "address": "127.0.0.1",
                "port": server_addr.port(),
                "remoteDNS": ["198.51.100.53"]
            },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "tlsSettings": {
                    "serverName": NAME,
                    "disableSystemRoot": true,
                    "alpn": alpn
                },
                "masqueSettings": {
                    "headers": {"Authorization": format!("Basic {auth}")},
                    "warp": {
                        "privateKey": base64::STANDARD.encode(&client_key.serialize_der()),
                        "publicKey": base64::STANDARD.encode(&warp_spki(&server_key)),
                        "address": ["172.16.0.2/32"]
                    }
                }
            }
        }]
    });
    let client = start(warp_client).await;
    let socks = address_of(&client, "socks");
    let stream = socks_connect(socks, destination("203.0.113.10:80".parse().unwrap())).await;
    expect_echo(stream, b"warp connect-ip").await;
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
    tcp_echo.abort();
    udp_echo.abort();
}

#[tokio::test]
async fn warp_client_h2_and_h3() {
    timeout(Duration::from_secs(30), async {
        run_warp(&["h2"]).await;
        run_warp(&["h3"]).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_traffic_stats_count_inbound_and_outbound_bytes() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let policy = json!({
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        });
        let mut server_cfg = server_config(&key, &["h2"], redirect);
        server_cfg["stats"] = json!({});
        server_cfg["policy"] = policy.clone();
        let server = start(server_cfg).await;
        let server_addr = address_of(&server, "masque");
        let mut client_cfg = client_config(server_addr, &key, &["h2"], "secret");
        client_cfg["stats"] = json!({});
        client_cfg["policy"] = policy;
        let client = start(client_cfg).await;
        let socks = address_of(&client, "socks");
        let payload = vec![b'z'; 128];
        let stream = socks_connect(socks, destination("203.0.113.10:80".parse().unwrap())).await;
        expect_echo(stream, &payload).await;
        let server_stats = server.stats().unwrap();
        let client_stats = client.stats().unwrap();
        let mut ok = false;
        for _ in 0..40 {
            let inbound_up = server_stats
                .get("inbound>>>masque>>>traffic>>>uplink")
                .map_or(0, |counter| counter.value());
            let inbound_down = server_stats
                .get("inbound>>>masque>>>traffic>>>downlink")
                .map_or(0, |counter| counter.value());
            let outbound_up = client_stats
                .get("outbound>>>masque>>>traffic>>>uplink")
                .map_or(0, |counter| counter.value());
            let outbound_down = client_stats
                .get("outbound>>>masque>>>traffic>>>downlink")
                .map_or(0, |counter| counter.value());
            if inbound_up == 128
                && inbound_down == 128
                && outbound_up == 128
                && outbound_down == 128
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "MASQUE stats were not updated: server={:?} client={:?}",
            server_stats.snapshot(),
            client_stats.snapshot()
        );
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn users_api_add_remove_list_and_count() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let mut server_cfg = server_config(&key, &["h2"], redirect);
        server_cfg["inbounds"][0]["settings"]["users"] = json!([]);
        server_cfg["api"] = json!({
            "tag": "api",
            "listen": "127.0.0.1:0",
            "services": ["HandlerService"]
        });
        let server = start(server_cfg).await;
        let server_addr = address_of(&server, "masque");
        let api_addr = server.api_addrs()[0];
        let mut api = ApiClient::connect(&api_addr.to_string(), LIMIT)
            .await
            .unwrap();
        let query = GetInboundUserRequest {
            tag: "masque".into(),
            email: String::new(),
        };
        assert_eq!(
            api.handler
                .get_inbound_users_count(query.clone())
                .await
                .unwrap()
                .into_inner()
                .count,
            0
        );
        let inbounds = api
            .handler
            .list_inbounds(ListInboundsRequest { is_only_tags: true })
            .await
            .unwrap()
            .into_inner()
            .inbounds;
        assert!(inbounds.iter().any(|inbound| inbound.tag == "masque"));

        let user = User {
            email: "live@example.com".into(),
            level: 2,
            account: Some(TypedMessage::pack(&masque_proto::Account {
                password: "livepass".into(),
            })),
        };
        api.handler
            .alter_inbound(AlterInboundRequest {
                tag: "masque".into(),
                operation: Some(TypedMessage::pack(&AddUserOperation {
                    user: Some(user.clone()),
                })),
            })
            .await
            .unwrap();
        let mut user_query = query.clone();
        user_query.email = "LIVE@example.com".into();
        assert_eq!(
            api.handler
                .get_inbound_users(user_query.clone())
                .await
                .unwrap()
                .into_inner()
                .users,
            std::slice::from_ref(&user)
        );
        assert_eq!(
            api.handler
                .get_inbound_users_count(query.clone())
                .await
                .unwrap()
                .into_inner()
                .count,
            1
        );

        let mut cfg = client_config(server_addr, &key, &["h2"], "livepass");
        cfg["outbounds"][0]["streamSettings"]["masqueSettings"]["user"] = json!("live@example.com");
        let client = start(cfg).await;
        let socks = address_of(&client, "socks");
        let stream = socks_connect(socks, destination("203.0.113.10:80".parse().unwrap())).await;
        expect_echo(stream, b"dynamic user").await;

        api.handler
            .alter_inbound(AlterInboundRequest {
                tag: "masque".into(),
                operation: Some(TypedMessage::pack(&RemoveUserOperation {
                    email: "live@example.com".into(),
                })),
            })
            .await
            .unwrap();
        assert_eq!(
            api.handler
                .get_inbound_users_count(query)
                .await
                .unwrap()
                .into_inner()
                .count,
            0
        );
        let mut rejected_cfg = client_config(server_addr, &key, &["h2"], "livepass");
        rejected_cfg["outbounds"][0]["streamSettings"]["masqueSettings"]["user"] =
            json!("live@example.com");
        let rejected = start(rejected_cfg).await;
        let rejected_socks = address_of(&rejected, "socks");
        let result = connect_socks5(
            TcpStream::connect(rejected_socks).await.unwrap(),
            &Socks5ClientConfig::default(),
            destination("203.0.113.10:80".parse().unwrap()),
        )
        .await;
        assert!(result.is_err(), "removed user was accepted");

        rejected.shutdown().await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

fn go_xray() -> Option<PathBuf> {
    std::env::var_os("XRUSTCORE_GO_XRAY").map(PathBuf::from)
}

async fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn wait_port(child: &mut Child, addr: SocketAddr, log: &std::path::Path) {
    for _ in 0..200 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            let output = std::fs::read_to_string(log).unwrap_or_default();
            panic!("Go Xray exited early with {status}:\n{output}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let output = std::fs::read_to_string(log).unwrap_or_default();
    let _ = child.kill();
    panic!("Go Xray did not listen on {addr}:\n{output}");
}

fn go_cert(key: &CertifiedKey<KeyPair>) -> (Vec<String>, Vec<String>) {
    (
        key.cert.pem().lines().map(str::to_owned).collect(),
        key.signing_key
            .serialize_pem()
            .lines()
            .map(str::to_owned)
            .collect(),
    )
}

fn start_go_xray(dir: &std::path::Path, config: &Value) -> (Child, PathBuf) {
    let binary = go_xray().expect("XRUSTCORE_GO_XRAY is not set");
    let config_path = dir.join("config.json");
    let log_path = dir.join("xray.log");
    std::fs::write(&config_path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
    let log = File::create(&log_path).unwrap();
    let error_log = log.try_clone().unwrap();
    let child = Command::new(binary)
        .arg("run")
        .arg("-c")
        .arg(&config_path)
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(error_log))
        .spawn()
        .unwrap();
    (child, log_path)
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/root/tmp/xray-hray"]
async fn go_interop_go_masque_server_rust_client_h2() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = listener.local_addr().unwrap();
        let tcp_echo = spawn_immediate_tcp_echo(listener);
        let key = key();
        let (cert, secret) = go_cert(&key);
        let port = free_tcp_port().await;
        let config = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "masque",
                "protocol": "masque",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {
                    "users": [{"email": "u@example.com", "pass": "secret"}],
                    "address": ["10.13.0.1/24", "fd13::1/64"],
                    "mtu": 1300
                },
                "streamSettings": {
                    "network": "masque",
                    "security": "tls",
                    "masqueSettings": {"path": "/connect-ip"},
                    "tlsSettings": {
                        "alpn": ["h2"],
                        "certificates": [{"certificate": cert, "key": secret}]
                    }
                }
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "redirect": redirect.to_string(),
                    "firewall": [{"action": "allow", "ip": ["127.0.0.1/32"]}]
                }
            }]
        });
        let dir = tempfile::tempdir().unwrap();
        let (mut child, log) = start_go_xray(dir.path(), &config);
        wait_port(
            &mut child,
            format!("127.0.0.1:{port}").parse().unwrap(),
            &log,
        )
        .await;
        let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let client = start(client_config(server_addr, &key, &["h2"], "secret")).await;
        let socks = address_of(&client, "socks");
        let payload = b"rust client to go server";
        let mut stream =
            socks_connect(socks, destination("203.0.113.10:80".parse().unwrap())).await;
        stream.write_all(payload).await.unwrap();
        let mut reply = vec![0u8; payload.len()];
        let read = timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await;
        if !matches!(read, Ok(Ok(_))) || reply != payload {
            eprintln!(
                "Go server log:\n{}",
                std::fs::read_to_string(&log).unwrap_or_default()
            );
        }
        read.unwrap().unwrap();
        assert_eq!(reply, payload);
        drop(stream);
        client.shutdown().await.unwrap();
        let _ = child.kill();
        let _ = child.wait();
        tcp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/root/tmp/xray-hray"]
async fn go_interop_rust_masque_server_go_client_h2() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = listener.local_addr().unwrap();
        let tcp_echo = spawn_immediate_tcp_echo(listener);
        let key = key();
        let port = free_tcp_port().await;
        let mut server_cfg = server_config(&key, &["h2"], redirect);
        server_cfg["inbounds"][0]["port"] = json!(port);
        let server = start(server_cfg).await;
        let server_addr = address_of(&server, "masque");
        let (cert, _) = go_cert(&key);
        let socks_port = free_tcp_port().await;
        let config = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "socks",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "settings": {"udp": true}
            }],
            "outbounds": [{
                "tag": "masque",
                "protocol": "masque",
                "settings": {
                    "address": "127.0.0.1",
                    "port": server_addr.port(),
                    "remoteDNS": ["198.51.100.53"]
                },
                "streamSettings": {
                    "network": "masque",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": NAME,
                        "disableSystemRoot": true,
                        "alpn": ["h2"],
                        "certificates": [{"usage": "verify", "certificate": cert}]
                    },
                    "masqueSettings": {
                        "path": "/connect-ip",
                        "user": "u@example.com",
                        "pass": "secret"
                    }
                }
            }]
        });
        let dir = tempfile::tempdir().unwrap();
        let (mut child, log) = start_go_xray(dir.path(), &config);
        let socks_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
        wait_port(&mut child, socks_addr, &log).await;
        let payload = b"go client to rust server";
        let mut stream = connect_socks5(
            TcpStream::connect(socks_addr).await.unwrap(),
            &Socks5ClientConfig::default(),
            destination("203.0.113.10:80".parse().unwrap()),
        )
        .await
        .unwrap();
        stream.write_all(payload).await.unwrap();
        let mut reply = vec![0u8; payload.len()];
        let read = timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await;
        if !matches!(read, Ok(Ok(_))) || reply != payload {
            eprintln!(
                "Go client log:\n{}",
                std::fs::read_to_string(&log).unwrap_or_default()
            );
        }
        read.unwrap().unwrap();
        assert_eq!(reply, payload);
        drop(stream);
        let _ = child.kill();
        let _ = child.wait();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_invalid_masque_configurations() {
    let key = key();
    let cert = key
        .cert
        .pem()
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let secret = key
        .signing_key
        .serialize_pem()
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let valid_tls = json!({
        "alpn": ["h2"],
        "certificates": [{"certificate": cert, "key": secret}]
    });
    let base_inbound = |protocol: &str, stream: Value| {
        json!({
            "inbounds": [{
                "tag": "m",
                "protocol": protocol,
                "listen": "127.0.0.1",
                "port": 0,
                "settings": {
                    "users": [{"email": "u", "pass": "p"}],
                    "address": ["10.13.0.1/24"]
                },
                "streamSettings": stream
            }],
            "outbounds": [{"protocol": "freedom"}]
        })
    };
    // Missing TLS on a masque inbound is rejected by runtime validation.
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(base_inbound(
            "masque",
            json!({"network": "masque"})
        )))
        .is_err()
    );
    // Masque inbound with the wrong carrier.
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(base_inbound(
            "masque",
            json!({"network": "raw", "security": "tls", "tlsSettings": valid_tls})
        )))
        .is_err()
    );
    // Masque transport on the wrong inbound protocol is rejected by schema.
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(base_inbound(
            "vless",
            json!({"network": "masque", "security": "tls", "tlsSettings": valid_tls})
        )))
        .is_err()
    );
    // Invalid CIDR / MTU / duplicate case-insensitive user.
    let mut bad = base_inbound(
        "masque",
        json!({"network": "masque", "security": "tls", "tlsSettings": valid_tls}),
    );
    bad["inbounds"][0]["settings"]["address"] = json!(["10.13.0.1"]);
    assert!(Runtime::from_config_value(&ConfigValue::Json(bad)).is_err());
    let mut bad = base_inbound(
        "masque",
        json!({"network": "masque", "security": "tls", "tlsSettings": valid_tls}),
    );
    bad["inbounds"][0]["settings"]["mtu"] = json!(1000);
    assert!(Runtime::from_config_value(&ConfigValue::Json(bad)).is_err());
    let mut bad = base_inbound(
        "masque",
        json!({"network": "masque", "security": "tls", "tlsSettings": valid_tls}),
    );
    bad["inbounds"][0]["settings"]["users"] = json!([
        {"email": "a@example.com", "pass": "p"},
        {"email": "A@example.com", "pass": "q"}
    ]);
    assert!(Runtime::from_config_value(&ConfigValue::Json(bad)).is_err());

    // Client errors: missing port, invalid remoteDNS, wrong carrier, missing TLS.
    let client = |settings: Value, stream: Value| {
        json!({
            "inbounds": [{"tag": "s", "protocol": "socks", "listen": "127.0.0.1", "port": 0}],
            "outbounds": [{
                "tag": "m",
                "protocol": "masque",
                "settings": settings,
                "streamSettings": stream
            }]
        })
    };
    let tls_client = json!({
        "network": "masque",
        "security": "tls",
        "tlsSettings": {"serverName": NAME, "alpn": ["h2"]}
    });
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(client(
            json!({"address": "127.0.0.1"}),
            tls_client.clone()
        )))
        .is_err()
    );
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(client(
            json!({"address": "127.0.0.1", "port": 443, "remoteDNS": ["not-an-ip"]}),
            tls_client.clone()
        )))
        .is_err()
    );
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(client(
            json!({"address": "127.0.0.1", "port": 443}),
            json!({"network": "raw", "security": "tls"})
        )))
        .is_err()
    );
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(client(
            json!({"address": "127.0.0.1", "port": 443}),
            json!({"network": "masque", "security": "none"})
        )))
        .is_err()
    );
}
