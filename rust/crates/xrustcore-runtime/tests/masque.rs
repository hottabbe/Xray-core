use std::{
    fs::File,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use rcgen::{CertifiedKey, KeyPair, PublicKeyData, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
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
    xray::{
        common::protocol::User,
        proxy::masque as masque_proto,
        transport::internet::{TransportConfig, masque as transport_masque, tls as tls_proto},
    },
};
use xrustcore_proxy::connect_socks5;
use xrustcore_proxy::socks::{
    Socks5ClientConfig, Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply,
    decode_udp_packet, encode_request, encode_udp_packet,
};
use xrustcore_runtime::Runtime;
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    DialContext, MemoryStreamConfig, StreamConfig, TransportError,
    connectip::WriteResult,
    masque::{MasqueClient, MasqueConn},
};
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
            "settings": {"firewall":[{"action":"allow"}],"redirect": redirect.to_string()}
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

async fn echo_exact<S>(stream: S, payload: &[u8])
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async {
        writer.write_all(payload).await.unwrap();
        writer.flush().await.unwrap();
    };
    let read = async {
        let mut reply = vec![0u8; payload.len()];
        reader.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    };
    tokio::join!(write, read);
}

async fn free_udp_port() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.local_addr().unwrap().port()
}

async fn wait_udp_port(child: &mut Child, addr: SocketAddr, log: &Path) {
    for _ in 0..200 {
        match UdpSocket::bind(addr).await {
            Ok(socket) => drop(socket),
            Err(_) => return,
        }
        if let Ok(Some(status)) = child.try_wait() {
            let output = std::fs::read_to_string(log).unwrap_or_default();
            panic!("Go Xray exited early with {status}:\n{output}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let output = std::fs::read_to_string(log).unwrap_or_default();
    let _ = child.kill();
    panic!("Go Xray did not listen on UDP {addr}:\n{output}");
}

fn raw_masque_memory(path: &str, key: &CertifiedKey<KeyPair>, alpn: &[&str]) -> MemoryStreamConfig {
    raw_masque_memory_with_credentials(path, key, alpn, "u@example.com:secret")
}

fn raw_masque_memory_with_credentials(
    path: &str,
    key: &CertifiedKey<KeyPair>,
    alpn: &[&str],
    credentials: &str,
) -> MemoryStreamConfig {
    let tls = tls_proto::Config {
        server_name: NAME.into(),
        disable_system_root: true,
        certificate: vec![tls_proto::Certificate {
            certificate: key.cert.der().to_vec(),
            usage: tls_proto::certificate::Usage::AuthorityVerify.into(),
            ..Default::default()
        }],
        next_protocol: alpn.iter().map(|value| (*value).to_owned()).collect(),
        ..Default::default()
    };
    let mut headers = std::collections::HashMap::new();
    headers.insert(
        "Authorization".into(),
        format!("Basic {}", base64::STANDARD.encode(credentials.as_bytes())),
    );
    let masque = transport_masque::Config {
        path: path.into(),
        headers,
        ..Default::default()
    };
    let masque_msg = TypedMessage::pack(&masque);
    let tls_msg = TypedMessage::pack(&tls);
    MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "masque".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "masque".into(),
            settings: Some(masque_msg),
        }],
        security_type: tls_msg.r#type.clone(),
        security_settings: vec![tls_msg],
        ..Default::default()
    })
    .unwrap()
}

fn raw_masque_dial(addr: SocketAddr, memory: MemoryStreamConfig) -> DialContext {
    DialContext::new(
        addr.to_string().parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    )
}

async fn raw_masque_connect(addr: SocketAddr, memory: MemoryStreamConfig) -> MasqueConn {
    MasqueClient::connect(&raw_masque_dial(addr, memory))
        .await
        .unwrap()
}

async fn spawn_udp_echo_counted(
    socket: UdpSocket,
) -> (SocketAddr, Arc<Mutex<usize>>, JoinHandle<()>) {
    let addr = socket.local_addr().unwrap();
    let count = Arc::new(Mutex::new(0usize));
    let counter = count.clone();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            *counter.lock().unwrap() += 1;
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    });
    (addr, count, task)
}

struct TcpRelay {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    kill: watch::Sender<u64>,
    task: JoinHandle<()>,
}

impl TcpRelay {
    fn kill_all(&self) {
        self.kill.send_modify(|generation| *generation += 1);
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

async fn spawn_tcp_relay(target: SocketAddr) -> TcpRelay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (kill_tx, kill_rx) = watch::channel(0u64);
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let task = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((mut inbound, _)) = accepted else { break };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let mut kill = kill_rx.clone();
                    let _ = kill.borrow_and_update();
                    tasks.spawn(async move {
                        let Ok(mut outbound) = TcpStream::connect(target).await else {
                            return;
                        };
                        tokio::select! {
                            _ = kill.changed() => {}
                            _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        }
                    });
                }
            }
        }
        tasks.abort_all();
    });
    TcpRelay {
        addr,
        accepted,
        kill: kill_tx,
        task,
    }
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
async fn dialer_proxy_fronts_masque_h2_and_h3() {
    timeout(Duration::from_secs(30), async {
        for alpn in ["h2", "h3"] {
            let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
            let key = key();
            let server = start(server_config(&key, &[alpn], redirect)).await;
            let addr = address_of(&server, "masque");
            let mut config = client_config(addr, &key, &[alpn], "secret");
            config["outbounds"][0]["settings"]["address"] = json!("proxy-only.invalid");
            config["outbounds"][0]["streamSettings"]["sockopt"] = json!({"dialerProxy":"via"});
            config["outbounds"].as_array_mut().unwrap().push(json!({
                "tag":"via","protocol":"freedom",
                "settings":{"redirect":addr.to_string(),"firewall":[{"action":"allow"}]}
            }));
            let client = start(config).await;
            let target = destination("203.0.113.10:80".parse().unwrap());
            let stream = socks_connect(address_of(&client, "socks"), target).await;
            expect_echo(stream, b"redirected MASQUE").await;
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
            tcp_echo.abort();
            udp_echo.abort();
        }
    })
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
async fn masque_pool_exhaustion_preserves_partial_family_assignments() {
    timeout(LIMIT, async {
        for alpn in [&["h2"][..], &["h3"][..]] {
            let key = key();
            let mut config = server_config(&key, alpn, "127.0.0.1:9".parse().unwrap());
            config["inbounds"][0]["settings"]["address"] = json!(["10.13.0.1/30", "fd13::1/126"]);
            let server = start(config).await;
            let dial = raw_masque_dial(
                address_of(&server, "masque"),
                raw_masque_memory("/connect-ip", &key, alpn),
            );
            let first = MasqueClient::connect(&dial).await.unwrap();
            assert_eq!(
                first.local_addrs(),
                [
                    "10.13.0.2".parse::<IpAddr>().unwrap(),
                    "fd13::2".parse().unwrap()
                ]
            );
            let second = MasqueClient::connect(&dial).await.unwrap();
            assert_eq!(second.local_addrs(), ["fd13::3".parse::<IpAddr>().unwrap()]);
            assert!(matches!(
                MasqueClient::connect(&dial).await,
                Err(TransportError::HttpStatus(503))
            ));
            drop((first, second));
            server.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_pool_exhaustion_rejects_before_accept_and_reuses_addresses() {
    timeout(LIMIT, async {
        for alpn in [&["h2"][..], &["h3"][..]] {
            let key = key();
            let mut config = server_config(&key, alpn, "127.0.0.1:9".parse().unwrap());
            config["inbounds"][0]["settings"]["address"] = json!(["10.13.0.1/30"]);
            config["inbounds"][0]["settings"]["users"]
                .as_array_mut()
                .unwrap()
                .push(json!({"email": "bob@example.com", "pass": "password"}));
            config["api"] = json!({
                "tag": "api",
                "listen": "127.0.0.1:0",
                "services": ["HandlerService"]
            });
            let port = if alpn == ["h2"] {
                TcpListener::bind("127.0.0.1:0")
                    .await
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port()
            } else {
                free_udp_port().await
            };
            config["inbounds"][0]["port"] = json!(format!("{port},0"));
            let server = start(config).await;
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let other_addr = server
                .local_addrs()
                .into_iter()
                .find(|bound| bound.tag == "masque" && bound.addr != addr)
                .unwrap()
                .addr;
            let dial = raw_masque_dial(addr, raw_masque_memory("/connect-ip", &key, alpn));
            let mut requests = JoinSet::new();
            for _ in 0..4 {
                let dial = dial.clone();
                requests.spawn(async move { MasqueClient::connect(&dial).await });
            }
            let mut winner = None;
            while let Some(result) = requests.join_next().await {
                match result.unwrap() {
                    Ok(conn) => {
                        assert!(winner.replace(conn).is_none(), "{alpn:?}: oversubscribed");
                    }
                    Err(TransportError::HttpStatus(503)) => {}
                    Err(error) => panic!("{alpn:?}: unexpected rejection: {error}"),
                }
            }
            let first = winner.unwrap();
            let assigned = first.local_addrs();
            assert_eq!(assigned, ["10.13.0.2".parse::<IpAddr>().unwrap()]);

            let for_credentials = |credentials| {
                raw_masque_dial(
                    other_addr,
                    raw_masque_memory_with_credentials("/connect-ip", &key, alpn, credentials),
                )
            };
            let bob = for_credentials("bob@example.com:password");
            let exhausted = MasqueClient::connect(&bob).await.err();
            assert!(
                matches!(exhausted, Some(TransportError::HttpStatus(503))),
                "{alpn:?}: unexpected response with full pool: {exhausted:?}"
            );
            let unauthorized = MasqueClient::connect(&for_credentials("bob@example.com:wrong"))
                .await
                .err();
            assert!(
                matches!(unauthorized, Some(TransportError::HttpStatus(401))),
                "{alpn:?}: unexpected response with wrong credentials: {unauthorized:?}"
            );

            let mut api = ApiClient::connect(&server.api_addrs()[0].to_string(), LIMIT)
                .await
                .unwrap();
            api.handler
                .alter_inbound(AlterInboundRequest {
                    tag: "masque".into(),
                    operation: Some(TypedMessage::pack(&RemoveUserOperation {
                        email: "u@example.com".into(),
                    })),
                })
                .await
                .unwrap();
            assert!(
                first
                    .read_packet(&mut [0; 1280])
                    .await
                    .unwrap_err()
                    .is_closed()
            );
            assert!(matches!(
                MasqueClient::connect(&dial).await,
                Err(TransportError::HttpStatus(401))
            ));

            // Peer disconnect and RemoveUser release the address asynchronously.
            let reconnect = || async {
                loop {
                    match MasqueClient::connect(&bob).await {
                        Ok(conn) => break conn,
                        Err(TransportError::HttpStatus(503)) => {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        Err(error) => panic!("{alpn:?}: reconnect failed: {error}"),
                    }
                }
            };
            let second = reconnect().await;
            assert_eq!(second.local_addrs(), assigned);
            drop(second);
            let third = reconnect().await;
            assert_eq!(third.local_addrs(), assigned);
            server.shutdown().await.unwrap();
            assert!(
                third
                    .read_packet(&mut [0; 1280])
                    .await
                    .unwrap_err()
                    .is_closed()
            );
        }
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
        let key = key();
        for alpn in [&["h2"][..], &["h3"][..]] {
            let port = if alpn.contains(&"h3") {
                let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                probe.local_addr().unwrap().port()
            } else {
                let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
                probe.local_addr().unwrap().port()
            };
            let mut first = server_config(&key, alpn, "127.0.0.1:9".parse().unwrap());
            first["inbounds"][0]["port"] = json!(port);
            let mut second = first["inbounds"][0].clone();
            second["tag"] = json!("masque-2");
            let mut config = first;
            config["inbounds"].as_array_mut().unwrap().push(second);
            let runtime = runtime(config);
            assert!(runtime.start().await.is_err(), "{alpn:?}");
            if alpn.contains(&"h3") {
                let _ = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
            } else {
                let _ = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            }
        }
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
                "settings": {"firewall":[{"action":"allow"}],"redirect": redirect.to_string()}
            },
            {
                "tag": "dns",
                "protocol": "freedom",
                "settings": {"firewall":[{"action":"allow"}],"redirect": dns_addr.to_string()}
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
                "settings": {"firewall":[{"action":"allow"}],"redirect": redirect.to_string()}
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

async fn run_warp(alpn: &[&str], go_client: bool) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect = tcp.local_addr().unwrap();
    let udp_echo = spawn_udp_echo(UdpSocket::bind(redirect).await.unwrap());
    let tcp_echo = if go_client {
        spawn_immediate_tcp_echo(tcp)
    } else {
        spawn_tcp_echo(tcp)
    };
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
            "settings": {"firewall":[{"action":"allow"}],"redirect": redirect.to_string()}
        }]
    });
    let server = start(warp_server).await;
    let server_addr = address_of(&server, "masque");
    let auth = base64::STANDARD.encode(b"u@example.com:secret");
    let mut warp_client = json!({
        "inbounds": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": 0,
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
                    "alpn": alpn
                },
                "masqueSettings": {
                    "headers": {"Authorization": format!("Basic {auth}")},
                    "warp": {
                        "privateKey": base64::STANDARD.encode(&client_key.serialize_der()),
                        "publicKey": base64::STANDARD.encode(&server_key.subject_public_key_info()),
                        "address": ["172.16.0.2/24"]
                    }
                }
            }
        }]
    });
    let target = destination("203.0.113.10:80".parse().unwrap());
    if go_client {
        struct GoClient(Child);
        impl Drop for GoClient {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, free_tcp_port().await));
        warp_client["inbounds"][0]["port"] = json!(socks.port());
        let dir = tempfile::tempdir().unwrap();
        let (child, log) = start_go_xray(dir.path(), &warp_client);
        let mut client = GoClient(child);
        wait_port(&mut client.0, socks, &log).await;
        echo_exact(socks_connect(socks, target).await, b"warp connect-ip").await;
        warp_udp(socks).await;
    } else {
        let client = start(warp_client).await;
        let socks = address_of(&client, "socks");
        expect_echo(socks_connect(socks, target).await, b"warp connect-ip").await;
        warp_udp(socks).await;
        client.shutdown().await.unwrap();
    }
    server.shutdown().await.unwrap();
    tcp_echo.abort();
    udp_echo.abort();
}

async fn warp_udp(socks: SocketAddr) {
    let (_control, udp, relay) = socks_udp_associate(socks).await;
    for port in [53, 8443, 53] {
        let target = Destination::new(
            Network::Udp,
            IpAddr::from([203, 0, 113, 11]).into(),
            Port::new(port),
        )
        .unwrap();
        let payload = format!("warp udp {port}");
        let mut wire = Vec::new();
        encode_udp_packet(&target, payload.as_bytes(), &mut wire).unwrap();
        udp.send_to(&wire, relay).await.unwrap();
        let mut buf = [0; 1500];
        let (n, _) = timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (source, reply) = decode_udp_packet(&buf[..n]).unwrap();
        assert_eq!(source, target);
        assert_eq!(reply, payload.as_bytes());
    }
}

#[tokio::test]
async fn warp_client_h2_and_h3() {
    timeout(Duration::from_secs(30), async {
        run_warp(&["h2"], false).await;
        run_warp(&["h3"], false).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/root/tmp/xray-hray"]
async fn go_interop_warp_client_h2_and_h3() {
    timeout(Duration::from_secs(30), async {
        run_warp(&["h2"], true).await;
        run_warp(&["h3"], true).await;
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

#[tokio::test]
async fn xmux_pool_rotates_and_serves_parallel_flows() {
    timeout(Duration::from_secs(30), async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let server = start(server_config(&key, &["h2"], redirect)).await;
        let server_addr = address_of(&server, "masque");
        let mut cfg = client_config(server_addr, &key, &["h2"], "secret");
        cfg["outbounds"][0]["streamSettings"]["masqueSettings"]["xmux"] = json!({
            "maxConnections": 2,
            "cMaxReuseTimes": 2,
            "hMaxReusableSecs": 60
        });
        let client = start(cfg).await;
        let socks = address_of(&client, "socks");
        let target = destination("203.0.113.10:80".parse().unwrap());

        let mut parallel = JoinSet::new();
        for task_id in 0..4 {
            let proxy = socks;
            let target = target.clone();
            parallel.spawn(async move {
                let payload: Vec<u8> = (0..16_384)
                    .map(|index| ((index + task_id * 11) % 251) as u8)
                    .collect();
                let stream = socks_connect(proxy, target).await;
                expect_echo(stream, &payload).await;
            });
        }
        while let Some(result) = parallel.join_next().await {
            result.unwrap();
        }

        // cMaxReuseTimes=2 rotates the tunnel after two selections; repeated
        // sequential requests must keep working through fresh tunnels.
        for index in 0..5u32 {
            let stream = socks_connect(socks, target.clone()).await;
            expect_echo(stream, format!("rotation-{index}").as_bytes()).await;
        }

        let (_control, udp_client, relay) = socks_udp_associate(socks).await;
        let udp_target = Destination::new(
            Network::Udp,
            IpAddr::from([203, 0, 113, 10]).into(),
            Port::new(53),
        )
        .unwrap();
        let mut wire = Vec::new();
        encode_udp_packet(&udp_target, b"pooled udp", &mut wire).unwrap();
        udp_client.send_to(&wire, relay).await.unwrap();
        let mut buffer = vec![0u8; 65_535];
        let (size, from) = timeout(Duration::from_secs(5), udp_client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, relay);
        let (source, reply) = decode_udp_packet(&buffer[..size]).unwrap();
        assert_eq!(source, udp_target);
        assert_eq!(reply, b"pooled udp");

        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_tunnel_break_fails_inflight_and_reconnects() {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = listener.local_addr().unwrap();
        let tcp_echo = spawn_immediate_tcp_echo(listener);
        let key = key();
        let server = start(server_config(&key, &["h2"], redirect)).await;
        let server_addr = address_of(&server, "masque");
        let relay = spawn_tcp_relay(server_addr).await;
        let mut cfg = client_config(
            format!("127.0.0.1:{}", relay.addr.port()).parse().unwrap(),
            &key,
            &["h2"],
            "secret",
        );
        cfg["outbounds"][0]["streamSettings"]["masqueSettings"]["xmux"] = json!({
            "maxConnections": 1
        });
        let client = start(cfg).await;
        let socks = address_of(&client, "socks");
        let target = destination("203.0.113.10:80".parse().unwrap());

        let mut stream = socks_connect(socks, target.clone()).await;
        stream.write_all(b"before break").await.unwrap();
        let mut reply = vec![0u8; 12];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, b"before break");
        assert_eq!(relay.accepted(), 1);

        // Cut the TCP carrier under the CONNECT-IP tunnel: the in-flight stack
        // stream must terminate instead of hanging, like Go's tunnel close.
        relay.kill_all();
        let mut buffer = [0u8; 16];
        let result = timeout(Duration::from_secs(5), stream.read(&mut buffer))
            .await
            .unwrap();
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "in-flight stream survived tunnel break: {result:?}"
        );
        drop(stream);

        // The next new dial prunes the dead tunnel and establishes a fresh one.
        let stream = socks_connect(socks, target).await;
        expect_echo(stream, b"after reconnect").await;
        assert!(
            relay.accepted() >= 2,
            "expected a fresh carrier connection, got {}",
            relay.accepted()
        );

        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        relay.task.abort();
        tcp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_establish_retries_and_last_error_cooldown() {
    timeout(Duration::from_secs(30), async {
        // Retry establishment while the server is not up yet.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = listener.local_addr().unwrap();
        let tcp_echo = spawn_immediate_tcp_echo(listener);
        let key = key();
        let port = free_tcp_port().await;
        let mut server_cfg = server_config(&key, &["h2"], redirect);
        server_cfg["inbounds"][0]["port"] = json!(port);
        let client = start(client_config(
            format!("127.0.0.1:{port}").parse().unwrap(),
            &key,
            &["h2"],
            "secret",
        ))
        .await;
        let socks = address_of(&client, "socks");
        let server_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            start(server_cfg).await
        });
        let stream = socks_connect(socks, destination("203.0.113.10:80".parse().unwrap())).await;
        echo_exact(stream, b"retry established").await;
        let server = timeout(Duration::from_secs(10), server_task)
            .await
            .unwrap()
            .unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();

        // Failed establishment is remembered for retryInterval=1s: a second
        // request must fail fast without re-running the backoff attempts.
        let dead_port = free_tcp_port().await;
        let client = start(client_config(
            format!("127.0.0.1:{dead_port}").parse().unwrap(),
            &key,
            &["h2"],
            "secret",
        ))
        .await;
        let socks = address_of(&client, "socks");
        let target = destination("203.0.113.10:80".parse().unwrap());
        let first_start = Instant::now();
        let first = timeout(
            Duration::from_secs(5),
            connect_socks5(
                TcpStream::connect(socks).await.unwrap(),
                &Socks5ClientConfig::default(),
                target.clone(),
            ),
        )
        .await
        .unwrap();
        let first_elapsed = first_start.elapsed();
        assert!(first.is_err(), "dead server unexpectedly accepted");
        let second_start = Instant::now();
        let second = timeout(
            Duration::from_secs(5),
            connect_socks5(
                TcpStream::connect(socks).await.unwrap(),
                &Socks5ClientConfig::default(),
                target,
            ),
        )
        .await
        .unwrap();
        let second_elapsed = second_start.elapsed();
        assert!(second.is_err(), "dead server unexpectedly accepted");
        assert!(
            first_elapsed >= Duration::from_millis(700),
            "establish retries did not back off: {first_elapsed:?}"
        );
        assert!(
            second_elapsed < Duration::from_millis(500),
            "retryInterval cooldown not applied: {second_elapsed:?}"
        );
        client.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_remove_user_closes_active_tunnel_and_allows_readd() {
    timeout(Duration::from_secs(25), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = listener.local_addr().unwrap();
        let tcp_echo = spawn_immediate_tcp_echo(listener);
        let key = key();
        let mut server_cfg = server_config(&key, &["h2"], redirect);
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
        let client = start(client_config(server_addr, &key, &["h2"], "secret")).await;
        let socks = address_of(&client, "socks");
        let target = destination("203.0.113.10:80".parse().unwrap());

        let mut stream = socks_connect(socks, target.clone()).await;
        stream.write_all(b"before remove").await.unwrap();
        let mut reply = vec![0u8; 13];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, b"before remove");

        api.handler
            .alter_inbound(AlterInboundRequest {
                tag: "masque".into(),
                operation: Some(TypedMessage::pack(&RemoveUserOperation {
                    email: "u@example.com".into(),
                })),
            })
            .await
            .unwrap();
        let mut buffer = [0u8; 32];
        let result = timeout(Duration::from_secs(5), stream.read(&mut buffer))
            .await
            .unwrap();
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "active connection survived user removal: {result:?}"
        );
        drop(stream);

        let user = User {
            email: "u@example.com".into(),
            level: 0,
            account: Some(TypedMessage::pack(&masque_proto::Account {
                password: "secret".into(),
            })),
        };
        api.handler
            .alter_inbound(AlterInboundRequest {
                tag: "masque".into(),
                operation: Some(TypedMessage::pack(&AddUserOperation { user: Some(user) })),
            })
            .await
            .unwrap();

        // The client pool observed the closed tunnel and reconnects for a new flow.
        let stream = socks_connect(socks, target).await;
        expect_echo(stream, b"after readd").await;

        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hray_reject_udp443_on_masque_server_returns_icmp() {
    timeout(Duration::from_secs(30), async {
        for (alpn, env_key) in [
            (&["h2"][..], "hray.icmp.reject443"),
            (&["h3"][..], "xray.hray.icmp.reject443"),
        ] {
            let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (udp_addr, udp_count, udp_task) = spawn_udp_echo_counted(udp_socket).await;
            let key = key();
            let mut server_cfg = server_config(&key, alpn, udp_addr);
            server_cfg["env"] = json!({env_key: "true"});
            let log_dir = tempfile::tempdir().unwrap();
            let log_path = log_dir.path().join("masque.log");
            server_cfg["log"] = json!({
                "loglevel": "debug",
                "access": "none",
                "error": log_path.to_str().unwrap()
            });
            let server = start(server_cfg).await;
            let server_addr = address_of(&server, "masque");
            let conn =
                raw_masque_connect(server_addr, raw_masque_memory("/connect-ip", &key, alpn)).await;
            let local = *conn
                .local_addrs()
                .iter()
                .find(|addr| addr.is_ipv4())
                .unwrap();
            let remote = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

            let datagram =
                xrustcore_tun::udp::build_udp_datagram(local, remote, 12345, 443, b"quic-ish")
                    .unwrap();
            let packet = xrustcore_tun::ip::build_ip_packet(local, remote, 17, &datagram).unwrap();
            assert_eq!(conn.write_packet(&packet).await.unwrap(), WriteResult::Sent);
            let mut buffer = vec![0u8; 1500];
            let size = timeout(Duration::from_secs(5), conn.read_packet(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buffer[0] >> 4, 4, "{alpn:?}: IPv4 reply");
            assert_eq!(buffer[9], 1, "{alpn:?}: expected ICMPv4");
            assert_eq!(&buffer[12..16], &[203, 0, 113, 10]);
            assert_eq!(&buffer[16..20], &local_v4_bytes(local));
            let icmp = &buffer[20..size];
            assert_eq!(&icmp[..2], &[3, 3], "{alpn:?}: port unreachable");
            assert_eq!(
                u16::from_be_bytes([icmp[8 + 20 + 2], icmp[8 + 20 + 3]]),
                443
            );
            assert_eq!(*udp_count.lock().unwrap(), 0);

            // UDP on another port is forwarded to the server outbound.
            let datagram =
                xrustcore_tun::udp::build_udp_datagram(local, remote, 12345, 8443, b"allowed")
                    .unwrap();
            let packet = xrustcore_tun::ip::build_ip_packet(local, remote, 17, &datagram).unwrap();
            assert_eq!(conn.write_packet(&packet).await.unwrap(), WriteResult::Sent);
            let _size = timeout(Duration::from_secs(5), conn.read_packet(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buffer[9], 17, "{alpn:?}: expected UDP reply");
            let udp_len = u16::from_be_bytes([buffer[24], buffer[25]]) as usize;
            assert_eq!(&buffer[28..20 + udp_len], b"allowed");
            assert_eq!(*udp_count.lock().unwrap(), 1);

            tokio::time::sleep(Duration::from_millis(50)).await;
            let contents = std::fs::read_to_string(&log_path).unwrap_or_default();
            assert!(contents.contains("hray.icmp.reject443"), "{contents}");
            assert!(contents.contains("hray.udp443.icmp"), "{contents}");

            conn.close().await;
            server.shutdown().await.unwrap();
            udp_task.abort();
        }
    })
    .await
    .unwrap();
}

fn local_v4_bytes(addr: IpAddr) -> [u8; 4] {
    match addr {
        IpAddr::V4(ip) => ip.octets(),
        IpAddr::V6(_) => panic!("expected IPv4 local address"),
    }
}

#[tokio::test]
async fn hray_reject_udp443_does_not_affect_tcp443() {
    timeout(LIMIT, async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let mut server_cfg = server_config(&key, &["h3"], redirect);
        server_cfg["env"] = json!({"hray.icmp.reject443": "true"});
        let server = start(server_cfg).await;
        let server_addr = address_of(&server, "masque");
        let client = start(client_config(server_addr, &key, &["h3"], "secret")).await;
        let socks = address_of(&client, "socks");
        let target = destination("203.0.113.10:443".parse().unwrap());
        let stream = socks_connect(socks, target).await;
        expect_echo(stream, b"tcp 443 unaffected").await;

        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        tcp_echo.abort();
        udp_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_custom_path_headers_basic_auth_and_large_udp() {
    timeout(Duration::from_secs(30), async {
        let (redirect, tcp_echo, udp_echo) = spawn_echoes().await;
        let key = key();
        let mut server_cfg = server_config(&key, &["h3"], redirect);
        server_cfg["inbounds"][0]["streamSettings"]["masqueSettings"]["path"] =
            json!("/custom?x=1&y=2");
        let server = start(server_cfg).await;
        let server_addr = address_of(&server, "masque");

        let mut bad_cfg = client_config(server_addr, &key, &["h3"], "secret");
        bad_cfg["outbounds"][0]["streamSettings"]["masqueSettings"]["path"] = json!("/wrong");
        let bad_client = start(bad_cfg).await;
        let bad_socks = address_of(&bad_client, "socks");
        let error = timeout(
            Duration::from_secs(10),
            connect_socks5(
                TcpStream::connect(bad_socks).await.unwrap(),
                &Socks5ClientConfig::default(),
                destination("203.0.113.10:80".parse().unwrap()),
            ),
        )
        .await
        .unwrap();
        assert!(error.is_err(), "mismatched path was accepted");
        bad_client.shutdown().await.unwrap();

        let auth = base64::STANDARD.encode(b"u@example.com:secret");
        let mut cfg = client_config(server_addr, &key, &["h3"], "secret");
        {
            let settings = cfg["outbounds"][0]["streamSettings"]["masqueSettings"]
                .as_object_mut()
                .unwrap();
            settings.remove("user");
            settings.remove("pass");
            settings.insert("path".into(), json!("/custom?y=2&x=1"));
            settings.insert(
                "headers".into(),
                json!({"X-Test": "h3", "Authorization": format!("Basic {auth}")}),
            );
        }
        let client = start(cfg).await;
        let socks = address_of(&client, "socks");
        let stream = socks_connect(socks, destination("203.0.113.10:80".parse().unwrap())).await;
        expect_echo(stream, b"custom path h3").await;

        let (_control, udp_client, relay) = socks_udp_associate(socks).await;
        let udp_target = Destination::new(
            Network::Udp,
            IpAddr::from([203, 0, 113, 10]).into(),
            Port::new(53),
        )
        .unwrap();
        let payload: Vec<u8> = (0..1100).map(|index| (index % 251) as u8).collect();
        let mut wire = Vec::new();
        encode_udp_packet(&udp_target, &payload, &mut wire).unwrap();
        udp_client.send_to(&wire, relay).await.unwrap();
        let mut buffer = vec![0u8; 65_535];
        let (size, from) = timeout(Duration::from_secs(5), udp_client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, relay);
        let (source, reply) = decode_udp_packet(&buffer[..size]).unwrap();
        assert_eq!(source, udp_target);
        assert_eq!(reply, payload);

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
async fn go_interop_go_masque_pool_exhaustion_status() {
    timeout(LIMIT, async {
        let key = key();
        for alpn in [&["h2"][..], &["h3"][..]] {
            let port = if alpn == ["h2"] {
                free_tcp_port().await
            } else {
                free_udp_port().await
            };
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let mut config = server_config(&key, alpn, "127.0.0.1:9".parse().unwrap());
            config["inbounds"][0]["port"] = json!(port);
            config["inbounds"][0]["settings"]["address"] = json!(["10.13.0.1/30"]);
            config["outbounds"] = json!([{"protocol": "freedom"}]);
            let dir = tempfile::tempdir().unwrap();
            let (mut child, log) = start_go_xray(dir.path(), &config);
            if alpn == ["h2"] {
                wait_port(&mut child, addr, &log).await;
            } else {
                wait_udp_port(&mut child, addr, &log).await;
            }
            let dial = raw_masque_dial(addr, raw_masque_memory("/connect-ip", &key, alpn));
            let wrong = raw_masque_dial(
                addr,
                raw_masque_memory_with_credentials(
                    "/connect-ip",
                    &key,
                    alpn,
                    "u@example.com:wrong",
                ),
            );
            let result = async {
                let _first = MasqueClient::connect(&dial).await?;
                let exhausted = MasqueClient::connect(&dial).await;
                let unauthorized = MasqueClient::connect(&wrong).await;
                Ok::<_, TransportError>((exhausted, unauthorized))
            }
            .await;
            child.kill().unwrap();
            child.wait().unwrap();
            let (exhausted, unauthorized) = result.unwrap();
            assert!(matches!(exhausted, Err(TransportError::HttpStatus(503))));
            assert!(matches!(unauthorized, Err(TransportError::HttpStatus(401))));
        }
    })
    .await
    .unwrap();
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
#[ignore = "requires XRUSTCORE_GO_XRAY=/root/tmp/xray-hray"]
async fn go_interop_go_masque_server_rust_client_h3() {
    timeout(Duration::from_secs(60), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = listener.local_addr().unwrap();
        let tcp_echo = spawn_immediate_tcp_echo(listener);
        let key = key();
        let (cert, secret) = go_cert(&key);
        let port = free_udp_port().await;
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
                        "alpn": ["h3"],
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
        let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        wait_udp_port(&mut child, server_addr, &log).await;
        let mut client_cfg = client_config(server_addr, &key, &["h3"], "secret");
        client_cfg["outbounds"][0]["streamSettings"]["masqueSettings"]["xmux"] =
            json!({"maxConnections": 2});
        let client = start(client_cfg).await;
        let socks = address_of(&client, "socks");
        let target = destination("203.0.113.10:80".parse().unwrap());

        let mut parallel = JoinSet::new();
        for (task_id, size) in [
            (0usize, 1024usize),
            (1, 64 * 1024),
            (2, 200 * 1024),
            (3, 32 * 1024),
        ] {
            let proxy = socks;
            let target = target.clone();
            parallel.spawn(async move {
                let payload: Vec<u8> = (0..size)
                    .map(|index| ((index + task_id * 13) % 251) as u8)
                    .collect();
                let stream = connect_socks5(
                    TcpStream::connect(proxy).await.unwrap(),
                    &Socks5ClientConfig::default(),
                    target,
                )
                .await
                .unwrap();
                echo_exact(stream, &payload).await;
            });
        }
        while let Some(result) = parallel.join_next().await {
            if let Err(error) = &result {
                eprintln!(
                    "Go server log:\n{}",
                    std::fs::read_to_string(&log).unwrap_or_default()
                );
                panic!("h3 Go server interop task failed: {error}");
            }
        }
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
async fn go_interop_rust_masque_server_go_client_h3() {
    timeout(Duration::from_secs(60), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = listener.local_addr().unwrap();
        let tcp_echo = spawn_immediate_tcp_echo(listener);
        let key = key();
        let port = free_udp_port().await;
        let mut server_cfg = server_config(&key, &["h3"], redirect);
        server_cfg["inbounds"][0]["port"] = json!(port);
        let server = start(server_cfg).await;
        let server_addr = address_of(&server, "masque");
        assert_eq!(server_addr.port(), port);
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
                        "alpn": ["h3"],
                        "certificates": [{"usage": "verify", "certificate": cert}]
                    },
                    "masqueSettings": {
                        "path": "/connect-ip",
                        "user": "u@example.com",
                        "pass": "secret",
                        "xmux": {"maxConnections": 2}
                    }
                }
            }]
        });
        let dir = tempfile::tempdir().unwrap();
        let (mut child, log) = start_go_xray(dir.path(), &config);
        let socks_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
        wait_port(&mut child, socks_addr, &log).await;
        let target = destination("203.0.113.10:80".parse().unwrap());

        let mut parallel = JoinSet::new();
        for (task_id, size) in [
            (0usize, 1024usize),
            (1, 64 * 1024),
            (2, 200 * 1024),
            (3, 32 * 1024),
        ] {
            let target = target.clone();
            parallel.spawn(async move {
                let payload: Vec<u8> = (0..size)
                    .map(|index| ((index + task_id * 17) % 251) as u8)
                    .collect();
                let stream = connect_socks5(
                    TcpStream::connect(socks_addr).await.unwrap(),
                    &Socks5ClientConfig::default(),
                    target,
                )
                .await
                .unwrap();
                echo_exact(stream, &payload).await;
            });
        }
        while let Some(result) = parallel.join_next().await {
            if let Err(error) = &result {
                eprintln!(
                    "Go client log:\n{}",
                    std::fs::read_to_string(&log).unwrap_or_default()
                );
                panic!("h3 Go client interop task failed: {error}");
            }
        }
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
            "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]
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
