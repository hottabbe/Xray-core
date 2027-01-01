//! Loopback runtime stress/leak checks: concurrent TCP connections through
//! SOCKS5→freedom, a two-runtime SOCKS→VLESS→freedom chain, UDP through a
//! dokodemo-door inbound, repeated shutdown/rebind and RSS/fd bounds.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::{sleep, timeout},
};
use xrustcore_bench::stats::sample;
use xrustcore_config::ConfigValue;
use xrustcore_proto::xray::transport::internet::splithttp::{RangeConfig, XmuxConfig};
use xrustcore_proxy::{
    masque::{XmuxPool, XmuxSelection, XmuxTunnel},
    socks::{SocksCommand, SocksRequest, decode_reply, encode_request},
};
use xrustcore_route12d::{Dispatcher, parse_client_hello, parse_config, sign_client_hello};
use xrustcore_runtime::{Runtime, tokio_runtime_builder};
use xrustcore_tun::{Config as TunConfig, IpDevice, MemoryTun, MultiQueueDevice, Stack};
use xrustcore_wireguard::{
    DeviceConfig as WgConfig, Event as WgEvent, PeerConfig as WgPeer, SecretKey as WgSecret,
    Time as WgTime, WireGuardDevice,
};

const VLESS_ID: &str = "a0950c6e-08d8-450b-87ab-9c44d89851de";
const LIMIT: Duration = Duration::from_secs(30);

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).expect("runtime config")
}

fn tcp_config() -> Value {
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    })
}

fn vless_server_config() -> Value {
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "vless",
            "settings": {"clients": [{"id": VLESS_ID}], "decryption": "none"}
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}
        }]
    })
}

fn vless_client_config(server: SocketAddr) -> Value {
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}
        }],
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "address": "127.0.0.1",
                "port": server.port(),
                "id": VLESS_ID,
                "encryption": "none"
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        }]
    })
}

fn dokodemo_udp_config(target: SocketAddr) -> Value {
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "udp-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "dokodemo-door",
            "settings": {
                "network": "udp",
                "address": target.ip().to_string(),
                "port": target.port()
            }
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    })
}

async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.expect("connect proxy");
    stream.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);
    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: format!("tcp:{target}").parse().expect("destination"),
    };
    let mut wire = Vec::new();
    encode_request(&request, &mut wire).expect("socks request");
    stream.write_all(&wire).await.expect("request");
    let mut reply = vec![0u8; 4];
    stream.read_exact(&mut reply).await.expect("reply head");
    let extra = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.expect("domain len");
            1 + usize::from(len[0])
        }
        other => panic!("unexpected ATYP {other}"),
    };
    reply.resize(4 + extra + 2, 0);
    stream
        .read_exact(&mut reply[4..])
        .await
        .expect("reply body");
    let (reply, _) = decode_reply(&reply).expect("decode reply");
    assert!(
        reply.code.is_success(),
        "SOCKS connect failed: {:?}",
        reply.code
    );
    stream
}

async fn echo_server(listener: TcpListener, expected: usize) -> Vec<tokio::task::JoinHandle<()>> {
    let mut workers = Vec::with_capacity(expected);
    for _ in 0..expected {
        let (mut stream, _) = listener.accept().await.expect("accept echo");
        workers.push(tokio::spawn(async move {
            let (mut read, mut write) = stream.split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
            let _ = write.shutdown().await;
        }));
    }
    workers
}

async fn run_tcp_clients(proxy: SocketAddr, count: usize, payload_len: usize) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let echo_addr = listener.local_addr().expect("echo addr");
    let acceptor = tokio::spawn(echo_server(listener, count));
    let mut clients = JoinSet::new();
    for index in 0..count {
        clients.spawn(async move {
            let mut stream = socks_connect(proxy, echo_addr).await;
            let payload: Vec<u8> = (0..payload_len)
                .map(|offset| (offset + index * 17) as u8)
                .collect();
            stream.write_all(&payload).await.expect("write payload");
            stream.shutdown().await.expect("half close");
            let mut response = vec![0; payload.len()];
            stream.read_exact(&mut response).await.expect("read echo");
            assert_eq!(response, payload);
            let mut tail = [0u8; 1];
            assert_eq!(stream.read(&mut tail).await.expect("eof"), 0);
        });
    }
    while let Some(result) = clients.join_next().await {
        result.expect("client task");
    }
    for worker in acceptor.await.expect("acceptor task") {
        worker.await.expect("echo worker");
    }
}

async fn phase_tcp_concurrency() {
    let proxy = {
        let runtime = runtime(tcp_config());
        runtime.start().await.expect("start");
        let addrs = runtime.local_addrs();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].network, xrustcore_net::Network::Tcp);
        // 64 concurrent clients, each sends 4 KiB through SOCKS5 -> freedom.
        run_tcp_clients(addrs[0].addr, 64, 4096).await;
        runtime.shutdown().await.expect("shutdown");
        assert!(runtime.local_addrs().is_empty());
        addrs[0].addr
    };
    // The port must be immediately reusable after shutdown.
    let listener = TcpListener::bind(proxy)
        .await
        .expect("rebind after shutdown");
    drop(listener);
}

async fn phase_vless_chain() {
    let server = runtime(vless_server_config());
    server.start().await.expect("start vless server");
    let server_addr = server.local_addrs()[0].addr;

    let client = runtime(vless_client_config(server_addr));
    client.start().await.expect("start vless client");
    let proxy = client.local_addrs()[0].addr;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let echo_addr = listener.local_addr().expect("echo addr");
    let count = 24;
    let acceptor = tokio::spawn(echo_server(listener, count));
    let mut clients = JoinSet::new();
    for index in 0..count {
        clients.spawn(async move {
            let mut stream = socks_connect(proxy, echo_addr).await;
            let payload: Vec<u8> = (0..8192)
                .map(|offset| (offset + index * 31) as u8)
                .collect();
            stream.write_all(&payload).await.expect("write");
            stream.shutdown().await.expect("half close");
            let mut response = vec![0; payload.len()];
            stream.read_exact(&mut response).await.expect("read echo");
            assert_eq!(response, payload);
        });
    }
    while let Some(result) = clients.join_next().await {
        result.expect("vless client task");
    }
    for worker in acceptor.await.expect("acceptor") {
        worker.await.expect("echo worker");
    }

    client.shutdown().await.expect("client shutdown");
    server.shutdown().await.expect("server shutdown");
    assert!(client.local_addrs().is_empty());
    assert!(server.local_addrs().is_empty());
}

async fn phase_udp_dokodemo() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.expect("udp echo bind");
    let echo_addr = echo.local_addr().expect("echo addr");
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], peer).await;
        }
    });
    let runtime = runtime(dokodemo_udp_config(echo_addr));
    runtime.start().await.expect("start udp runtime");
    let bound = runtime.local_addrs()[0].clone();
    assert_eq!(bound.network, xrustcore_net::Network::Udp);
    let proxy = bound.addr;

    let mut tasks = JoinSet::new();
    for id in 0..6u8 {
        tasks.spawn(async move {
            let socket = UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("client udp bind");
            let mut buf = [0u8; 4096];
            for seq in 0..30u8 {
                let mut payload = vec![id; 256];
                payload[0] = seq;
                payload[1] = id;
                socket.send_to(&payload, proxy).await.expect("send udp");
                let (n, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
                    .await
                    .expect("udp recv timeout")
                    .expect("udp recv");
                assert_eq!(&buf[..n], payload.as_slice());
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.expect("udp client task");
    }
    runtime.shutdown().await.expect("udp shutdown");
    assert!(runtime.local_addrs().is_empty());
    echo_task.abort();
    let _ = echo_task.await;
}

async fn tun_echo(mut stream: xrustcore_tun::TcpStream) {
    let mut buf = vec![0u8; 8192];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let _ = stream.shutdown().await;
}

async fn pump_vnet(from: MemoryTun, to: MemoryTun, gso_seen: Arc<AtomicUsize>) {
    while let Ok(packet) = from.recv_outbound_tun_packet().await {
        if packet.header.is_some() {
            gso_seen.fetch_add(1, Ordering::Relaxed);
        }
        if to.inject_tun_packet(packet).await.is_err() {
            break;
        }
    }
}

async fn pump_vnet_multi(
    from: MemoryTun,
    first: MemoryTun,
    second: MemoryTun,
    next: Arc<AtomicUsize>,
    gso_seen: Arc<AtomicUsize>,
) {
    while let Ok(packet) = from.recv_outbound_tun_packet().await {
        if packet.header.is_some() {
            gso_seen.fetch_add(1, Ordering::Relaxed);
        }
        let target = if next.fetch_add(1, Ordering::Relaxed) % 2 == 0 {
            &first
        } else {
            &second
        };
        if target.inject_tun_packet(packet).await.is_err() {
            break;
        }
    }
}

async fn phase_tun_offload_multiqueue() {
    for round in 0..2u8 {
        let queue_a = MemoryTun::with_vnet_hdr(1024);
        let queue_b = MemoryTun::with_vnet_hdr(1024);
        let client_tun = MemoryTun::with_vnet_hdr(1024);
        let server_device = MultiQueueDevice::new(vec![queue_a.clone(), queue_b.clone()]);
        let server_stack = Stack::start(
            TunConfig::local()
                .address("10.0.0.2".parse().unwrap())
                .seed(22)
                .mtu(1400)
                .idle_timeout(Some(Duration::from_secs(5))),
            server_device.clone(),
        )
        .expect("server offload stack");
        let client_stack = Stack::start(
            TunConfig::remote()
                .address("10.0.0.1".parse().unwrap())
                .seed(11)
                .mtu(1400)
                .egress_gro(true)
                .idle_timeout(Some(Duration::from_secs(5))),
            client_tun.clone(),
        )
        .expect("client offload stack");
        let gso_seen = Arc::new(AtomicUsize::new(0));
        let next_queue = Arc::new(AtomicUsize::new(0));
        let to_server = tokio::spawn(pump_vnet_multi(
            client_tun.clone(),
            queue_a.clone(),
            queue_b.clone(),
            next_queue,
            gso_seen.clone(),
        ));
        let from_a = tokio::spawn(pump_vnet(
            queue_a.clone(),
            client_tun.clone(),
            gso_seen.clone(),
        ));
        let from_b = tokio::spawn(pump_vnet(
            queue_b.clone(),
            client_tun.clone(),
            gso_seen.clone(),
        ));
        let server = server_stack.clone();
        let server_task = tokio::spawn(async move {
            let incoming = timeout(LIMIT, server.accept_tcp())
                .await
                .expect("accept timeout")
                .expect("accept");
            tun_echo(incoming.stream).await;
        });
        let payload: Vec<u8> = (0..32 * 1024)
            .map(|index| (index * 7 + usize::from(round) * 13) as u8)
            .collect();
        let stream = timeout(LIMIT, client_stack.dial_tcp("10.0.0.2:80".parse().unwrap()))
            .await
            .expect("dial timeout")
            .expect("dial");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let data = payload.clone();
        let writer_task = tokio::spawn(async move {
            writer.write_all(&data).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let mut echoed = Vec::with_capacity(payload.len());
        timeout(LIMIT, reader.read_to_end(&mut echoed))
            .await
            .expect("echo timeout")
            .expect("echo");
        writer_task.await.unwrap();
        server_task.await.unwrap();
        assert_eq!(echoed, payload);
        assert!(
            gso_seen.load(Ordering::Relaxed) > 0,
            "egress GRO should emit at least one virtio GSO frame"
        );
        to_server.abort();
        from_a.abort();
        from_b.abort();
        timeout(LIMIT, client_stack.close()).await.unwrap();
        timeout(LIMIT, server_stack.close()).await.unwrap();
        timeout(LIMIT, server_device.close()).await.unwrap();
        assert!(server_device.is_closed());
        queue_a.close();
        queue_b.close();
        client_tun.close();
        let _ = to_server.await;
        let _ = from_a.await;
        let _ = from_b.await;
    }
}

struct TempReplayDir(PathBuf);

impl TempReplayDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "xrustcore-bench-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("temp replay dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("private replay dir mode");
        }
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempReplayDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn route12_hello_raw(ticket: &[u8]) -> Vec<u8> {
    let ext = |kind: u16, data: &[u8]| {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    };
    let name = b"site.test";
    let mut sni_data = (3 + name.len() as u16).to_be_bytes().to_vec();
    sni_data.push(0);
    sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(name);
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&ext(0, &sni_data));
    extensions.extend_from_slice(&ext(16, &[0, 3, 2, b'h', b'2']));
    extensions.extend_from_slice(&ext(23, &[]));
    extensions.extend_from_slice(&ext(35, ticket));
    extensions.extend_from_slice(&ext(43, &[4, 0x03, 0x04, 0x03, 0x03]));
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0xc02fu16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut msg = vec![1, 0, 0, 0];
    msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    msg
}

fn route12_signed_hello(key: &[u8; 32], unix_seconds: i64, ticket: &[u8]) -> Vec<u8> {
    let mut raw = route12_hello_raw(ticket);
    sign_client_hello(key, &mut raw, unix_seconds).expect("sign stress hello");
    raw
}

async fn phase_route12d_journal() {
    let dir = TempReplayDir::new("route12d");
    let dir_text = dir.path().to_str().expect("utf8 replay dir");
    let config_text = json!({
        "listen": "127.0.0.1:443",
        "fallbackSni": "site.test",
        "replayDir": dir_text,
        "handshakeTimeout": "1s",
        "routes": [{
            "sni": "site.test",
            "target": "127.0.0.1:1",
            "local": "127.0.0.1:2",
            "key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "direct": "full-or-resume"
        }]
    })
    .to_string();
    let runtime_config = Arc::new(parse_config(&config_text).expect("route12d stress config"));
    let key = [0u8; 32];
    let route = runtime_config.route("site.test").expect("route");
    let now = 6000i64;
    let a = Dispatcher::with_clock(runtime_config.clone(), move || now);
    let b = Dispatcher::with_clock(runtime_config.clone(), move || now);
    let count = 96usize;
    let mut first = Vec::new();
    let mut last = Vec::new();
    for index in 0..count {
        let record = route12_signed_hello(&key, now, format!("stress-{index}").as_bytes());
        let hello = parse_client_hello(&record).expect("parse stress hello");
        let admitted = if index % 2 == 0 {
            a.admit(route, &hello).await
        } else {
            b.admit(route, &hello).await
        }
        .expect("admit stress hello");
        assert!(admitted);
        if index == 0 {
            first = record.clone();
        }
        if index + 1 == count {
            last = record;
        }
    }
    let journal = dir.path().join("route12-v1-2");
    assert_eq!(
        std::fs::metadata(&journal).expect("journal metadata").len(),
        16 + 32 * count as u64
    );
    // Both dispatchers reject already-recorded digests, including via the
    // other process's cached view.
    for record in [&first, &last] {
        let hello = parse_client_hello(record).expect("parse replay hello");
        assert!(!a.admit(route, &hello).await.expect("replay a"));
        assert!(!b.admit(route, &hello).await.expect("replay b"));
    }
    drop(a);
    drop(b);

    // Restart sees the persisted journal; a later bucket recycles its slot.
    let restarted = Dispatcher::with_clock(runtime_config.clone(), move || now);
    let hello = parse_client_hello(&first).expect("parse restart hello");
    assert!(
        !restarted
            .admit(route, &hello)
            .await
            .expect("restart replay")
    );
    drop(restarted);
    let later = 203 * 30i64;
    let advanced = Dispatcher::with_clock(runtime_config.clone(), move || later);
    let fresh = route12_signed_hello(&key, later, b"rotated");
    let hello = parse_client_hello(&fresh).expect("parse fresh hello");
    assert!(advanced.admit(route, &hello).await.expect("fresh admit"));
    let bytes = std::fs::read(&journal).expect("rotated journal");
    assert_eq!(&bytes[8..16], &203u64.to_be_bytes());
    assert_eq!(bytes.len(), 48);
}

fn xhttp_server_config() -> Value {
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "xhttp-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": VLESS_ID}]},
            "streamSettings": {
                "network": "xhttp",
                "security": "none",
                "xhttpSettings": {
                    "mode": "auto",
                    "path": "/origin",
                    "host": "edge.test",
                    "xPaddingBytes": "5-36",
                    "sessionIDPlacement": "cookie",
                    "sessionIDKey": "sid",
                    "seqPlacement": "query",
                    "scMaxEachPostBytes": 32768,
                    "scMinPostsIntervalMs": 1,
                    "scMaxBufferedPosts": 128,
                    "xmux": {"maxConnections": 1}
                }
            }
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}
        }]
    })
}

fn xhttp_client_config(upload_port: u16, download_port: u16) -> Value {
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}
        }],
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "address": "127.0.0.1",
                "port": upload_port,
                "id": VLESS_ID,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "none",
                "xhttpSettings": {
                    "host": "edge.test",
                    "path": "/origin?leg=upload",
                    "mode": "stream-up",
                    "xPaddingBytes": "5-36",
                    "sessionIDPlacement": "cookie",
                    "sessionIDKey": "sid",
                    "seqPlacement": "query",
                    "scMaxEachPostBytes": 32768,
                    "scMinPostsIntervalMs": 1,
                    "scMaxBufferedPosts": 128,
                    "xmux": {"maxConnections": 1},
                    "downloadSettings": {
                        "network": "splithttp",
                        "address": "127.0.0.1",
                        "port": download_port,
                        "splithttpSettings": {
                            "host": "edge.test",
                            "path": "/origin?leg=download",
                            "mode": "auto",
                            "xPaddingBytes": 17,
                            "sessionIDPlacement": "cookie",
                            "sessionIDKey": "sid",
                            "seqPlacement": "query",
                            "xmux": {"maxConcurrency": 1}
                        }
                    }
                }
            }
        }]
    })
}

async fn try_socks_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> io::Result<()> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "method"));
    }
    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: format!("tcp:{target}").parse().map_err(io::Error::other)?,
    };
    let mut wire = Vec::new();
    encode_request(&request, &mut wire).map_err(io::Error::other)?;
    stream.write_all(&wire).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let extra = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            1 + usize::from(len[0])
        }
        other => return Err(io::Error::other(format!("unexpected ATYP {other}"))),
    };
    let mut rest = vec![0u8; extra + 2];
    stream.read_exact(&mut rest).await?;
    if head[1] != 0 {
        return Err(io::Error::other(format!("SOCKS reply {}", head[1])));
    }
    stream.write_all(payload).await?;
    let mut response = vec![0u8; payload.len()];
    stream.read_exact(&mut response).await?;
    if response != payload {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "echo mismatch"));
    }
    Ok(())
}

async fn phase_xhttp_download_settings() {
    let server = runtime(xhttp_server_config());
    server.start().await.expect("start xhttp server");
    let server_addr = server.local_addrs()[0].addr;
    let client = runtime(xhttp_client_config(server_addr.port(), server_addr.port()));
    client.start().await.expect("start xhttp client");
    let proxy = client.local_addrs()[0].addr;
    run_tcp_clients(proxy, 4, 8192).await;
    client.shutdown().await.expect("xhttp client shutdown");
    assert!(client.local_addrs().is_empty());
    server.shutdown().await.expect("xhttp server shutdown");
    assert!(server.local_addrs().is_empty());
    let rebound = TcpListener::bind(server_addr)
        .await
        .expect("rebind xhttp server port");
    drop(rebound);

    // Invalid nested settings fail at load time without allocating a runtime.
    let mut invalid = xhttp_client_config(server_addr.port(), server_addr.port());
    invalid["outbounds"][0]["streamSettings"]["xhttpSettings"]["downloadSettings"]["network"] =
        json!("ws");
    assert!(Runtime::from_config_value(&ConfigValue::Json(invalid)).is_err());

    // A download endpoint that refuses connections rolls the GET back and
    // leaves the client runtime clean after shutdown.
    let closed_port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        port
    };
    let bad = runtime(xhttp_client_config(server_addr.port(), closed_port));
    bad.start().await.expect("start failing xhttp client");
    let proxy = bad.local_addrs()[0].addr;
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(echo_server(echo, 1));
    let attempt = timeout(
        Duration::from_secs(5),
        try_socks_echo(proxy, echo_addr, b"rollback-probe"),
    )
    .await;
    assert!(
        !matches!(attempt, Ok(Ok(()))),
        "closed downloadSettings endpoint must fail the flow"
    );
    echo_task.abort();
    let _ = echo_task.await;
    bad.shutdown().await.expect("failing xhttp shutdown");
    assert!(bad.local_addrs().is_empty());
}

fn wg_time(seconds: u64) -> WgTime {
    WgTime {
        monotonic: Duration::from_secs(seconds),
        unix: Duration::from_secs(1_700_000_000 + seconds),
    }
}

fn wg_ip_packet(peer: u8, from_client: bool) -> Vec<u8> {
    let (src, dst) = if from_client {
        ([10, 0, peer, 1], [10, 0, peer, 2])
    } else {
        ([10, 0, peer, 2], [10, 0, peer, 1])
    };
    let mut ip = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    ip.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 8, 0, 0]);
    ip
}

async fn phase_wireguard_live_peers() {
    let server_secret = WgSecret::from_bytes([0x7f; 32]).expect("server secret");
    let server_public = server_secret.public_key();
    let mut server_config = WgConfig::new(server_secret);
    let mut clients = Vec::new();
    let mut client_publics = Vec::new();
    let mut client_addrs = Vec::new();
    let server_addr: SocketAddr = "192.0.2.2:51820".parse().unwrap();
    for index in 0..4u8 {
        let secret = WgSecret::from_bytes([0x11 + index; 32]).expect("client secret");
        let public = secret.public_key();
        let mut server_peer = WgPeer::new(public);
        server_peer
            .allowed_ips
            .push(format!("10.0.{index}.1/32").parse().unwrap());
        server_config.peers.push(server_peer);

        let mut config = WgConfig::new(secret);
        config.is_client = true;
        let mut peer = WgPeer::new(server_public);
        peer.allowed_ips
            .push(format!("10.0.{index}.2/32").parse().unwrap());
        peer.endpoint = Some("udp:192.0.2.2:51820".parse().unwrap());
        config.peers.push(peer);
        let device = WireGuardDevice::new(config).expect("client device");
        clients.push(device);
        client_publics.push(public);
        client_addrs.push(
            format!("192.0.2.{}:{}", index + 1, 51000 + u16::from(index))
                .parse()
                .unwrap(),
        );
    }
    let mut server = WireGuardDevice::new(server_config).expect("server device");
    for index in 0..clients.len() {
        let now = wg_time(0);
        let init = clients[index]
            .initiate(server_public, now)
            .expect("initiate");
        let response = match server
            .handle_udp_packet(client_addrs[index], &init.bytes, now)
            .expect("server handle init")
        {
            WgEvent::Transmit(datagram) => datagram,
            _ => panic!("expected handshake response"),
        };
        let confirm = match clients[index]
            .handle_udp_packet(server_addr, &response.bytes, now)
            .expect("client handle response")
        {
            WgEvent::Transmit(datagram) => datagram,
            _ => panic!("expected confirm"),
        };
        let _ = server
            .handle_udp_packet(client_addrs[index], &confirm.bytes, now)
            .expect("server handle confirm");
        assert!(clients[index].session_ready(server_public, now));
        assert!(server.session_ready(client_publics[index], now));
    }
    for round in 0..12u32 {
        let now = wg_time(1 + u64::from(round));
        for index in 0..clients.len() {
            let up = wg_ip_packet(index as u8, true);
            let transport = clients[index]
                .encapsulate_ip(&up, now)
                .expect("encapsulate up")
                .expect("client session");
            match server
                .handle_udp_packet(client_addrs[index], &transport.bytes, now)
                .expect("server delivery")
            {
                WgEvent::Deliver { peer, packet } => {
                    assert_eq!(peer, client_publics[index]);
                    assert_eq!(packet, up);
                }
                _ => panic!("expected client packet delivery"),
            }
            let down = wg_ip_packet(index as u8, false);
            let transport = server
                .encapsulate_ip(&down, now)
                .expect("encapsulate down")
                .expect("server session");
            match clients[index]
                .handle_udp_packet(server_addr, &transport.bytes, now)
                .expect("client delivery")
            {
                WgEvent::Deliver { peer, packet } => {
                    assert_eq!(peer, server_public);
                    assert_eq!(packet, down);
                }
                _ => panic!("expected server packet delivery"),
            }
        }
        if round.is_multiple_of(4) {
            let slow = wg_time(30 + u64::from(round));
            let _ = server.poll_timeout(slow);
            let _ = clients[0].poll_timeout(slow);
        }
    }
    assert!(server.remove_peer(client_publics[0]));
    drop(clients);
    drop(server);
}

struct FakeXmuxTunnel {
    closes: AtomicUsize,
    alive: AtomicBool,
}

impl FakeXmuxTunnel {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            closes: AtomicUsize::new(0),
            alive: AtomicBool::new(true),
        })
    }
}

impl XmuxTunnel for FakeXmuxTunnel {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn close_boxed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.alive.store(false, Ordering::Release);
            self.closes.fetch_add(1, Ordering::AcqRel);
            tokio::task::yield_now().await;
        })
    }
}

async fn phase_masque_xmux_pool() {
    let xmux = XmuxConfig {
        max_connections: Some(RangeConfig { from: 2, to: 2 }),
        max_concurrency: Some(RangeConfig { from: 1, to: 1 }),
        c_max_reuse_times: Some(RangeConfig { from: 2, to: 2 }),
        h_max_reusable_secs: Some(RangeConfig { from: 30, to: 30 }),
        ..Default::default()
    };
    let pool: XmuxPool<FakeXmuxTunnel> = XmuxPool::new(Some(&xmux));
    let mut tunnels = Vec::new();
    for _ in 0..96 {
        match pool.select_new_or_existing() {
            XmuxSelection::Create => {
                let tunnel = FakeXmuxTunnel::new();
                tunnels.push(tunnel.clone());
                let Some(lease) = pool.insert(tunnel) else {
                    continue;
                };
                let extra = pool.select_new_or_existing();
                drop(extra);
                drop(lease);
            }
            XmuxSelection::Lease(lease) => {
                assert!(lease.tunnel().is_alive());
                drop(lease);
            }
            XmuxSelection::Empty | XmuxSelection::Closed => {}
        }
    }
    assert!(!tunnels.is_empty());
    pool.close_all().await;
    assert!(pool.is_empty());
    assert!(matches!(
        pool.select_existing(),
        XmuxSelection::Empty | XmuxSelection::Closed
    ));
    for tunnel in &tunnels {
        assert_eq!(
            tunnel.closes.load(Ordering::Acquire),
            1,
            "evicted/closed tunnel must be closed exactly once"
        );
        assert!(!tunnel.is_alive());
    }
    let late = FakeXmuxTunnel::new();
    assert!(pool.insert(late).is_none());
    pool.close_all().await;
}

async fn body() {
    let before = sample();
    eprintln!("stress start: {before:?}");

    // Warm up lazy Tokio/registry allocations before measuring leak bounds.
    let mut previous_fds = before.fds.unwrap_or(0);
    for cycle in 0..3 {
        let runtime = runtime(tcp_config());
        runtime.start().await.expect("start cycle");
        let addr = runtime.local_addrs()[0].addr;
        run_tcp_clients(addr, 32, 2048).await;
        // Repeat bind/start/shutdown on the same runtime object.
        runtime.shutdown().await.expect("shutdown cycle");
        assert!(runtime.local_addrs().is_empty());
        let listener = TcpListener::bind(addr).await.expect("rebind cycle");
        drop(listener);
        sleep(Duration::from_millis(20)).await;
        let now = sample();
        let fds = now.fds.unwrap_or(0);
        eprintln!(
            "stress tcp cycle {cycle}: rss_kb={:?} hwm_kb={:?} threads={:?} fds={}",
            now.rss_kb, now.hwm_kb, now.threads, fds
        );
        assert!(
            fds <= previous_fds + 8,
            "fd growth across cycle {cycle}: previous={previous_fds} now={fds}"
        );
        previous_fds = fds;
    }

    phase_tcp_concurrency().await;
    phase_vless_chain().await;
    phase_udp_dokodemo().await;
    timeout(LIMIT, phase_tun_offload_multiqueue())
        .await
        .expect("TUN offload/multi-queue phase");
    timeout(LIMIT, phase_route12d_journal())
        .await
        .expect("Route12d journal phase");
    timeout(LIMIT, phase_xhttp_download_settings())
        .await
        .expect("XHTTP downloadSettings phase");
    timeout(LIMIT, phase_wireguard_live_peers())
        .await
        .expect("WireGuard live peers phase");
    timeout(LIMIT, phase_masque_xmux_pool())
        .await
        .expect("MASQUE XMUX phase");
    sleep(Duration::from_millis(50)).await;

    let after = sample();
    eprintln!("stress end: {after:?}");
    let before_rss = before.rss_kb.unwrap_or(0);
    let after_rss = after.rss_kb.unwrap_or(0);
    assert!(
        after_rss <= before_rss + 96 * 1024,
        "RSS grew by more than 96 MiB: before={before_rss} KiB after={after_rss} KiB"
    );
    let after_fds = after.fds.unwrap_or(0);
    assert!(
        after_fds <= previous_fds + 16,
        "fd leak after stress phases: previous={previous_fds} after={after_fds}"
    );
    let before_threads = before.threads.unwrap_or(0);
    let after_threads = after.threads.unwrap_or(0);
    // Tokio keeps idle spawn_blocking workers (Route12d journal and TLS
    // config setup) for its 10 s keep-alive; the number of workers is bounded
    // by the runtime, not by per-connection tasks.
    assert!(
        after_threads <= before_threads + 8,
        "thread/task leak after stress phases: before={before_threads} after={after_threads}"
    );
}

#[test]
fn runtime_stress_loopback_shutdown_and_leak_bounds() {
    let runtime = tokio_runtime_builder()
        .worker_threads(4)
        .build()
        .expect("stress runtime");
    let stress = runtime.spawn(async {
        timeout(LIMIT, body()).await.expect("stress test timed out");
    });
    runtime.block_on(stress).expect("stress task");
}
