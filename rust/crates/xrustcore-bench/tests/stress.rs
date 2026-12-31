//! Loopback runtime stress/leak checks: concurrent TCP connections through
//! SOCKS5→freedom, a two-runtime SOCKS→VLESS→freedom chain, UDP through a
//! dokodemo-door inbound, repeated shutdown/rebind and RSS/fd bounds.

use std::{net::SocketAddr, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::{sleep, timeout},
};
use xrustcore_bench::stats::sample;
use xrustcore_config::ConfigValue;
use xrustcore_proxy::socks::{SocksCommand, SocksRequest, decode_reply, encode_request};
use xrustcore_runtime::Runtime;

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
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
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
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runtime_stress_loopback_shutdown_and_leak_bounds() {
    timeout(LIMIT, body()).await.expect("stress test timed out");
}
