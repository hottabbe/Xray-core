//! Ignored live Go Xray interop smoke tests for Shadowsocks 2022 TCP relay.
//!
//! Run with:
//! `XRUSTCORE_GO_XRAY=/root/tmp/xray-hray cargo test -p xrustcore-proxy --test ss_relay_interop -- --ignored --nocapture --test-threads=1`

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proxy::{
    DirectConnector,
    shadowsocks_2022::{
        CipherMethod, METHOD_AES_128_GCM, Shadowsocks2022RelayConfig,
        Shadowsocks2022RelayDestination, Shadowsocks2022ServerConfig, connect_shadowsocks_2022,
        connect_shadowsocks_udp_2022, serve_shadowsocks_2022, serve_shadowsocks_2022_relay,
        serve_shadowsocks_2022_relay_udp, serve_shadowsocks_2022_udp,
    },
    udp::DirectUdpConnector,
};

const WAIT: Duration = Duration::from_secs(10);

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn free_udp_port() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    xrustcore_util::base64::STANDARD.encode(bytes)
}

fn aes128() -> CipherMethod {
    CipherMethod::parse(METHOD_AES_128_GCM).unwrap()
}

fn temp_dir() -> PathBuf {
    let dir = PathBuf::from("/root/tmp").join(format!(
        "ss-relay-interop-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn spawn_xray(xray: &str, dir: &Path, name: &str, config: &str) -> ChildGuard {
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, config).unwrap();
    let child = Command::new(xray)
        .arg("run")
        .arg("-c")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    ChildGuard(child)
}

async fn spawn_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (address, task)
}

async fn spawn_udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 10_200];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    });
    (address, task)
}

async fn rust_client_udp_echo(proxy: SocketAddr, key: &str, target: SocketAddr) {
    let client = connect_shadowsocks_udp_2022(aes128(), key, udp_destination(proxy))
        .await
        .unwrap();
    let target = udp_destination(target);
    for _ in 0..30 {
        let payload = b"rust-udp-relay-interop";
        if client.send_packet(&target, payload).await.is_err() {
            sleep(Duration::from_millis(100)).await;
            continue;
        }
        let mut buffer = [0u8; 128];
        if let Ok(Ok((size, source))) =
            timeout(Duration::from_millis(300), client.recv_packet(&mut buffer)).await
            && &buffer[..size] == payload
        {
            assert_eq!(source, target);
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("rust UDP client echo failed");
}

async fn rust_client_echo(proxy: SocketAddr, key: &str, target: SocketAddr) {
    let mut last_error = None;
    for _ in 0..20 {
        match connect_shadowsocks_2022(
            TcpStream::connect(proxy).await.unwrap(),
            aes128(),
            key,
            tcp_destination(target),
        )
        .await
        {
            Ok(mut client) => {
                let payload: Vec<u8> = (0..30_000).map(|index| (index % 251) as u8).collect();
                client.write_all(&payload).await.unwrap();
                client.shutdown().await.unwrap();
                let mut received = Vec::new();
                timeout(WAIT, client.read_to_end(&mut received))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(received, payload);
                return;
            }
            Err(error) => {
                last_error = Some(error);
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
    panic!("rust client echo failed: {last_error:?}");
}

fn go_relay_inbound_config(port: u16, relay_key: &str, final_key: &str, final_port: u16) -> String {
    go_relay_inbound_config_with_network(port, relay_key, final_key, final_port, "tcp")
}

fn go_relay_inbound_config_with_network(
    port: u16,
    relay_key: &str,
    final_key: &str,
    final_port: u16,
    network: &str,
) -> String {
    format!(
        r#"{{
  "log": {{"loglevel": "error"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "shadowsocks",
    "settings": {{
      "method": "2022-blake3-aes-128-gcm",
      "password": "{relay_key}",
      "network": "{network}",
      "users": [{{
        "password": "{final_key}",
        "address": "127.0.0.1",
        "port": {final_port},
        "email": "hop@example.com"
      }}]
    }}
  }}],
  "outbounds": [{{"protocol": "freedom", "settings": {{"firewall": [{{"action": "allow"}}]}}}}]
}}"#
    )
}

fn go_ss2022_server_config(port: u16, final_key: &str) -> String {
    format!(
        r#"{{
  "log": {{"loglevel": "error"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "shadowsocks",
    "settings": {{
      "method": "2022-blake3-aes-128-gcm",
      "password": "{final_key}"
    }}
  }}],
  "outbounds": [{{"protocol": "freedom", "settings": {{"firewall": [{{"action": "allow"}}]}}}}]
}}"#
    )
}

fn go_client_config(
    listen_port: u16,
    target: SocketAddr,
    server_port: u16,
    password: &str,
) -> String {
    go_client_config_with_network(listen_port, target, server_port, password, "tcp")
}

fn go_client_config_with_network(
    listen_port: u16,
    target: SocketAddr,
    server_port: u16,
    password: &str,
    network: &str,
) -> String {
    format!(
        r#"{{
  "log": {{"loglevel": "error"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {listen_port},
    "protocol": "dokodemo-door",
    "settings": {{
      "address": "{}",
      "port": {},
      "network": "{network}"
    }}
  }}],
  "outbounds": [{{
    "protocol": "shadowsocks",
    "settings": {{
      "address": "127.0.0.1",
      "port": {server_port},
      "method": "2022-blake3-aes-128-gcm",
      "password": "{password}"
    }}
  }}]
}}"#,
        target.ip(),
        target.port()
    )
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_relay_inbound_with_rust_client_and_rust_next_hop() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY not set");
        return;
    };
    let dir = temp_dir();
    let relay_key = b64(&[0x11u8; 16]);
    let final_key = b64(&[0x22u8; 16]);
    let (echo_addr, echo) = spawn_tcp_echo().await;

    let rust_final_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rust_final_addr = rust_final_listener.local_addr().unwrap();
    let rust_final = tokio::spawn(serve_shadowsocks_2022(
        rust_final_listener,
        Arc::new(DirectConnector::default()),
        Arc::new(Shadowsocks2022ServerConfig::new(aes128(), &final_key).unwrap()),
    ));

    let go_port = free_tcp_port();
    let _go = spawn_xray(
        &xray,
        &dir,
        "go-relay",
        &go_relay_inbound_config(go_port, &relay_key, &final_key, rust_final_addr.port()),
    );
    sleep(Duration::from_millis(500)).await;

    let client_key = format!("{relay_key}:{final_key}");
    rust_client_echo(
        SocketAddr::from(([127, 0, 0, 1], go_port)),
        &client_key,
        echo_addr,
    )
    .await;

    rust_final.abort();
    let _ = rust_final.await;
    echo.abort();
    let _ = echo.await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_ss2022_inbound_with_rust_relay_and_client() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY not set");
        return;
    };
    let dir = temp_dir();
    let relay_key = b64(&[0x31u8; 16]);
    let final_key = b64(&[0x32u8; 16]);
    let (echo_addr, echo) = spawn_tcp_echo().await;

    let go_port = free_tcp_port();
    let _go = spawn_xray(
        &xray,
        &dir,
        "go-server",
        &go_ss2022_server_config(go_port, &final_key),
    );
    sleep(Duration::from_millis(500)).await;

    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        aes128(),
        &relay_key,
        [Shadowsocks2022RelayDestination::from_key(
            aes128(),
            &final_key,
            tcp_destination(SocketAddr::from(([127, 0, 0, 1], go_port))),
        )
        .unwrap()],
    )
    .unwrap();
    let relay = tokio::spawn(serve_shadowsocks_2022_relay(
        relay_listener,
        Arc::new(DirectConnector::default()),
        Arc::new(relay_config),
    ));

    rust_client_echo(relay_addr, &format!("{relay_key}:{final_key}"), echo_addr).await;

    relay.abort();
    let _ = relay.await;
    echo.abort();
    let _ = echo.await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_relay_udp_inbound_with_rust_client_and_rust_next_hop() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY not set");
        return;
    };
    let dir = temp_dir();
    let relay_key = b64(&[0x51u8; 16]);
    let final_key = b64(&[0x52u8; 16]);
    let (echo_addr, echo) = spawn_udp_echo().await;

    let rust_final_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rust_final_addr = rust_final_socket.local_addr().unwrap();
    let rust_final = tokio::spawn(serve_shadowsocks_2022_udp(
        rust_final_socket,
        Arc::new(DirectUdpConnector::new()),
        Arc::new(Shadowsocks2022ServerConfig::new(aes128(), &final_key).unwrap()),
    ));

    let go_port = free_udp_port();
    let _go = spawn_xray(
        &xray,
        &dir,
        "go-relay-udp",
        &go_relay_inbound_config_with_network(
            go_port,
            &relay_key,
            &final_key,
            rust_final_addr.port(),
            "udp",
        ),
    );
    sleep(Duration::from_millis(500)).await;

    rust_client_udp_echo(
        SocketAddr::from(([127, 0, 0, 1], go_port)),
        &format!("{relay_key}:{final_key}"),
        echo_addr,
    )
    .await;

    rust_final.abort();
    let _ = rust_final.await;
    echo.abort();
    let _ = echo.await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_client_udp_with_rust_relay_and_rust_next_hop() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY not set");
        return;
    };
    let dir = temp_dir();
    let relay_key = b64(&[0x61u8; 16]);
    let final_key = b64(&[0x62u8; 16]);
    let (echo_addr, echo) = spawn_udp_echo().await;

    let final_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let final_addr = final_socket.local_addr().unwrap();
    let final_server = tokio::spawn(serve_shadowsocks_2022_udp(
        final_socket,
        Arc::new(DirectUdpConnector::new()),
        Arc::new(Shadowsocks2022ServerConfig::new(aes128(), &final_key).unwrap()),
    ));
    let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        aes128(),
        &relay_key,
        [Shadowsocks2022RelayDestination::from_key(
            aes128(),
            &final_key,
            udp_destination(final_addr),
        )
        .unwrap()],
    )
    .unwrap();
    let relay = tokio::spawn(serve_shadowsocks_2022_relay_udp(
        relay_socket,
        Arc::new(DirectUdpConnector::new()),
        Arc::new(relay_config),
    ));

    let client_listen_port = free_udp_port();
    let _go = spawn_xray(
        &xray,
        &dir,
        "go-udp-client",
        &go_client_config_with_network(
            client_listen_port,
            echo_addr,
            relay_addr.port(),
            &format!("{relay_key}:{final_key}"),
            "udp",
        ),
    );
    sleep(Duration::from_millis(500)).await;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut echoed = false;
    for _ in 0..40 {
        let payload = b"go-udp-client-to-rust-relay";
        socket
            .send_to(payload, ("127.0.0.1", client_listen_port))
            .await
            .unwrap();
        let mut buffer = [0u8; 128];
        if let Ok(Ok((size, _))) =
            timeout(Duration::from_millis(150), socket.recv_from(&mut buffer)).await
            && &buffer[..size] == payload
        {
            echoed = true;
            break;
        }
    }
    assert!(echoed, "Go UDP client -> Rust relay -> Rust server echo");

    relay.abort();
    let _ = relay.await;
    final_server.abort();
    let _ = final_server.await;
    echo.abort();
    let _ = echo.await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_client_with_rust_relay_and_rust_next_hop() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY not set");
        return;
    };
    let dir = temp_dir();
    let relay_key = b64(&[0x41u8; 16]);
    let final_key = b64(&[0x42u8; 16]);
    let (echo_addr, echo) = spawn_tcp_echo().await;

    let rust_final_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rust_final_addr = rust_final_listener.local_addr().unwrap();
    let rust_final = tokio::spawn(serve_shadowsocks_2022(
        rust_final_listener,
        Arc::new(DirectConnector::default()),
        Arc::new(Shadowsocks2022ServerConfig::new(aes128(), &final_key).unwrap()),
    ));

    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        aes128(),
        &relay_key,
        [Shadowsocks2022RelayDestination::from_key(
            aes128(),
            &final_key,
            tcp_destination(rust_final_addr),
        )
        .unwrap()],
    )
    .unwrap();
    let relay = tokio::spawn(serve_shadowsocks_2022_relay(
        relay_listener,
        Arc::new(DirectConnector::default()),
        Arc::new(relay_config),
    ));

    let client_listen_port = free_tcp_port();
    let _go = spawn_xray(
        &xray,
        &dir,
        "go-client",
        &go_client_config(
            client_listen_port,
            echo_addr,
            relay_addr.port(),
            &format!("{relay_key}:{final_key}"),
        ),
    );
    sleep(Duration::from_millis(500)).await;

    let mut last_error = None;
    let mut connected = false;
    for _ in 0..20 {
        match TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], client_listen_port))).await {
            Ok(mut stream) => {
                let payload: Vec<u8> = (0..20_000).map(|index| (index % 239) as u8).collect();
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut received = Vec::new();
                timeout(WAIT, stream.read_to_end(&mut received))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(received, payload);
                connected = true;
                break;
            }
            Err(error) => {
                last_error = Some(error);
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
    assert!(connected, "go client did not start: {last_error:?}");

    relay.abort();
    let _ = relay.await;
    rust_final.abort();
    let _ = rust_final.await;
    echo.abort();
    let _ = echo.await;
}
