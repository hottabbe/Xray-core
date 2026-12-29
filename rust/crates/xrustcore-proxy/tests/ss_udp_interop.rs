//! Ignored live Go Xray interop smoke tests for legacy Shadowsocks and
//! Shadowsocks 2022 UDP in both directions.
//!
//! Run with:
//! `XRUSTCORE_GO_XRAY=/root/tmp/xray-hray cargo test -p xrustcore-proxy --test ss_udp_interop -- --ignored --nocapture`

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proxy::{
    connect_shadowsocks_udp, connect_shadowsocks_udp_2022,
    shadowsocks::{LegacyMethod, ShadowsocksServerConfig, ShadowsocksUser, serve_shadowsocks_udp},
    shadowsocks_2022::{
        CipherMethod, METHOD_AES_128_GCM, METHOD_AES_256_GCM, METHOD_CHACHA20_POLY1305,
        Shadowsocks2022ServerConfig, serve_shadowsocks_2022_udp,
    },
    udp::DirectUdpConnector,
};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_udp_port() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}

fn udp_dest(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    xrustcore_util::base64::STANDARD.encode(bytes)
}

fn temp_dir() -> PathBuf {
    let dir = PathBuf::from("/root/tmp").join(format!(
        "ss-udp-interop-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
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

async fn udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 10200];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    });
    (address, task)
}

fn go_legacy_server_config(port: u16, users: &[(&str, &str, &str)]) -> String {
    let users_json = users
        .iter()
        .map(|(method, password, email)| {
            format!(r#"{{"method":"{method}","password":"{password}","email":"{email}"}}"#)
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{
  "log": {{"loglevel": "error"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "shadowsocks",
    "settings": {{
      "network": "udp",
      "users": [{users_json}]
    }}
  }}],
  "outbounds": [{{"protocol": "freedom", "settings": {{"firewall": [{{"action": "allow"}}]}}}}]
}}"#
    )
}

fn go_ss2022_server_config(port: u16, method: &str, key: &str, clients: &[(&str, &str)]) -> String {
    let clients_json = if clients.is_empty() {
        String::new()
    } else {
        let items = clients
            .iter()
            .map(|(key, email)| format!(r#"{{"password":"{key}","email":"{email}"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        format!(r#","clients":[{items}]"#)
    };
    format!(
        r#"{{
  "log": {{"loglevel": "error"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "shadowsocks",
    "settings": {{
      "method": "{method}",
      "password": "{key}",
      "network": "udp"{clients_json}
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
    method: &str,
    password: &str,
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
      "network": "udp"
    }}
  }}],
  "outbounds": [{{
    "protocol": "shadowsocks",
    "settings": {{
      "address": "127.0.0.1",
      "port": {server_port},
      "method": "{method}",
      "password": "{password}"
    }}
  }}]
}}"#,
        target.ip(),
        target.port()
    )
}

async fn rust_client_echo_retry<F, Fut>(send_echo: F) -> Vec<u8>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>, xrustcore_proxy::ProxyError>>,
{
    for _ in 0..30 {
        if let Ok(payload) = send_echo().await {
            return payload;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("no echo reply after retries");
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn legacy_rust_client_to_go_server_and_back() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY not set");
        return;
    };
    let dir = temp_dir();
    let (echo_addr, echo_task) = udp_echo().await;
    let target = udp_dest(echo_addr);

    // Rust client -> Go multi-user legacy server (all four methods).
    let server_port = free_udp_port();
    let users = [
        ("aes-128-gcm", "pw-aes128", "u1"),
        ("aes-256-gcm", "pw-aes256", "u2"),
        ("chacha20-ietf-poly1305", "pw-chacha", "u3"),
        ("xchacha20-ietf-poly1305", "pw-xchacha", "u4"),
    ];
    let _server = spawn_xray(
        &xray,
        &dir,
        "go-legacy-server",
        &go_legacy_server_config(server_port, &users),
    );
    sleep(Duration::from_millis(400)).await;
    let method_map = [
        (LegacyMethod::Aes128Gcm, "pw-aes128"),
        (LegacyMethod::Aes256Gcm, "pw-aes256"),
        (LegacyMethod::ChaCha20Poly1305, "pw-chacha"),
        (LegacyMethod::XChaCha20Poly1305, "pw-xchacha"),
    ];
    for (method, password) in method_map {
        let server = udp_dest(SocketAddr::from(([127, 0, 0, 1], server_port)));
        let client = connect_shadowsocks_udp(method, password, server.clone())
            .await
            .unwrap();
        let payload = rust_client_echo_retry(|| async {
            client.send_packet(&target, b"rust-to-go-legacy").await?;
            let mut buffer = [0u8; 64];
            let (n, _) = timeout(Duration::from_millis(300), client.recv_packet(&mut buffer))
                .await
                .map_err(|_| xrustcore_proxy::ProxyError::InvalidMessage("timeout"))??;
            Ok(buffer[..n].to_vec())
        })
        .await;
        assert_eq!(payload, b"rust-to-go-legacy", "method {}", method.name());
    }

    // Go client -> Rust legacy multi-user server for all four methods.
    let rust_port = free_udp_port();
    let rust_socket = UdpSocket::bind(("127.0.0.1", rust_port)).await.unwrap();
    let rust_config = ShadowsocksServerConfig::new([
        ShadowsocksUser::new(LegacyMethod::Aes128Gcm, "pw-aes128"),
        ShadowsocksUser::new(LegacyMethod::Aes256Gcm, "pw-aes256"),
        ShadowsocksUser::new(LegacyMethod::ChaCha20Poly1305, "pw-chacha"),
        ShadowsocksUser::new(LegacyMethod::XChaCha20Poly1305, "pw-xchacha"),
    ]);
    let rust_task = tokio::spawn(serve_shadowsocks_udp(
        rust_socket,
        std::sync::Arc::new(DirectUdpConnector::new()),
        std::sync::Arc::new(rust_config),
    ));
    for (index, (method, password)) in [
        ("aes-128-gcm", "pw-aes128"),
        ("aes-256-gcm", "pw-aes256"),
        ("chacha20-ietf-poly1305", "pw-chacha"),
        ("xchacha20-ietf-poly1305", "pw-xchacha"),
    ]
    .into_iter()
    .enumerate()
    {
        let listen_port = free_udp_port();
        let _client = spawn_xray(
            &xray,
            &dir,
            &format!("go-legacy-client-{index}"),
            &go_client_config(listen_port, echo_addr, rust_port, method, password),
        );
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut echoed = None;
        for _ in 0..40 {
            let payload = format!("go-to-rust-{method}").into_bytes();
            socket
                .send_to(&payload, ("127.0.0.1", listen_port))
                .await
                .unwrap();
            let mut buffer = [0u8; 128];
            if let Ok(Ok((n, _))) =
                timeout(Duration::from_millis(150), socket.recv_from(&mut buffer)).await
                && &buffer[..n] == payload.as_slice()
            {
                echoed = Some(payload);
                break;
            }
        }
        assert!(echoed.is_some(), "Go legacy client {method} -> Rust");
    }
    rust_task.abort();
    echo_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn ss2022_rust_client_to_go_server_and_back() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY not set");
        return;
    };
    let dir = temp_dir();
    let (echo_addr, echo_task) = udp_echo().await;
    let target = udp_dest(echo_addr);
    let key16 = b64(&[0x11; 16]);
    let key32 = b64(&[0x22; 32]);
    let methods = [
        (METHOD_AES_128_GCM, key16.clone()),
        (METHOD_AES_256_GCM, key32.clone()),
        (METHOD_CHACHA20_POLY1305, key32.clone()),
    ];

    // Rust client -> Go SS2022 server for all methods.
    for (index, (method_name, key)) in methods.iter().enumerate() {
        let method = CipherMethod::parse(method_name).unwrap();
        let port = free_udp_port();
        let _server = spawn_xray(
            &xray,
            &dir,
            &format!("go-ss2022-server-{index}"),
            &go_ss2022_server_config(port, method_name, key, &[]),
        );
        sleep(Duration::from_millis(350)).await;
        let server = udp_dest(SocketAddr::from(([127, 0, 0, 1], port)));
        let client = connect_shadowsocks_udp_2022(method, key, server)
            .await
            .unwrap();
        let payload = rust_client_echo_retry(|| async {
            client.send_packet(&target, b"rust-to-go-2022").await?;
            let mut buffer = [0u8; 64];
            let (n, _) = timeout(Duration::from_millis(300), client.recv_packet(&mut buffer))
                .await
                .map_err(|_| xrustcore_proxy::ProxyError::InvalidMessage("timeout"))??;
            Ok(buffer[..n].to_vec())
        })
        .await;
        assert_eq!(payload, b"rust-to-go-2022", "method {method_name}");
    }

    // Rust client -> Go multi-user SS2022 server (AES-128, EIH identity).
    let master = b64(&[0x31; 16]);
    let user1 = b64(&[0x41; 16]);
    let user2 = b64(&[0x42; 16]);
    let port = free_udp_port();
    let _server = spawn_xray(
        &xray,
        &dir,
        "go-ss2022-multi-server",
        &go_ss2022_server_config(
            port,
            METHOD_AES_128_GCM,
            &master,
            &[(&user1, "u1"), (&user2, "u2")],
        ),
    );
    sleep(Duration::from_millis(350)).await;
    let method = CipherMethod::parse(METHOD_AES_128_GCM).unwrap();
    let combined = format!("{master}:{user1}");
    let client = connect_shadowsocks_udp_2022(
        method,
        &combined,
        udp_dest(SocketAddr::from(([127, 0, 0, 1], port))),
    )
    .await
    .unwrap();
    let payload = rust_client_echo_retry(|| async {
        client
            .send_packet(&target, b"rust-to-go-2022-multi")
            .await?;
        let mut buffer = [0u8; 64];
        let (n, _) = timeout(Duration::from_millis(300), client.recv_packet(&mut buffer))
            .await
            .map_err(|_| xrustcore_proxy::ProxyError::InvalidMessage("timeout"))??;
        Ok(buffer[..n].to_vec())
    })
    .await;
    assert_eq!(payload, b"rust-to-go-2022-multi");

    // Go SS2022 client -> Rust single-user server for all methods.
    for (index, (method_name, key)) in methods.iter().enumerate() {
        let method = CipherMethod::parse(method_name).unwrap();
        let rust_port = free_udp_port();
        let socket = UdpSocket::bind(("127.0.0.1", rust_port)).await.unwrap();
        let psk_bytes = if method.key_salt_length() == 16 {
            vec![0x11; 16]
        } else {
            vec![0x22; 32]
        };
        let config = Shadowsocks2022ServerConfig::from_psk(method, psk_bytes).unwrap();
        let task = tokio::spawn(serve_shadowsocks_2022_udp(
            socket,
            std::sync::Arc::new(DirectUdpConnector::new()),
            std::sync::Arc::new(config),
        ));
        let listen_port = free_udp_port();
        let _client = spawn_xray(
            &xray,
            &dir,
            &format!("go-ss2022-client-{index}"),
            &go_client_config(listen_port, echo_addr, rust_port, method_name, key),
        );
        let out = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut echoed = None;
        for _ in 0..40 {
            let payload = format!("go-to-rust-2022-{method_name}").into_bytes();
            out.send_to(&payload, ("127.0.0.1", listen_port))
                .await
                .unwrap();
            let mut buffer = [0u8; 128];
            if let Ok(Ok((n, _))) =
                timeout(Duration::from_millis(150), out.recv_from(&mut buffer)).await
                && &buffer[..n] == payload.as_slice()
            {
                echoed = Some(payload);
                break;
            }
        }
        assert!(echoed.is_some(), "Go SS2022 client {method_name} -> Rust");
        task.abort();
    }

    echo_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}
