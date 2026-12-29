//! Ignored live Go Xray interop smoke test for the SOCKS5 UDP ASSOCIATE client.
//!
//! Run with:
//! `XRUSTCORE_GO_XRAY=/root/tmp/xray-hray cargo test -p xrustcore-proxy --test socks5_udp_interop -- --ignored --nocapture`

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use tokio::{
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    ProxyError,
    socks::{Socks5ClientConfig, SocksError, connect_socks5_udp},
};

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

fn temp_dir() -> PathBuf {
    let dir = PathBuf::from("/root/tmp").join(format!(
        "socks5-udp-interop-{}-{}",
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

fn udp_dest(address: SocketAddr) -> Destination {
    Destination::new(
        Network::Udp,
        Address::from(address.ip()),
        Port::new(address.port()),
    )
    .unwrap()
}

async fn udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 9000];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    });
    (address, task)
}

fn go_socks_config(no_auth_port: u16, password_port: u16) -> String {
    format!(
        r#"{{
  "log": {{"loglevel": "error"}},
  "inbounds": [
    {{
      "listen": "127.0.0.1",
      "port": {no_auth_port},
      "protocol": "socks",
      "settings": {{"auth": "noauth", "udp": true}}
    }},
    {{
      "listen": "127.0.0.1",
      "port": {password_port},
      "protocol": "socks",
      "settings": {{
        "auth": "password",
        "accounts": [{{"user": "suser", "pass": "spass"}}],
        "udp": true
      }}
    }}
  ],
  "outbounds": [{{"protocol": "freedom", "settings": {{"firewall": [{{"action": "allow"}}]}}}}]
}}"#
    )
}

async fn connect_control(address: SocketAddr) -> TcpStream {
    for _ in 0..40 {
        if let Ok(stream) = TcpStream::connect(address).await {
            return stream;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("Go Xray SOCKS inbound did not start at {address}");
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn socks5_udp_client_against_go_xray_inbound() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY not set");
        return;
    };
    let dir = temp_dir();
    let no_auth_port = free_tcp_port();
    let password_port = free_tcp_port();
    let _xray = spawn_xray(
        &xray,
        &dir,
        "go-socks-server",
        &go_socks_config(no_auth_port, password_port),
    );
    let (echo_addr, echo_task) = udp_echo().await;
    let ip_target = udp_dest(echo_addr);
    let domain_target = Destination::new(
        Network::Udp,
        Address::Domain("localhost".into()),
        Port::new(echo_addr.port()),
    )
    .unwrap();

    // No-auth inbound: IPv4 target and domain target.
    let proxy_addr = SocketAddr::from(([127, 0, 0, 1], no_auth_port));
    let stream = connect_control(proxy_addr).await;
    let config = Socks5ClientConfig::new().with_timeout(Duration::from_secs(5));
    let mut client = connect_socks5_udp(stream, &config, proxy_addr)
        .await
        .unwrap();
    for (target, payload) in [
        (&ip_target, b"rust-to-go-socks5-udp-ip".as_slice()),
        (&domain_target, b"rust-to-go-socks5-udp-domain".as_slice()),
    ] {
        let mut echoed = None;
        for _ in 0..20 {
            client.send_to(target, payload).await.unwrap();
            match timeout(Duration::from_millis(300), client.recv_from()).await {
                Ok(Ok((source, received))) if received == payload => {
                    assert_eq!(source.port, Port::new(echo_addr.port()));
                    echoed = Some(());
                    break;
                }
                Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {}
            }
        }
        assert!(echoed.is_some(), "no echo via Go SOCKS5 UDP for {target}");
    }
    client.close();

    // Password inbound with correct credentials.
    let password_proxy = SocketAddr::from(([127, 0, 0, 1], password_port));
    let stream = connect_control(password_proxy).await;
    let auth_config = Socks5ClientConfig::new()
        .with_credentials("suser", "spass")
        .with_timeout(Duration::from_secs(5));
    let mut client = connect_socks5_udp(stream, &auth_config, password_proxy)
        .await
        .unwrap();
    let mut echoed = false;
    for _ in 0..20 {
        client
            .send_to(&ip_target, b"rust-to-go-auth")
            .await
            .unwrap();
        if let Ok(Ok((source, received))) =
            timeout(Duration::from_millis(300), client.recv_from()).await
            && received == b"rust-to-go-auth"
        {
            assert_eq!(source, ip_target);
            echoed = true;
            break;
        }
    }
    assert!(echoed, "no echo via Go SOCKS5 UDP with auth");
    client.close();

    // Wrong credentials are rejected by Go with RFC 1929 status 0xFF.
    let stream = connect_control(password_proxy).await;
    let bad_config = Socks5ClientConfig::new()
        .with_credentials("suser", "wrong")
        .with_timeout(Duration::from_secs(5));
    let error = connect_socks5_udp(stream, &bad_config, password_proxy)
        .await
        .unwrap_err();
    assert!(
        matches!(error, ProxyError::Socks(SocksError::AuthenticationFailed)),
        "{error}"
    );

    echo_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}
