//! Ignored Go Xray interop smoke tests for VLESS Reverse Proxy.
//!
//! Run with:
//! `XRUSTCORE_GO_XRAY=/root/tmp/xray-hray cargo test -p xrustcore-proxy --test vless_reverse_interop -- --ignored --nocapture`

use std::{
    net::{Ipv4Addr, SocketAddr},
    process::Child,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    ConnectorDispatcher, DirectConnector, IntranetWorker, PublicConfig, PublicPortal,
    vless::{IntranetConfig, Uuid, VlessClientConfig, VlessServerConfig, VlessUser, handle_vless},
};

const WAIT: Duration = Duration::from_secs(15);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn tcp_dest(addr: SocketAddr) -> Destination {
    Destination::new(
        Network::Tcp,
        Address::from(addr.ip()),
        Port::new(addr.port()),
    )
    .unwrap()
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TaskGuard(JoinHandle<()>);

impl TaskGuard {
    fn spawn(future: impl std::future::Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(future))
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn config_dir(suffix: &str) -> std::path::PathBuf {
    let base = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
    let dir = std::path::Path::new(&base).join(format!(
        "xrustcore-vless-reverse-{}-{suffix}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_echo() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = TaskGuard::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn start_ingress(portal: Arc<PublicPortal>, target: Destination) -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = TaskGuard::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let portal = Arc::clone(&portal);
            let target = target.clone();
            tokio::spawn(async move {
                let _ = portal.dispatch(target, stream, None).await;
            });
        }
    });
    (addr, task)
}

async fn child_running(child: &mut ChildGuard, what: &str) {
    if let Ok(Some(status)) = child.0.try_wait() {
        panic!("Go Xray {what} exited early: {status}");
    }
}

/// Go Xray intranet worker (reverse outbound) -> Rust public portal -> Rust
/// echo target: Go dispatches the target through its own freedom outbound.
#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn go_intranet_to_rust_public_portal_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };

    let (echo_addr, _echo) = start_echo().await;
    let portal = Arc::new(PublicPortal::new(PublicConfig {
        heartbeat_interval: Duration::from_millis(200),
        ..PublicConfig::new("portal")
    }));
    let user = VlessUser::new(user_id()).with_reverse_tag("portal");
    let server_config = VlessServerConfig::new([user]).with_reverse_portal(Arc::clone(&portal));
    let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public_listener.local_addr().unwrap();
    let public_task = TaskGuard::spawn(async move {
        loop {
            let Ok((stream, _)) = public_listener.accept().await else {
                break;
            };
            let connector = Arc::new(DirectConnector::default());
            let config = server_config.clone();
            tokio::spawn(async move {
                let _ = handle_vless(stream, connector, &config).await;
            });
        }
    });

    let dir = config_dir("go-intranet");
    let config_path = dir.join("client.json");
    let dummy_port = free_port();
    let config = format!(
        r#"{{
  "log": {{"loglevel": "warning"}},
  "inbounds": [{{
    "tag": "bridge",
    "listen": "127.0.0.1",
    "port": {dummy_port},
    "protocol": "dokodemo-door",
    "settings": {{"address": "127.0.0.1", "port": 1, "network": "tcp"}}
  }}],
  "outbounds": [
    {{"tag": "freedom", "protocol": "freedom", "settings": {{"firewall": [{{"action": "allow"}}]}}}},
    {{"tag": "reverse", "protocol": "vless", "settings": {{
      "address": "127.0.0.1",
      "port": {},
      "id": "{USER_UUID}",
      "encryption": "none",
      "reverse": {{"tag": "bridge"}}
    }}}}
  ],
  "routing": {{"rules": [{{"inboundTag": ["bridge"], "outboundTag": "freedom"}}]}}
}}"#,
        public_addr.port()
    );
    std::fs::write(&config_path, config).unwrap();
    let mut child = ChildGuard(
        std::process::Command::new(&xray)
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );

    timeout(WAIT, async {
        loop {
            if portal.worker_count() == 1 {
                break;
            }
            child_running(&mut child, "intranet client").await;
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Go intranet worker did not register with Rust public portal");

    let (ingress_addr, _ingress) = start_ingress(Arc::clone(&portal), tcp_dest(echo_addr)).await;
    let payload = vec![0x5au8; 64 * 1024];
    let mut stream = TcpStream::connect(ingress_addr).await.unwrap();
    for chunk in payload.chunks(1024) {
        stream.write_all(chunk).await.unwrap();
        let mut reply = vec![0u8; chunk.len()];
        timeout(WAIT, stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, chunk);
    }
    assert_eq!(portal.stats().accepted_workers, 1);

    // Reverse mux UDP session through the same Go intranet worker: Go
    // freedom handles the UDP target and returns source metadata.
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_echo.local_addr().unwrap();
    let udp_task = TaskGuard::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((size, peer)) = udp_echo.recv_from(&mut buffer).await {
            let _ = udp_echo.send_to(&buffer[..size], peer).await;
        }
    });
    let udp_target = Destination::new(
        Network::Udp,
        Address::from(udp_addr.ip()),
        Port::new(udp_addr.port()),
    )
    .unwrap();
    let udp = timeout(
        WAIT,
        portal.open_udp_session(udp_target.clone(), None, None),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, udp.send_to(&udp_target, b"reverse-udp"))
        .await
        .unwrap()
        .unwrap();
    let (source, payload) = timeout(WAIT, udp.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, udp_target);
    assert_eq!(payload, b"reverse-udp");
    timeout(WAIT, udp.shutdown()).await.unwrap().unwrap();
    drop(udp);
    drop(udp_task);

    drop(child);
    drop(public_task);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rust intranet worker -> Go Xray public reverse endpoint (portal) ->
/// Go user ingress.
#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn rust_intranet_to_go_public_portal_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };

    let (echo_addr, _echo) = start_echo().await;
    let external_port = free_port();
    let reverse_port = free_port();
    let dir = config_dir("go-public");
    let config_path = dir.join("server.json");
    let config = format!(
        r#"{{
  "log": {{"loglevel": "warning"}},
  "inbounds": [
    {{
      "tag": "external",
      "listen": "127.0.0.1",
      "port": {external_port},
      "protocol": "dokodemo-door",
      "settings": {{"address": "127.0.0.1", "port": {}, "network": "tcp"}}
    }},
    {{
      "listen": "127.0.0.1",
      "port": {reverse_port},
      "protocol": "vless",
      "settings": {{"decryption": "none", "clients": [{{"id": "{USER_UUID}", "reverse": {{"tag": "portal"}}}}]}}
    }}
  ],
  "outbounds": [
    {{"protocol": "freedom", "settings": {{"firewall": [{{"action": "block"}}]}}}}
  ],
  "routing": {{"rules": [{{"inboundTag": ["external"], "outboundTag": "portal"}}]}}
}}"#,
        echo_addr.port()
    );
    std::fs::write(&config_path, config).unwrap();
    let mut child = ChildGuard(
        std::process::Command::new(&xray)
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    timeout(WAIT, async {
        loop {
            if TcpStream::connect(("127.0.0.1", reverse_port))
                .await
                .is_ok()
            {
                break;
            }
            child_running(&mut child, "public server").await;
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Go public server did not start listening");

    let client = VlessClientConfig::new(user_id()).with_timeout(Duration::from_secs(5));
    let mut intranet_config = IntranetConfig::new(
        "bridge",
        tcp_dest(SocketAddr::from(([127, 0, 0, 1], reverse_port))),
        client,
    );
    intranet_config.worker_interval = Duration::from_millis(100);
    intranet_config.dispatch_timeout = Some(Duration::from_secs(5));
    let dispatcher = Arc::new(ConnectorDispatcher::new(
        Arc::new(DirectConnector::default()),
        "bridge",
    ));
    let handle = IntranetWorker::from_dyn(
        Arc::new(DirectConnector::default()),
        dispatcher,
        intranet_config,
    )
    .spawn();
    timeout(WAIT, async {
        loop {
            if handle.connect_successes() >= 1 {
                break;
            }
            child_running(&mut child, "public server").await;
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Rust intranet worker did not connect to Go public server");
    sleep(Duration::from_millis(200)).await;

    let external_addr = SocketAddr::from(([127, 0, 0, 1], external_port));
    let payload = vec![0xa5u8; 64 * 1024];
    let mut stream = TcpStream::connect(external_addr).await.unwrap();
    for chunk in payload.chunks(1024) {
        stream.write_all(chunk).await.unwrap();
        let mut reply = vec![0u8; chunk.len()];
        timeout(WAIT, stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, chunk);
    }

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}
