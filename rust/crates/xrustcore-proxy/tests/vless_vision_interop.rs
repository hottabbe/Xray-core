//! Ignored Go Xray interop smoke tests for XTLS Vision over outer TLS.
//!
//! Run with:
//! `XRUSTCORE_GO_XRAY=/root/tmp/xray-hray cargo test -p xrustcore-proxy --test vless_vision_interop -- --ignored --nocapture`
//!
//! The payloads are non-TLS so Vision stays in padding/End mode on both
//! sides; this matches the buffered Rust Vision implementation while Go's
//! `UnwrapRawConn` splice/outer-TLS peeling on TLS 1.3 `Direct` remains
//! deferred.

use std::{net::SocketAddr, path::PathBuf, process::Child, sync::Arc, time::Duration};

use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proxy::{
    DirectConnector,
    vless::{
        Uuid, VlessClientConfig, VlessServerConfig, VlessUser, XRV_FLOW, connect_vless_with_flow,
        handle_vless,
    },
};

const WAIT: Duration = Duration::from_secs(15);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";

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

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn reserve_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn config_dir(suffix: &str) -> PathBuf {
    let base = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
    let dir = std::path::Path::new(&base).join(format!(
        "xrustcore-vless-vision-{}-{suffix}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pem_lines(pem: &str) -> Vec<String> {
    pem.lines().map(ToOwned::to_owned).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn spawn_go(xray: &str, config_path: &PathBuf) -> ChildGuard {
    let child = std::process::Command::new(xray)
        .arg("run")
        .arg("-c")
        .arg(config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    ChildGuard(child)
}

async fn wait_port(address: SocketAddr, child: &mut ChildGuard, what: &str) {
    timeout(WAIT, async {
        loop {
            if let Ok(stream) = TcpStream::connect(address).await {
                drop(stream);
                break;
            }
            if let Ok(Some(status)) = child.0.try_wait() {
                panic!("Go Xray {what} exited early: {status}");
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(100)).await;
}

#[allow(deprecated)]
fn rustls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[allow(deprecated)]
fn server_tls_config(cert: &CertifiedKey<KeyPair>) -> rustls::ServerConfig {
    rustls::ServerConfig::builder_with_provider(rustls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )
        .unwrap()
}

#[allow(deprecated)]
fn client_tls_config(cert: &CertifiedKey<KeyPair>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    rustls::ClientConfig::builder_with_provider(rustls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn spawn_server_first_echo(listener: TcpListener) -> JoinHandle<Vec<Vec<u8>>> {
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"BANNER").await.unwrap();
        stream.flush().await.unwrap();
        let mut replies = Vec::new();
        let mut buffer = vec![0u8; 8192];
        loop {
            let read = match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            let payload = buffer[..read].to_vec();
            if stream.write_all(&payload).await.is_err() {
                break;
            }
            let _ = stream.flush().await;
            replies.push(payload);
        }
        replies
    })
}

fn spawn_echo(listener: TcpListener, sessions: usize) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut workers = Vec::new();
        for _ in 0..sessions {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            workers.push(tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }));
        }
        for worker in workers {
            let _ = worker.await;
        }
    })
}

async fn socks5_tcp_echo(socks: SocketAddr, target: SocketAddr, payload: &[u8]) {
    let mut stream = TcpStream::connect(socks).await.unwrap();
    timeout(WAIT, stream.write_all(&[5, 1, 0]))
        .await
        .unwrap()
        .unwrap();
    let mut method = [0u8; 2];
    timeout(WAIT, stream.read_exact(&mut method))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(method, [5, 0]);
    let SocketAddr::V4(target_v4) = target else {
        panic!("interop target must be IPv4");
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target_v4.ip().octets());
    request.extend_from_slice(&target_v4.port().to_be_bytes());
    timeout(WAIT, stream.write_all(&request))
        .await
        .unwrap()
        .unwrap();
    let mut reply = [0u8; 10];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..2], &[5, 0]);
    timeout(WAIT, stream.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(WAIT, stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    let _ = stream.shutdown().await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn vless_vision_rust_client_go_server_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };
    let dir = config_dir("go-server");
    let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let target_task = spawn_server_first_echo(target);

    let go_port = reserve_port();
    let go_addr = SocketAddr::from(([127, 0, 0, 1], go_port));
    let config = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": go_port,
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "clients": [{"id": USER_UUID, "flow": XRV_FLOW}]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "certificates": [{
                        "certificate": pem_lines(&cert.cert.pem()),
                        "key": pem_lines(&cert.signing_key.serialize_pem())
                    }]
                }
            }
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]}
        }]
    });
    let config_path = dir.join("go-server.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let mut child = spawn_go(&xray, &config_path);
    wait_port(go_addr, &mut child, "server").await;

    let tcp = TcpStream::connect(go_addr).await.unwrap();
    let connector = TlsConnector::from(Arc::new(client_tls_config(&cert)));
    let tls = timeout(
        WAIT,
        connector.connect(ServerName::try_from("localhost").unwrap(), tcp),
    )
    .await
    .unwrap()
    .unwrap();
    let client_config = VlessClientConfig::new(user_id())
        .with_flow(XRV_FLOW)
        .with_timeout(WAIT);
    let mut client = timeout(
        WAIT,
        connect_vless_with_flow(tls, &client_config, tcp_destination(target_addr)),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(client.is_vision());

    let mut banner = [0u8; 6];
    timeout(WAIT, client.read_exact(&mut banner))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&banner, b"BANNER");

    // Cross the 8-packet Vision padding budget so End and raw bytes are
    // exercised in both directions, then send a larger message.
    let payloads: Vec<Vec<u8>> = vec![
        b"one".to_vec(),
        b"two".to_vec(),
        b"three".to_vec(),
        b"four".to_vec(),
        b"five".to_vec(),
        b"six".to_vec(),
        b"seven".to_vec(),
        vec![0x5a; 20_000],
    ];
    for payload in &payloads {
        timeout(WAIT, client.write_all(payload))
            .await
            .unwrap()
            .unwrap();
        timeout(WAIT, client.flush()).await.unwrap().unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(WAIT, client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, payload);
    }
    let _ = timeout(WAIT, client.shutdown()).await;
    drop(client);
    let _ = timeout(WAIT, target_task).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn vless_vision_rust_server_go_client_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };
    let dir = config_dir("go-client");
    let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo(target, 2);

    let rust_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rust_addr = rust_listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_tls_config(&cert)));
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_counter = Arc::clone(&accepts);
    let config = VlessServerConfig::new([VlessUser::new(user_id()).with_flow(XRV_FLOW)]);
    let server_task = TaskGuard::spawn(async move {
        loop {
            let Ok((stream, _)) = rust_listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let config = config.clone();
            let counter = Arc::clone(&accept_counter);
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = handle_vless(stream, Arc::new(DirectConnector::default()), &config).await;
            });
        }
    });

    let socks_port = reserve_port();
    let socks_addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let pinned = sha256_hex(cert.cert.der());
    let go_config = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": "127.0.0.1",
                "port": rust_addr.port(),
                "id": USER_UUID,
                "encryption": "none",
                "flow": XRV_FLOW
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "localhost",
                    "disableSystemRoot": true,
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "pinnedPeerCertSha256": pinned
                }
            }
        }]
    });
    let config_path = dir.join("go-client.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&go_config).unwrap()).unwrap();
    let mut child = spawn_go(&xray, &config_path);
    wait_port(socks_addr, &mut child, "client").await;

    socks5_tcp_echo(socks_addr, target_addr, b"go-client-vision-one").await;
    socks5_tcp_echo(socks_addr, target_addr, &vec![0x41; 30_000]).await;
    assert!(
        accepts.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "Go client did not reach the Rust Vision server"
    );
    drop(child);
    let _ = timeout(WAIT, echo).await;
    let _ = server_task;
    let _ = std::fs::remove_dir_all(&dir);
}
