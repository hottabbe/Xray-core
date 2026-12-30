//! Ignored Go Xray interop smoke tests for VMess UDP and Mux.
//!
//! Run with:
//! `XRUSTCORE_GO_XRAY=/root/tmp/xray-hray cargo test -p xrustcore-proxy --test vmess_interop -- --ignored --nocapture`

use std::{
    net::SocketAddr,
    process::Child,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_mux::{MuxOptions, UdpConnector};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proxy::{
    DirectConnector, DirectUdpConnector,
    vmess::{
        SecurityType, VmessClientConfig, VmessServerConfig, VmessUser,
        connect_vmess_mux_optimistic, connect_vmess_udp_optimistic,
        connect_vmess_udp_with_early_data, handle_vmess,
    },
};

const WAIT: Duration = Duration::from_secs(10);
const UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";

fn uuid1() -> [u8; 16] {
    *xrustcore_proxy::vmess::Uuid::parse(UUID)
        .unwrap()
        .as_bytes()
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn stop_task(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

async fn start_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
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
    (address, task)
}

async fn start_udp_echo_on(bind: &str) -> Option<(SocketAddr, JoinHandle<()>)> {
    let socket = UdpSocket::bind(bind).await.ok()?;
    let address = socket.local_addr().ok()?;
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
            if socket.send_to(&buffer[..read], source).await.is_err() {
                break;
            }
        }
    });
    Some((address, task))
}

async fn start_udp_echo() -> (SocketAddr, JoinHandle<()>) {
    start_udp_echo_on("127.0.0.1:0").await.unwrap()
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn spawn_go_client(
    xray: &str,
    dir: &std::path::Path,
    socks_port: u16,
    proxy_port: u16,
    security: &str,
    multiplex: bool,
) -> ChildGuard {
    let multiplex_json = if multiplex {
        r#","multiplex": {"maxInnerConns": 4, "xudpMaxInnerConns": 4, "maxReuseTimes": 16, "xudpMaxReuseTimes": 16}"#
    } else {
        ""
    };
    spawn_go_client_with_extra(xray, dir, socks_port, proxy_port, security, multiplex_json).await
}

async fn spawn_go_client_with_extra(
    xray: &str,
    dir: &std::path::Path,
    socks_port: u16,
    proxy_port: u16,
    security: &str,
    multiplex_json: &str,
) -> ChildGuard {
    let config_path = dir.join(format!("go-client-{socks_port}.json"));
    let config = format!(
        r#"{{
  "log": {{"loglevel": "warning"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {socks_port},
    "protocol": "socks",
    "settings": {{"auth": "noauth", "udp": true}}
  }}],
  "outbounds": [{{
    "protocol": "vmess",
    "settings": {{
      "address": "127.0.0.1",
      "port": {proxy_port},
      "id": "{UUID}",
      "security": "{security}"{multiplex_json}
    }},
    "streamSettings": {{"network": "tcp", "security": "none"}}
  }}]
}}"#
    );
    std::fs::write(&config_path, config).unwrap();
    let child = std::process::Command::new(xray)
        .arg("run")
        .arg("-c")
        .arg(&config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut guard = ChildGuard(child);
    timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", socks_port)).await {
                drop(stream);
                break;
            }
            if let Ok(Some(status)) = guard.0.try_wait() {
                panic!("Go Xray client exited early: {status}");
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    guard
}

async fn spawn_go_server(xray: &str, dir: &std::path::Path, port: u16) -> ChildGuard {
    let config_path = dir.join("go-server.json");
    let config = format!(
        r#"{{
  "log": {{"loglevel": "warning"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vmess",
    "settings": {{"clients": [{{"id": "{UUID}"}}]}},
    "streamSettings": {{"network": "tcp", "security": "none"}}
  }}],
  "outbounds": [{{
    "protocol": "freedom",
    "settings": {{"firewall": [{{"action": "allow"}}]}}
  }}]
}}"#
    );
    std::fs::write(&config_path, config).unwrap();
    let child = std::process::Command::new(xray)
        .arg("run")
        .arg("-c")
        .arg(&config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut guard = ChildGuard(child);
    timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                drop(stream);
                break;
            }
            if let Ok(Some(status)) = guard.0.try_wait() {
                panic!("Go Xray server exited early: {status}");
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(100)).await;
    guard
}

fn reserve_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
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

fn encode_socks_udp(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("interop target must be IPv4");
    };
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&target.ip().octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn decode_socks_udp(packet: &[u8]) -> (SocketAddr, &[u8]) {
    assert!(packet.len() >= 10);
    assert_eq!(&packet[..4], &[0, 0, 0, 1]);
    let ip = std::net::Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
    let port = u16::from_be_bytes([packet[8], packet[9]]);
    (SocketAddr::new(ip.into(), port), &packet[10..])
}

struct SocksUdpAssociation {
    _control: TcpStream,
    udp: UdpSocket,
    relay: SocketAddr,
}

async fn open_socks_udp_association(socks: SocketAddr) -> SocksUdpAssociation {
    let mut control = TcpStream::connect(socks).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let mut ip = std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    if ip.is_unspecified() {
        ip = std::net::Ipv4Addr::LOCALHOST;
    }
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    SocksUdpAssociation {
        _control: control,
        udp,
        relay: SocketAddr::new(ip.into(), port),
    }
}

async fn socks_udp_echo(association: &SocksUdpAssociation, target: SocketAddr, payload: &[u8]) {
    association
        .udp
        .send_to(&encode_socks_udp(target, payload), association.relay)
        .await
        .unwrap();
    let mut buf = vec![0u8; 65535];
    let (read, _) = timeout(WAIT, association.udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (source, reply) = decode_socks_udp(&buf[..read]);
    assert_eq!(source, target);
    assert_eq!(reply, payload);
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn vmess_go_client_mux_and_udp_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };
    let dir = temp_dir("xrustcore-vmess-go-client");

    let (tcp_target, tcp_echo) = start_tcp_echo().await;
    let (udp_target, udp_echo) = start_udp_echo().await;

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let proxy_accepts = Arc::clone(&accepts);
    let server_config = VmessServerConfig::new(vec![VmessUser::new(uuid1())])
        .with_handshake_timeout(WAIT)
        .with_relay_timeout(Duration::from_secs(30))
        .with_mux_options(MuxOptions {
            idle_timeout: Some(Duration::from_secs(10)),
            ..MuxOptions::server_default()
        })
        .with_udp_connector(Arc::new(DirectUdpConnector::new()) as Arc<dyn UdpConnector>);
    let proxy_task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = proxy.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    proxy_accepts.fetch_add(1, Ordering::SeqCst);
                    let config = server_config.clone();
                    tasks.spawn(async move {
                        let _ = handle_vmess(
                            stream,
                            Arc::new(DirectConnector::default()),
                            &config,
                        )
                        .await;
                    });
                }
            }
        }
    });

    // Multiplex-enabled Go client: native TCP mux and XUDP through mux.
    let socks_mux_port = reserve_port();
    let socks_mux = SocketAddr::from(([127, 0, 0, 1], socks_mux_port));
    let _child_mux = spawn_go_client(
        &xray,
        &dir,
        socks_mux_port,
        proxy_address.port(),
        "aes-128-gcm",
        true,
    )
    .await;

    let first = tokio::spawn(socks5_tcp_echo(socks_mux, tcp_target, b"go-vmess-mux-one"));
    let second = tokio::spawn(socks5_tcp_echo(socks_mux, tcp_target, b"go-vmess-mux-two"));
    timeout(WAIT, first).await.unwrap().unwrap();
    timeout(WAIT, second).await.unwrap().unwrap();
    socks5_tcp_echo(socks_mux, tcp_target, b"go-vmess-mux-three").await;

    let association = open_socks_udp_association(socks_mux).await;
    let xudp_payloads = [b"go-xudp-one".to_vec(), vec![0x5a; 1200], vec![0x33; 6000]];
    for payload in &xudp_payloads {
        timeout(WAIT, socks_udp_echo(&association, udp_target, payload))
            .await
            .unwrap();
    }
    drop(association);
    assert!(
        accepts.load(Ordering::SeqCst) >= 1,
        "Go client did not connect to the Rust VMess server"
    );
    socks5_tcp_echo(socks_mux, tcp_target, b"go-vmess-tcp-mux").await;
    drop(_child_mux);

    // Non-multiplexed Go client: UDP target port 53 uses VMess UDP (0x02).
    if let Some((port53_target, port53_echo)) = start_udp_echo_on("127.0.0.2:53").await {
        let socks_udp_port = reserve_port();
        let socks_udp = SocketAddr::from(([127, 0, 0, 1], socks_udp_port));
        let _child_udp = spawn_go_client(
            &xray,
            &dir,
            socks_udp_port,
            proxy_address.port(),
            "chacha20-poly1305",
            false,
        )
        .await;
        let association = open_socks_udp_association(socks_udp).await;
        let udp_command_payloads = [b"udp-command".to_vec(), vec![0x44; 1400]];
        for payload in &udp_command_payloads {
            timeout(WAIT, socks_udp_echo(&association, port53_target, payload))
                .await
                .unwrap();
        }
        drop(association);
        socks5_tcp_echo(socks_udp, tcp_target, b"go-vmess-tcp").await;
        drop(_child_udp);
        stop_task(port53_echo).await;
    } else {
        eprintln!("skipping Go VMess UDP command subcase: 127.0.0.2:53 unavailable");
    }

    proxy_task.abort();
    let _ = proxy_task.await;
    stop_task(tcp_echo).await;
    stop_task(udp_echo).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn vmess_rust_client_go_server_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };
    let dir = temp_dir("xrustcore-vmess-go-server");
    let (tcp_target, tcp_echo) = start_tcp_echo().await;
    let (udp_target, udp_echo) = start_udp_echo().await;

    let go_port = reserve_port();
    let _child = spawn_go_server(&xray, &dir, go_port).await;
    let go_address = SocketAddr::from(([127, 0, 0, 1], go_port));

    // VMess UDP (0x02) with early packet in the same write as the header.
    let config = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::Aes128Gcm)
        .with_timeout(WAIT);
    let stream = TcpStream::connect(go_address).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vmess_udp_with_early_data(
            stream,
            &config,
            udp_destination(udp_target),
            b"go-server-udp-early",
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"go-server-udp-early");
    timeout(WAIT, client.send_packet(&vec![0x42; 1200]))
        .await
        .unwrap()
        .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply, vec![0x42; 1200]);
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();

    // Optimistic UDP with ChaCha20-Poly1305.
    let config = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::ChaCha20Poly1305)
        .with_timeout(WAIT);
    let stream = TcpStream::connect(go_address).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vmess_udp_optimistic(stream, &config, udp_destination(udp_target)),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, client.send_packet(b"go-server-udp-optimistic"))
        .await
        .unwrap()
        .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"go-server-udp-optimistic");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();

    // Optimistic Mux: TCP logical streams and XUDP datagram sessions.
    let config = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::Aes128Gcm)
        .with_timeout(WAIT);
    let stream = TcpStream::connect(go_address).await.unwrap();
    let client = timeout(
        WAIT,
        connect_vmess_mux_optimistic(stream, &config, MuxOptions::client_default()),
    )
    .await
    .unwrap()
    .unwrap();
    let mut first = timeout(
        WAIT,
        client.open_stream(
            Destination::new(
                Network::Tcp,
                tcp_target.ip().into(),
                Port::new(tcp_target.port()),
            )
            .unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let mut second = timeout(
        WAIT,
        client.open_stream(
            Destination::new(
                Network::Tcp,
                tcp_target.ip().into(),
                Port::new(tcp_target.port()),
            )
            .unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    first.write_all(b"go-server-mux-one").await.unwrap();
    first.flush().await.unwrap();
    second.write_all(b"go-server-mux-two").await.unwrap();
    second.flush().await.unwrap();
    let mut reply = vec![0u8; b"go-server-mux-one".len()];
    timeout(WAIT, first.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"go-server-mux-one");
    reply.resize(b"go-server-mux-two".len(), 0);
    timeout(WAIT, second.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"go-server-mux-two");

    let udp_target_dest = udp_destination(udp_target);
    let udp_sock = timeout(WAIT, client.open_udp_session(udp_target_dest.clone()))
        .await
        .unwrap()
        .unwrap();
    for payload in [
        b"go-server-xudp".as_slice(),
        &vec![0x55; 1200],
        &vec![0x66; 6000],
    ] {
        timeout(WAIT, udp_sock.send_to(udp_target_dest.clone(), payload))
            .await
            .unwrap()
            .unwrap();
        let (source, reply) = timeout(WAIT, udp_sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(source, udp_target_dest);
        assert_eq!(&reply, payload);
    }
    drop(udp_sock);
    drop(first);
    drop(second);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);

    drop(_child);
    stop_task(tcp_echo).await;
    stop_task(udp_echo).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn vmess_rust_client_go_server_xudp_globalid_mailbox_single_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };
    let dir = temp_dir("xrustcore-vmess-go-mailbox");

    let echo_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo_socket.local_addr().unwrap();
    let (seen_tx, mut seen_rx) = tokio::sync::mpsc::channel::<SocketAddr>(4);
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let echo_task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        let (read, first_source) = echo_socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..read], b"pending");
        seen_tx.send(first_source).await.unwrap();
        release_rx.await.unwrap();
        // Reply while the Go XUDP carrier is detached: the server mailbox must
        // retain this datagram until the client rebinds the association.
        echo_socket
            .send_to(b"buffered-reply", first_source)
            .await
            .unwrap();
        let (read, second_source) = echo_socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..read], b"probe");
        seen_tx.send(second_source).await.unwrap();
        echo_socket
            .send_to(&buffer[..read], second_source)
            .await
            .unwrap();
    });

    let go_port = reserve_port();
    let _child = spawn_go_server(&xray, &dir, go_port).await;
    let go_address = SocketAddr::from(([127, 0, 0, 1], go_port));
    let config = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::Aes128Gcm)
        .with_timeout(WAIT);
    let target = udp_destination(echo_address);
    let global_id = [0x5a; 8];
    let options = MuxOptions {
        max_streams: 1,
        idle_timeout: Some(Duration::from_secs(30)),
        ..MuxOptions::client_default()
    };

    let first_carrier = timeout(
        WAIT,
        connect_vmess_mux_optimistic(
            TcpStream::connect(go_address).await.unwrap(),
            &config,
            options.clone(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let first = timeout(
        WAIT,
        first_carrier.open_single_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(first.session_id(), 0, "Go singleXUDP encodes mux ID 0");
    timeout(WAIT, first.send_to(target.clone(), b"pending"))
        .await
        .unwrap()
        .unwrap();
    let first_source = timeout(WAIT, seen_rx.recv()).await.unwrap().unwrap();
    timeout(WAIT, first_carrier.shutdown()).await.unwrap();
    drop(first);
    drop(first_carrier);

    // Let the Go server observe carrier EOF, then reply while unbound.
    sleep(Duration::from_millis(150)).await;
    release_tx.send(()).unwrap();
    sleep(Duration::from_millis(250)).await;

    let second_carrier = timeout(
        WAIT,
        connect_vmess_mux_optimistic(
            TcpStream::connect(go_address).await.unwrap(),
            &config,
            options,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let second = timeout(
        WAIT,
        second_carrier.open_single_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(second.session_id(), 0);
    timeout(WAIT, second.send_to(target.clone(), b"probe"))
        .await
        .unwrap()
        .unwrap();
    let second_source = timeout(WAIT, seen_rx.recv()).await.unwrap().unwrap();
    assert_eq!(
        first_source, second_source,
        "Go XUDPManager must preserve the UDP socket across carriers with the same GlobalID"
    );
    let (source, payload) = timeout(WAIT, second.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, target);
    assert_eq!(payload, b"buffered-reply");
    let (source, payload) = timeout(WAIT, second.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, target);
    assert_eq!(payload, b"probe");

    timeout(WAIT, second.shutdown()).await.unwrap().unwrap();
    drop(second);
    timeout(WAIT, second_carrier.shutdown()).await.unwrap();
    drop(second_carrier);
    timeout(WAIT, echo_task).await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn vmess_go_client_single_xudp_hray_no_udp_mux_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };
    let dir = temp_dir("xrustcore-vmess-go-single-xudp");
    let (tcp_target, tcp_echo) = start_tcp_echo().await;
    let (udp_a, echo_a) = start_udp_echo().await;
    let (udp_b, echo_b) = start_udp_echo().await;

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let proxy_accepts = Arc::clone(&accepts);
    let manager = Arc::new(xrustcore_mux::XudpManager::from_options(
        &MuxOptions::server_default(),
    ));
    let server_config = VmessServerConfig::new(vec![VmessUser::new(uuid1())])
        .with_handshake_timeout(WAIT)
        .with_relay_timeout(Duration::from_secs(30))
        .with_mux_options(MuxOptions {
            idle_timeout: Some(Duration::from_secs(10)),
            ..MuxOptions::server_default()
        })
        .with_xudp_manager(Arc::clone(&manager))
        .with_udp_connector(Arc::new(DirectUdpConnector::new()) as Arc<dyn UdpConnector>);
    let proxy_task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = proxy.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    proxy_accepts.fetch_add(1, Ordering::SeqCst);
                    let config = server_config.clone();
                    tasks.spawn(async move {
                        let _ = handle_vmess(
                            stream,
                            Arc::new(DirectConnector::default()),
                            &config,
                        )
                        .await;
                    });
                }
            }
        }
    });

    let socks_port = reserve_port();
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    // Hray skips the mux pool for UDP, so VMess uses standalone 0x02 on ports
    // 53/443 and singleXUDP (mux ID 0 + source GlobalID) everywhere else.
    let _child = spawn_go_client_with_extra(
        &xray,
        &dir,
        socks_port,
        proxy_address.port(),
        "chacha20-poly1305",
        r#","multiplex": {"maxInnerConns": 4, "hrayNoUdpMux": true}"#,
    )
    .await;
    let association = open_socks_udp_association(socks).await;
    for (target, payload) in [
        (udp_a, b"single-a".as_slice()),
        (udp_b, &vec![0x77; 1400]),
        (udp_a, &vec![0x88; 6000]),
    ] {
        timeout(WAIT, socks_udp_echo(&association, target, payload))
            .await
            .unwrap();
    }
    drop(association);
    socks5_tcp_echo(socks, tcp_target, b"tcp-after-single-xudp").await;
    assert!(accepts.load(Ordering::SeqCst) >= 2);
    manager.close();
    drop(_child);
    proxy_task.abort();
    let _ = proxy_task.await;
    stop_task(tcp_echo).await;
    stop_task(echo_a).await;
    stop_task(echo_b).await;
    let _ = std::fs::remove_dir_all(&dir);
}
