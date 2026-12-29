use std::{
    net::SocketAddr,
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
use xrustcore_mux::{MuxOptions, MuxSessionError, UdpConnector};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    DirectConnector, DirectUdpConnector, ProxyError,
    vless::{
        Uuid,
        client::{VlessClientConfig, connect_vless_mux, connect_vless_mux_with_options},
        server::{VlessServerConfig, VlessUser, handle_vless},
    },
};

const WAIT: Duration = Duration::from_secs(5);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn client_config() -> VlessClientConfig {
    VlessClientConfig::new(user_id()).with_timeout(WAIT)
}

fn server_config() -> VlessServerConfig {
    VlessServerConfig::new(vec![VlessUser::new(user_id())]).with_mux_options(MuxOptions {
        idle_timeout: Some(Duration::from_secs(10)),
        ..MuxOptions::server_default()
    })
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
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
                let mut buf = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        Ok(read) => {
                            if stream.write_all(&buf[..read]).await.is_err() {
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

async fn start_udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((read, source)) = socket.recv_from(&mut buf).await {
            if socket.send_to(&buf[..read], source).await.is_err() {
                break;
            }
        }
    });
    (address, task)
}

async fn start_vless_mux_server(
    config: VlessServerConfig,
) -> (SocketAddr, JoinHandle<Result<(), ProxyError>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        handle_vless(stream, Arc::new(DirectConnector::default()), &config).await
    });
    (address, task)
}

fn assert_mux_server_closed(result: Result<(), ProxyError>) {
    match result {
        Ok(()) => {}
        Err(ProxyError::Mux(MuxSessionError::Io(_))) => {}
        other => panic!("unexpected server result: {other:?}"),
    }
}

#[tokio::test]
async fn vless_mux_xudp_loopback_interleaves_udp_and_tcp() {
    let (tcp_address, tcp_echo) = start_tcp_echo().await;
    let (udp_address, udp_echo) = start_udp_echo().await;
    let udp_connector: Arc<dyn UdpConnector> = Arc::new(DirectUdpConnector::new());
    let config = server_config().with_udp_connector(udp_connector);
    let (proxy_address, server) = start_vless_mux_server(config).await;

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(WAIT, connect_vless_mux(stream, &client_config()))
        .await
        .unwrap()
        .unwrap();

    let udp_target = udp_destination(udp_address);
    let tcp_target = tcp_destination(tcp_address);
    let udp_sock = timeout(WAIT, client.open_udp_session(udp_target.clone()))
        .await
        .unwrap()
        .unwrap();
    let mut tcp_stream = timeout(WAIT, client.open_stream(tcp_target.clone()))
        .await
        .unwrap()
        .unwrap();

    let udp_payloads = [b"hello".to_vec(), vec![0x41; 1400], vec![0x42; 7000]];
    for (index, payload) in udp_payloads.iter().enumerate() {
        timeout(WAIT, udp_sock.send_to(udp_target.clone(), payload))
            .await
            .unwrap()
            .unwrap();
        let (source, reply) = timeout(WAIT, udp_sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(source, udp_target);
        assert_eq!(&reply, payload);
        if index == 0 {
            tcp_stream.write_all(b"tcp-through-mux").await.unwrap();
            tcp_stream.flush().await.unwrap();
            let mut tcp_reply = vec![0u8; b"tcp-through-mux".len()];
            timeout(WAIT, tcp_stream.read_exact(&mut tcp_reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&tcp_reply, b"tcp-through-mux");
        }
    }

    // A second UDP session uses a separate mux stream and gets a real
    // source address in the reply metadata.
    let second = timeout(WAIT, client.open_udp_session(udp_target.clone()))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(second.session_id(), udp_sock.session_id());
    timeout(WAIT, second.send_to(udp_target.clone(), b"second-session"))
        .await
        .unwrap()
        .unwrap();
    let (source, reply) = timeout(WAIT, second.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, udp_target);
    assert_eq!(reply, b"second-session");

    timeout(WAIT, udp_sock.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, second.shutdown()).await.unwrap().unwrap();
    drop(udp_sock);
    drop(second);
    tcp_stream.write_all(b"after-udp").await.unwrap();
    tcp_stream.flush().await.unwrap();
    let mut reply = vec![0u8; b"after-udp".len()];
    timeout(WAIT, tcp_stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"after-udp");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(tcp_stream);
    drop(client);
    assert_mux_server_closed(timeout(WAIT, server).await.unwrap().unwrap());
    tcp_echo.abort();
    udp_echo.abort();
    let _ = tcp_echo.await;
    let _ = udp_echo.await;
}

#[tokio::test]
async fn vless_mux_xudp_hray_no_udp_mux_client_option() {
    let (udp_address, udp_echo) = start_udp_echo().await;
    let config = server_config()
        .with_udp_connector(Arc::new(DirectUdpConnector::new()) as Arc<dyn UdpConnector>);
    let (proxy_address, server) = start_vless_mux_server(config).await;

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let options = MuxOptions {
        hray_no_udp_mux: true,
        ..MuxOptions::client_default()
    };
    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(stream, &client_config(), options),
    )
    .await
    .unwrap()
    .unwrap();
    let target = udp_destination(udp_address);
    let error = client.open_udp_session(target.clone()).await.err().unwrap();
    assert!(matches!(error, MuxSessionError::UdpMuxDisabled));
    assert_eq!(client.active_streams(), 0);

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    assert_mux_server_closed(timeout(WAIT, server).await.unwrap().unwrap());
    udp_echo.abort();
    let _ = udp_echo.await;
}

#[tokio::test]
async fn vless_mux_xudp_server_hray_no_udp_mux_rejects_datagram() {
    let (udp_address, udp_echo) = start_udp_echo().await;
    let mux_options = MuxOptions {
        hray_no_udp_mux: true,
        idle_timeout: Some(Duration::from_secs(10)),
        ..MuxOptions::server_default()
    };
    let config = VlessServerConfig::new(vec![VlessUser::new(user_id())])
        .with_mux_options(mux_options)
        .with_udp_connector(Arc::new(DirectUdpConnector::new()) as Arc<dyn UdpConnector>);
    let (proxy_address, server) = start_vless_mux_server(config).await;

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(WAIT, connect_vless_mux(stream, &client_config()))
        .await
        .unwrap()
        .unwrap();
    let target = udp_destination(udp_address);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, sock.send_to(target.clone(), b"blocked"))
        .await
        .unwrap()
        .unwrap();
    let result = timeout(WAIT, sock.recv_packet()).await.unwrap();
    assert!(matches!(result, Err(MuxSessionError::Io(_))));

    // TCP logical streams remain available on the same carrier.
    let (tcp_address, tcp_echo) = start_tcp_echo().await;
    let mut tcp = timeout(WAIT, client.open_stream(tcp_destination(tcp_address)))
        .await
        .unwrap()
        .unwrap();
    tcp.write_all(b"tcp-ok").await.unwrap();
    tcp.flush().await.unwrap();
    let mut reply = vec![0u8; 6];
    timeout(WAIT, tcp.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"tcp-ok");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(sock);
    drop(tcp);
    drop(client);
    assert_mux_server_closed(timeout(WAIT, server).await.unwrap().unwrap());
    udp_echo.abort();
    tcp_echo.abort();
    let _ = udp_echo.await;
    let _ = tcp_echo.await;
}

#[tokio::test]
async fn vless_mux_xudp_without_connector_rejects_udp_but_serves_tcp() {
    let (udp_address, udp_echo) = start_udp_echo().await;
    let (proxy_address, server) = start_vless_mux_server(server_config()).await;

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(WAIT, connect_vless_mux(stream, &client_config()))
        .await
        .unwrap()
        .unwrap();
    let target = udp_destination(udp_address);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, sock.send_to(target.clone(), b"no-connector"))
        .await
        .unwrap()
        .unwrap();
    let result = timeout(WAIT, sock.recv_packet()).await.unwrap();
    assert!(matches!(result, Err(MuxSessionError::Io(_))));

    let (tcp_address, tcp_echo) = start_tcp_echo().await;
    let mut tcp = timeout(WAIT, client.open_stream(tcp_destination(tcp_address)))
        .await
        .unwrap()
        .unwrap();
    tcp.write_all(b"tcp-ok").await.unwrap();
    tcp.flush().await.unwrap();
    let mut reply = vec![0u8; 6];
    timeout(WAIT, tcp.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"tcp-ok");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(sock);
    drop(tcp);
    drop(client);
    assert_mux_server_closed(timeout(WAIT, server).await.unwrap().unwrap());
    udp_echo.abort();
    tcp_echo.abort();
    let _ = udp_echo.await;
    let _ = tcp_echo.await;
}

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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
    assert!(packet.len() >= 4);
    assert_eq!(&packet[..3], &[0, 0, 0]);
    let (source, payload_start) = match packet[3] {
        1 => {
            let ip = std::net::Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            (SocketAddr::new(ip.into(), port), 10)
        }
        4 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            (
                SocketAddr::new(std::net::Ipv6Addr::from(octets).into(), port),
                22,
            )
        }
        other => panic!("unexpected SOCKS UDP address type {other}"),
    };
    (source, &packet[payload_start..])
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

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn vless_mux_xudp_go_client_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };

    let (echo_address, echo_task) = start_udp_echo().await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    let socks_reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_address = socks_reserved.local_addr().unwrap();
    drop(socks_reserved);

    let seen_mux = Arc::new(AtomicUsize::new(0));
    let server_config = server_config()
        .with_udp_connector(Arc::new(DirectUdpConnector::new()) as Arc<dyn UdpConnector>);
    let server_seen = Arc::clone(&seen_mux);
    let proxy_task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = proxy.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let seen = Arc::clone(&server_seen);
                    let config = server_config.clone();
                    tasks.spawn(async move {
                        let mut peek = [0u8; 64];
                        loop {
                            match stream.peek(&mut peek).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) if n >= 19 => {
                                    if peek[18] == 0x03 {
                                        seen.fetch_add(1, Ordering::SeqCst);
                                    }
                                    break;
                                }
                                Ok(_) => sleep(Duration::from_millis(5)).await,
                            }
                        }
                        let _ = handle_vless(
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

    let dir = std::env::temp_dir().join(format!(
        "xrustcore-vless-mux-xudp-go-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.json");
    let config = format!(
        r#"{{
  "log": {{"loglevel": "warning"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {},
    "protocol": "socks",
    "settings": {{"auth": "noauth", "udp": true}}
  }}],
  "outbounds": [{{
    "protocol": "vless",
    "settings": {{
      "address": "127.0.0.1",
      "port": {},
      "id": "{}",
      "encryption": "none",
      "multiplex": {{
        "maxInnerConns": 4,
        "xudpMaxInnerConns": 4,
        "maxReuseTimes": 16,
        "xudpMaxReuseTimes": 16
      }}
    }},
    "streamSettings": {{"network": "tcp", "security": "none"}}
  }}]
}}"#,
        socks_address.port(),
        proxy_address.port(),
        USER_UUID,
    );
    std::fs::write(&config_path, config).unwrap();
    let child = std::process::Command::new(&xray)
        .arg("run")
        .arg("-c")
        .arg(&config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut child = ChildGuard(child);

    timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(stream) = TcpStream::connect(socks_address).await {
                drop(stream);
                break;
            }
            if let Ok(Some(status)) = child.0.try_wait() {
                panic!("Go Xray exited early: {status}");
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();

    let association = open_socks_udp_association(socks_address).await;
    let payloads = vec![b"go-xudp-one".to_vec(), vec![0x5a; 1200], vec![0x33; 6000]];
    for payload in &payloads {
        timeout(WAIT, socks_udp_echo(&association, echo_address, payload))
            .await
            .unwrap();
    }
    assert!(
        seen_mux.load(Ordering::SeqCst) >= 1,
        "Go client did not use the VLESS Mux command for UDP"
    );

    drop(association);
    drop(child);
    proxy_task.abort();
    let _ = proxy_task.await;
    echo_task.abort();
    let _ = echo_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn direct_udp_connector_reports_udp_source_and_rejects_non_udp() {
    let (udp_address, udp_echo) = start_udp_echo().await;
    let connector = DirectUdpConnector::new();
    let target = udp_destination(udp_address);
    let session = connector.connect_udp(target.clone()).await.unwrap();
    session.send_to(&target, b"direct").await.unwrap();
    let mut buf = [0u8; 64];
    let (read, source) = timeout(WAIT, session.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..read], b"direct");
    assert_eq!(source, target);

    let tcp_target = Destination::new(
        Network::Tcp,
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        Port::new(80),
    )
    .unwrap();
    let error = connector.connect_udp(tcp_target).await.err().unwrap();
    assert!(matches!(
        error,
        MuxSessionError::UnsupportedNetwork(Network::Tcp)
    ));
    udp_echo.abort();
    let _ = udp_echo.await;
}
