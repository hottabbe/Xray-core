mod vectors;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    net::UdpSocket,
    task::JoinHandle,
    time::{sleep, timeout},
};
use vectors::{LEGACY_AES_128_GCM_MASTERKEY, LEGACY_AES_128_GCM_UDP};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    ProxyError,
    shadowsocks::{
        LegacyMethod, ShadowsocksClientConfig, ShadowsocksError, ShadowsocksServerConfig,
        ShadowsocksUdpClient, ShadowsocksUser, connect_shadowsocks_udp,
        connect_shadowsocks_udp_with_config, connect_shadowsocks_udp_with_socket,
        decode_shadowsocks_udp_request, derive_key_for_method, encode_shadowsocks_udp_response,
        encode_udp_packet, serve_shadowsocks_udp,
    },
    udp::{DirectUdpConnector, UdpConnector, UdpSession},
};

const WAIT: Duration = Duration::from_secs(5);
const NEGATIVE_WAIT: Duration = Duration::from_millis(150);
const PASSWORD: &str = "password";

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn udp_dest(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn tcp_dest(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn single_config(method: LegacyMethod, password: &str) -> ShadowsocksServerConfig {
    ShadowsocksServerConfig::new(vec![ShadowsocksUser::new(method, password)])
}

async fn udp_echo_on(socket: UdpSocket) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 10200];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            if socket.send_to(&buffer[..size], peer).await.is_err() {
                break;
            }
        }
    })
}

async fn udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    (address, udp_echo_on(socket).await)
}

fn spawn_server<C>(
    socket: UdpSocket,
    connector: Arc<C>,
    config: ShadowsocksServerConfig,
) -> (SocketAddr, JoinHandle<Result<(), ProxyError>>)
where
    C: UdpConnector + ?Sized + 'static,
{
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(serve_shadowsocks_udp(socket, connector, Arc::new(config)));
    (address, task)
}

async fn spawn_direct_server(
    config: ShadowsocksServerConfig,
) -> (SocketAddr, JoinHandle<Result<(), ProxyError>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let connector: Arc<dyn UdpConnector> = Arc::new(DirectUdpConnector::new());
    spawn_server(socket, connector, config)
}

async fn connect_client(
    method: LegacyMethod,
    password: &str,
    server: SocketAddr,
) -> ShadowsocksUdpClient {
    connect_shadowsocks_udp(method, password, udp_dest(server))
        .await
        .unwrap()
}

#[tokio::test]
async fn all_methods_echo_and_boundaries() {
    for method in LegacyMethod::ALL {
        let (echo_address, echo_task) = udp_echo().await;
        let target = udp_dest(echo_address);
        let (server_address, server_task) =
            spawn_direct_server(single_config(method, PASSWORD)).await;
        let client = connect_client(method, PASSWORD, server_address).await;

        for payload in [
            b"".as_slice(),
            b"hello legacy udp",
            &[0xA5; 1200],
            &[0x5A; 8000],
        ] {
            client.send_packet(&target, payload).await.unwrap();
            let mut buffer = vec![0u8; 9000];
            let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buffer[..size], payload, "method {}", method.name());
            assert_eq!(source, target);
        }

        // IPv4 destination overhead: salt + tag + 7-byte SOCKS address.
        let max_payload = 8192 - method.iv_len() - 16 - 7;
        let payload = vec![0x3C; max_payload];
        client.send_packet(&target, &payload).await.unwrap();
        let mut buffer = vec![0u8; 9000];
        let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(size, max_payload);
        assert_eq!(&buffer[..size], payload);
        assert_eq!(source, target);
        assert!(matches!(
            client.send_packet(&target, &[0u8; 8192]).await,
            Err(ProxyError::Shadowsocks(
                ShadowsocksError::PacketTooLarge { .. }
            ))
        ));

        server_task.abort();
        echo_task.abort();
    }
}

#[tokio::test]
async fn client_helpers_and_config_api() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let method = LegacyMethod::Aes128Gcm;

    let (server_address, server_task) = spawn_direct_server(single_config(method, PASSWORD)).await;

    // Provided connected socket helper.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server_address).await.unwrap();
    let client = connect_shadowsocks_udp_with_socket(socket, method, PASSWORD);
    assert_eq!(client.config().method(), method);
    assert!(client.local_addr().is_ok());
    client.send_to(&target, b"provided").await.unwrap();
    let mut buffer = [0u8; 64];
    let (size, source) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"provided");
    assert_eq!(source, target);
    client.send_packet(&target, b"vec").await.unwrap();
    let (payload, source) = timeout(WAIT, client.recv_packet_vec())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"vec");
    assert_eq!(source, target);

    // Config-based dial uses config.server.
    let config = ShadowsocksClientConfig::from_password(method, PASSWORD)
        .with_server(udp_dest(server_address));
    let client = connect_shadowsocks_udp_with_config(&config).await.unwrap();
    client.send_packet(&target, b"config").await.unwrap();
    let mut buffer = [0u8; 64];
    let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"config");
    assert_eq!(source, target);

    // Client rejects non-UDP destination before sending.
    assert!(matches!(
        client.send_packet(&tcp_dest(echo_address), b"no").await,
        Err(ProxyError::Unsupported(_))
    ));

    server_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn multi_user_all_methods_and_unknown_users() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let users = vec![
        ShadowsocksUser::new(LegacyMethod::Aes128Gcm, "pw-aes128").with_email("u1"),
        ShadowsocksUser::new(LegacyMethod::Aes256Gcm, "pw-aes256").with_email("u2"),
        ShadowsocksUser::new(LegacyMethod::ChaCha20Poly1305, "pw-chacha").with_email("u3"),
        ShadowsocksUser::new(LegacyMethod::XChaCha20Poly1305, "pw-xchacha").with_email("u4"),
    ];
    let (server_address, server_task) =
        spawn_direct_server(ShadowsocksServerConfig::new(users)).await;

    for (method, password) in [
        (LegacyMethod::Aes128Gcm, "pw-aes128"),
        (LegacyMethod::Aes256Gcm, "pw-aes256"),
        (LegacyMethod::ChaCha20Poly1305, "pw-chacha"),
        (LegacyMethod::XChaCha20Poly1305, "pw-xchacha"),
    ] {
        let client = connect_client(method, password, server_address).await;
        client
            .send_packet(&target, method.name().as_bytes())
            .await
            .unwrap();
        let mut buffer = [0u8; 128];
        let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], method.name().as_bytes());
        assert_eq!(source, target);
    }

    // Wrong password and wrong method are silently dropped by the server.
    for (method, password) in [
        (LegacyMethod::Aes128Gcm, "wrong"),
        (LegacyMethod::ChaCha20Poly1305, "pw-none"),
    ] {
        let client = connect_client(method, password, server_address).await;
        client.send_packet(&target, b"denied").await.unwrap();
        let mut buffer = [0u8; 64];
        assert!(
            timeout(NEGATIVE_WAIT, client.recv_packet(&mut buffer))
                .await
                .is_err()
        );
    }

    // Valid traffic still works after rejected packets.
    let client = connect_client(LegacyMethod::Aes256Gcm, "pw-aes256", server_address).await;
    client.send_packet(&target, b"still-alive").await.unwrap();
    let mut buffer = [0u8; 64];
    let (size, _) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"still-alive");

    server_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn malformed_packets_are_dropped_without_panicking() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let method = LegacyMethod::Aes128Gcm;
    let (server_address, server_task) = spawn_direct_server(single_config(method, PASSWORD)).await;

    let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = derive_key_for_method(PASSWORD.as_bytes(), method);
    let mut valid = Vec::new();
    encode_udp_packet(method, &key, &[0x11; 16], &target, b"valid", &mut valid).unwrap();

    let garbage: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![0xAB; 15],
        vec![0xCD; 32],
        vec![0xEF; 200],
        valid[..valid.len() - 1].to_vec(),
        valid[..12].to_vec(),
        {
            let mut tampered = valid.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x80;
            tampered
        },
        {
            let mut wrong_method = Vec::new();
            encode_udp_packet(
                LegacyMethod::Aes256Gcm,
                &derive_key_for_method(PASSWORD.as_bytes(), LegacyMethod::Aes256Gcm),
                &[0x22; 32],
                &target,
                b"wrong",
                &mut wrong_method,
            )
            .unwrap();
            wrong_method
        },
        vec![0u8; 9000],
    ];
    for packet in &garbage {
        let _ = raw.send_to(packet, server_address).await;
    }
    // The helper itself reports authentication/limit errors instead of panicking.
    assert_eq!(
        decode_shadowsocks_udp_request(&[ShadowsocksUser::new(method, PASSWORD)], &garbage[3]),
        Err(ShadowsocksError::Authentication)
    );
    assert!(matches!(
        decode_shadowsocks_udp_request(&[ShadowsocksUser::new(method, PASSWORD)], &vec![0u8; 8193]),
        Err(ShadowsocksError::PacketTooLarge { .. })
    ));
    assert_eq!(
        decode_shadowsocks_udp_request(&[], &valid),
        Err(ShadowsocksError::Authentication)
    );

    let sample =
        decode_shadowsocks_udp_request(&[ShadowsocksUser::new(method, PASSWORD)], &valid).unwrap();
    assert_eq!(sample.0, 0);
    assert_eq!(sample.1.payload, b"valid");

    let encoded = encode_shadowsocks_udp_response(
        &ShadowsocksUser::new(method, PASSWORD),
        &target,
        b"response",
    )
    .unwrap();
    let decoded = xrustcore_proxy::shadowsocks::decode_udp_packet(method, &key, &encoded).unwrap();
    assert_eq!(decoded.payload, b"response");
    assert!(
        encode_shadowsocks_udp_response(
            &ShadowsocksUser::new(method, PASSWORD),
            &target,
            &vec![0u8; 8192]
        )
        .is_err()
    );

    // Server is still healthy after garbage.
    let client = connect_client(method, PASSWORD, server_address).await;
    client.send_packet(&target, b"after-garbage").await.unwrap();
    let mut buffer = [0u8; 64];
    let (size, _) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"after-garbage");

    server_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn empty_server_config_rejects_start() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let connector: Arc<dyn UdpConnector> = Arc::new(DirectUdpConnector::new());
    let result = serve_shadowsocks_udp(
        socket,
        connector,
        Arc::new(ShadowsocksServerConfig::default()),
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Authentication)));
}

#[tokio::test]
async fn multiple_clients_and_targets() {
    let (echo_a, echo_task_a) = udp_echo().await;
    let (echo_b, echo_task_b) = udp_echo().await;
    let target_a = udp_dest(echo_a);
    let target_b = udp_dest(echo_b);
    let config = ShadowsocksServerConfig::new(vec![
        ShadowsocksUser::new(LegacyMethod::Aes128Gcm, "pw-one"),
        ShadowsocksUser::new(LegacyMethod::Aes256Gcm, "pw-two"),
    ]);
    let (server_address, server_task) = spawn_direct_server(config).await;

    let mut clients = Vec::new();
    for (method, password) in [
        (LegacyMethod::Aes128Gcm, "pw-one"),
        (LegacyMethod::Aes128Gcm, "pw-one"),
        (LegacyMethod::Aes256Gcm, "pw-two"),
    ] {
        let client = connect_client(method, password, server_address).await;
        let target_a = target_a.clone();
        let target_b = target_b.clone();
        let task = tokio::spawn(async move {
            for index in 0..4u8 {
                let target = if index % 2 == 0 { &target_a } else { &target_b };
                let payload = format!("client-{}", index).into_bytes();
                client.send_packet(target, &payload).await.unwrap();
                let mut buffer = [0u8; 128];
                let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buffer[..size], payload);
                assert_eq!(&source, target);
            }
        });
        clients.push(task);
    }
    for task in clients {
        task.await.unwrap();
    }

    server_task.abort();
    echo_task_a.abort();
    echo_task_b.abort();
}

#[tokio::test]
async fn domain_and_ipv6_targets() {
    let (echo_v4_addr, echo_v4_task) = udp_echo().await;
    // Bind an IPv6 echo on the same port so `localhost` resolves to a
    // listening family regardless of resolver order.
    let echo_v6_task = match UdpSocket::bind(("::1", echo_v4_addr.port())).await {
        Ok(socket) => Some(udp_echo_on(socket).await),
        Err(_) => None,
    };
    let method = LegacyMethod::Aes128Gcm;
    let (server_address, server_task) = spawn_direct_server(single_config(method, PASSWORD)).await;
    let client = connect_client(method, PASSWORD, server_address).await;

    let domain_target = Destination::new(
        Network::Udp,
        Address::Domain("localhost".to_owned()),
        Port::new(echo_v4_addr.port()),
    )
    .unwrap();
    client.send_packet(&domain_target, b"domain").await.unwrap();
    let mut buffer = [0u8; 64];
    let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"domain");
    assert_eq!(source.port.get(), echo_v4_addr.port());

    if let Ok(v6_socket) = UdpSocket::bind("[::1]:0").await {
        let v6_echo_addr = v6_socket.local_addr().unwrap();
        let v6_echo_task = udp_echo_on(v6_socket).await;
        let target = udp_dest(v6_echo_addr);
        client.send_packet(&target, b"ipv6").await.unwrap();
        let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], b"ipv6");
        assert_eq!(source, target);
        v6_echo_task.abort();
    }

    server_task.abort();
    echo_v4_task.abort();
    if let Some(task) = echo_v6_task {
        task.abort();
    }
}

#[derive(Clone)]
struct CountingConnector {
    inner: DirectUdpConnector,
    connects: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
}

struct TrackedSession {
    inner: Box<dyn UdpSession>,
    active: Arc<AtomicUsize>,
}

impl Drop for TrackedSession {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl UdpSession for TrackedSession {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.inner.send(payload).await
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        self.inner.recv(buffer).await
    }
}

#[async_trait]
impl UdpConnector for CountingConnector {
    async fn connect_udp(
        &self,
        source: SocketAddr,
        target: Destination,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        let Some(session) = self.inner.connect_udp(source, target).await? else {
            return Ok(None);
        };
        self.active.fetch_add(1, Ordering::SeqCst);
        Ok(Some(Box::new(TrackedSession {
            inner: session,
            active: Arc::clone(&self.active),
        })))
    }
}

#[tokio::test]
async fn idle_expiry_and_cancellation_drop_flows() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let connector = Arc::new(CountingConnector {
        inner: DirectUdpConnector::new(),
        connects: Arc::new(AtomicUsize::new(0)),
        active: Arc::new(AtomicUsize::new(0)),
    });
    let config = single_config(LegacyMethod::Aes128Gcm, PASSWORD)
        .with_relay_timeout(Duration::from_millis(120))
        .with_handshake_timeout(Duration::from_secs(5));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let server_task = tokio::spawn(serve_shadowsocks_udp(
        socket,
        Arc::clone(&connector),
        Arc::new(config),
    ));
    let client = connect_client(LegacyMethod::Aes128Gcm, PASSWORD, server_address).await;

    client.send_packet(&target, b"one").await.unwrap();
    let mut buffer = [0u8; 64];
    timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(connector.connects.load(Ordering::SeqCst), 1);

    client.send_packet(&target, b"two").await.unwrap();
    timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(connector.connects.load(Ordering::SeqCst), 1);

    sleep(Duration::from_millis(220)).await;
    assert_eq!(connector.active.load(Ordering::SeqCst), 0);
    client.send_packet(&target, b"three").await.unwrap();
    timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(connector.connects.load(Ordering::SeqCst), 2);

    // Aborting the server future drops active flows and their sessions.
    server_task.abort();
    let join = server_task.await.unwrap_err();
    assert!(join.is_cancelled());
    timeout(WAIT, async {
        loop {
            if connector.active.load(Ordering::SeqCst) == 0 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    echo_task.abort();
}

#[derive(Clone, Copy)]
struct NullConnector;

#[async_trait]
impl UdpConnector for NullConnector {
    async fn connect_udp(
        &self,
        _source: SocketAddr,
        _target: Destination,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        Ok(None)
    }
}

#[tokio::test]
async fn blackhole_connector_drops_silently_and_server_survives() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (server_address, server_task) = spawn_server(
        socket,
        Arc::new(NullConnector),
        single_config(LegacyMethod::Aes128Gcm, PASSWORD),
    );
    let client = connect_client(LegacyMethod::Aes128Gcm, PASSWORD, server_address).await;
    client.send_packet(&target, b"dropped").await.unwrap();
    let mut buffer = [0u8; 64];
    assert!(
        timeout(NEGATIVE_WAIT, client.recv_packet(&mut buffer))
            .await
            .is_err()
    );
    // Another datagram does not crash the handler either.
    client.send_packet(&target, b"dropped-again").await.unwrap();
    assert!(
        timeout(NEGATIVE_WAIT, client.recv_packet(&mut buffer))
            .await
            .is_err()
    );

    server_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn client_rejects_bad_responses_and_parses_source() {
    let fake_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = fake_server.local_addr().unwrap();
    let method = LegacyMethod::Aes128Gcm;
    let key = derive_key_for_method(PASSWORD.as_bytes(), method);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server_address).await.unwrap();
    let peer = socket.local_addr().unwrap();
    let client = ShadowsocksUdpClient::from_password(socket, method, PASSWORD);
    let target = Destination::new(
        Network::Udp,
        Address::Domain("example.test".to_owned()),
        Port::new(5353),
    )
    .unwrap();

    client.send_packet(&target, b"request").await.unwrap();
    let mut wire = vec![0u8; 9000];
    let (size, _) = timeout(WAIT, fake_server.recv_from(&mut wire))
        .await
        .unwrap()
        .unwrap();
    let request =
        xrustcore_proxy::shadowsocks::decode_udp_packet(method, &key, &wire[..size]).unwrap();
    assert_eq!(request.destination, target);
    assert_eq!(request.payload, b"request");

    // Garbage response is consumed and reported as an error.
    fake_server.send_to(&[0xAA; 64], peer).await.unwrap();
    let mut buffer = [0u8; 128];
    assert!(
        timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap()
            .is_err()
    );

    // Wrong key response is rejected too.
    let other_key = derive_key_for_method(b"other", method);
    let wrong_source = Destination::new(
        Network::Udp,
        Address::from(std::net::IpAddr::from(std::net::Ipv4Addr::new(
            203, 0, 113, 5,
        ))),
        Port::new(53),
    )
    .unwrap();
    let mut wrong = Vec::new();
    encode_udp_packet(
        method,
        &other_key,
        &[0x33; 16],
        &wrong_source,
        b"wrong",
        &mut wrong,
    )
    .unwrap();
    fake_server.send_to(&wrong, peer).await.unwrap();
    assert!(
        timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap()
            .is_err()
    );

    // Oversized datagram is rejected.
    fake_server.send_to(&vec![0u8; 8193], peer).await.unwrap();
    assert!(matches!(
        timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap(),
        Err(ProxyError::Shadowsocks(
            ShadowsocksError::PacketTooLarge { .. }
        ))
    ));

    // Valid response returns the SOCKS source address and payload.
    let source = Destination::new(
        Network::Udp,
        Address::from(std::net::IpAddr::from(std::net::Ipv4Addr::new(
            198, 51, 100, 7,
        ))),
        Port::new(53),
    )
    .unwrap();
    let mut response = Vec::new();
    encode_udp_packet(method, &key, &[0x44; 16], &source, b"answer", &mut response).unwrap();
    fake_server.send_to(&response, peer).await.unwrap();
    let mut small = [0u8; 3];
    assert!(matches!(
        timeout(WAIT, client.recv_packet(&mut small)).await.unwrap(),
        Err(ProxyError::InvalidMessage(_))
    ));
    fake_server.send_to(&response, peer).await.unwrap();
    let (received, got_source) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..received], b"answer");
    assert_eq!(got_source, source);
    assert_eq!(wrong_source.port.get(), 53);
}

#[tokio::test]
async fn root_direct_connector_adapts_to_udp_connector() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let connector: Arc<dyn UdpConnector> = Arc::new(xrustcore_proxy::DirectUdpConnector::new());
    let (server_address, server_task) = spawn_server(
        socket,
        connector,
        single_config(LegacyMethod::Aes128Gcm, PASSWORD),
    );
    let client = connect_client(LegacyMethod::Aes128Gcm, PASSWORD, server_address).await;
    client
        .send_packet(&target, b"root-connector")
        .await
        .unwrap();
    let mut buffer = [0u8; 64];
    let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"root-connector");
    assert_eq!(source, target);
    server_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn golden_packet_and_helper_encoding_match() {
    // Existing Go vector authenticates and contains a SOCKS destination.
    let method = LegacyMethod::Aes128Gcm;
    let key = hex_bytes(LEGACY_AES_128_GCM_MASTERKEY);
    assert_eq!(key, derive_key_for_method(PASSWORD.as_bytes(), method));
    let wire = hex_bytes(LEGACY_AES_128_GCM_UDP);
    let decoded = xrustcore_proxy::shadowsocks::decode_udp_packet(method, &key, &wire).unwrap();
    let user = ShadowsocksUser::from_master_key(method, key).unwrap();
    let (index, via_users) = decode_shadowsocks_udp_request(&[user], &wire).unwrap();
    assert_eq!(index, 0);
    assert_eq!(via_users, decoded);
}
