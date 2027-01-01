mod vectors;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use tokio::{
    net::UdpSocket,
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    ProxyError,
    shadowsocks_2022::{
        CipherMethod, MAX_UDP_PACKET_SIZE, METHOD_AES_128_GCM, METHOD_AES_256_GCM,
        METHOD_CHACHA20_POLY1305, Shadowsocks2022ClientConfig, Shadowsocks2022ConfigError,
        Shadowsocks2022Error, Shadowsocks2022ServerConfig, Shadowsocks2022UdpClient,
        Shadowsocks2022User, connect_shadowsocks_udp_2022,
        connect_shadowsocks_udp_2022_with_config, connect_shadowsocks_udp_2022_with_socket,
        decode_client_udp_packet, decode_server_udp_packet, encode_client_udp_packet,
        encode_server_udp_packet, serve_shadowsocks_2022_udp,
    },
    udp::{DirectUdpConnector, UdpConnector, UdpSession},
};

const WAIT: Duration = Duration::from_secs(5);
const NEGATIVE_WAIT: Duration = Duration::from_millis(150);

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn aes128() -> CipherMethod {
    CipherMethod::parse(METHOD_AES_128_GCM).unwrap()
}

fn aes256() -> CipherMethod {
    CipherMethod::parse(METHOD_AES_256_GCM).unwrap()
}

fn chacha() -> CipherMethod {
    CipherMethod::parse(METHOD_CHACHA20_POLY1305).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    xrustcore_util::base64::STANDARD.encode(bytes)
}

fn psk(method: CipherMethod, seed: u8) -> Vec<u8> {
    vec![seed; method.key_salt_length()]
}

fn udp_dest(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn tcp_dest(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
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
    config: Shadowsocks2022ServerConfig,
) -> (SocketAddr, JoinHandle<Result<(), ProxyError>>)
where
    C: UdpConnector + ?Sized + 'static,
{
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(serve_shadowsocks_2022_udp(
        socket,
        connector,
        Arc::new(config),
    ));
    (address, task)
}

async fn spawn_direct_server(
    config: Shadowsocks2022ServerConfig,
) -> (SocketAddr, JoinHandle<Result<(), ProxyError>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let connector: Arc<dyn UdpConnector> = Arc::new(DirectUdpConnector::new());
    spawn_server(socket, connector, config)
}

async fn connect_client(
    method: CipherMethod,
    key: &str,
    server: SocketAddr,
) -> Shadowsocks2022UdpClient {
    connect_shadowsocks_udp_2022(method, key, udp_dest(server))
        .await
        .unwrap()
}

async fn expect_no_reply(socket: &UdpSocket) {
    let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
    let result = timeout(NEGATIVE_WAIT, socket.recv_from(&mut buffer)).await;
    assert!(result.is_err(), "unexpected UDP reply: {result:?}");
}

async fn expect_client_error(client: &Shadowsocks2022UdpClient) -> ProxyError {
    let mut buffer = [0u8; 128];
    timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .expect_err("expected client decode error")
}

#[tokio::test]
async fn all_methods_roundtrip_echo() {
    let methods = [
        (aes128(), psk(aes128(), 0x11)),
        (aes256(), psk(aes256(), 0x22)),
        (chacha(), psk(chacha(), 0x33)),
    ];
    for (method, key) in methods {
        let (echo_address, echo_task) = udp_echo().await;
        let target = udp_dest(echo_address);
        let key_text = b64(&key);
        let config = Shadowsocks2022ServerConfig::from_psk(method, key.clone()).unwrap();
        let (server_address, server_task) = spawn_direct_server(config).await;
        let client = connect_client(method, &key_text, server_address).await;

        for payload in [
            b"".as_slice(),
            b"hello sip022 udp",
            &[0xA5; 1200],
            &[0x5A; 6000],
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

        // Two encoded packets use one client session ID and incrementing IDs.
        let first = client.encode_packet(&target, b"first").unwrap();
        let second = client.encode_packet(&target, b"second").unwrap();
        let now = i64::try_from(unix_timestamp()).unwrap();
        let first_decoded = decode_client_udp_packet(method, &key, &first, now).unwrap();
        let second_decoded = decode_client_udp_packet(method, &key, &second, now).unwrap();
        assert_eq!(first_decoded.session_id, client.client_session_id());
        assert_eq!(first_decoded.session_id, second_decoded.session_id);
        assert!(second_decoded.packet_id > first_decoded.packet_id);
        assert_eq!(first_decoded.payload, b"first");
        assert_eq!(second_decoded.payload, b"second");
        assert_eq!(first_decoded.destination, target);

        server_task.abort();
        echo_task.abort();
    }
}

#[tokio::test]
async fn padding_and_packet_size_boundaries() {
    let method = aes128();
    let key = psk(method, 0x44);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(peer.local_addr().unwrap()).await.unwrap();
    let client = Shadowsocks2022UdpClient::from_psk(socket, method, key.clone()).unwrap();
    let payload = b"1234567890";

    // Domain "example.test" (12 bytes): SOCKS field = 1 + 1 + 12 + 2 = 16.
    // AES-128 wire = 16-header + 11-fixed + 16-address + payload + 16-tag.
    let normal_target = Destination::new(
        Network::Udp,
        Address::Domain("example.test".into()),
        Port::new(5353),
    )
    .unwrap();
    let normal = client.encode_packet(&normal_target, payload).unwrap();
    assert_eq!(normal.len(), 69);

    let dns_target = Destination::new(
        Network::Udp,
        Address::Domain("example.test".into()),
        Port::new(53),
    )
    .unwrap();
    let dns = client.encode_packet(&dns_target, payload).unwrap();
    assert!(dns.len() > 69);
    assert!(dns.len() <= 69 + (900 - payload.len()));
    let now = i64::try_from(unix_timestamp()).unwrap();
    let decoded = decode_client_udp_packet(method, &key, &dns, now).unwrap();
    assert_eq!(decoded.destination, dns_target);
    assert_eq!(decoded.payload, payload);

    // Padding is skipped when payload already reaches the 900-byte threshold.
    let large_dns_payload = vec![0x77; 900];
    let no_padding = client
        .encode_packet(&dns_target, &large_dns_payload)
        .unwrap();
    assert_eq!(no_padding.len(), 59 + large_dns_payload.len());

    // IPv4 address field is 7 bytes: 16 + 11 + 7 + 16 = 50 bytes overhead.
    let ipv4_target = udp_dest("127.0.0.1:5353".parse().unwrap());
    let max_payload = vec![0x5A; 8192 - 50];
    let max_wire = client.encode_packet(&ipv4_target, &max_payload).unwrap();
    assert_eq!(max_wire.len(), 8192);
    assert!(matches!(
        client.encode_packet(&ipv4_target, &vec![0u8; 8192 - 49]),
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::PacketTooLarge
        ))
    ));

    // ChaCha has a 24-byte nonce + 16-byte embedded session/packet IDs:
    // 24 + 16 + 11 + 7 + 16 = 74 bytes overhead.
    let chacha_client = ShadowClientHelper::new(chacha(), &psk(chacha(), 0x55));
    let max_chacha_payload = vec![0x33; 8192 - 74];
    let chacha_wire = chacha_client
        .encode(&ipv4_target, &max_chacha_payload)
        .unwrap();
    assert_eq!(chacha_wire.len(), 8192);
    assert!(matches!(
        chacha_client.encode(&ipv4_target, &vec![0u8; 8192 - 73]),
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::PacketTooLarge
        ))
    ));

    // Client helper rejects non-UDP targets and config errors.
    assert!(matches!(
        client.encode_packet(&tcp_dest("127.0.0.1:80".parse().unwrap()), b"no"),
        Err(ProxyError::Unsupported(_))
    ));
    assert!(matches!(
        Shadowsocks2022ServerConfig::new_multi_user(chacha(), &b64(&psk(chacha(), 1)), Vec::new()),
        Err(Shadowsocks2022ConfigError::MultiUserChaCha)
    ));
    assert!(matches!(
        Shadowsocks2022ClientConfig::from_key(
            chacha(),
            &format!("{}:{}", b64(&psk(chacha(), 1)), b64(&psk(chacha(), 2)))
        ),
        Err(Shadowsocks2022Error::MultiKeyChaCha)
    ));
}

struct ShadowClientHelper {
    client: Shadowsocks2022UdpClient,
}

impl ShadowClientHelper {
    fn new(method: CipherMethod, key: &[u8]) -> Self {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect("127.0.0.1:9").unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket = UdpSocket::from_std(socket).unwrap();
        let config = Shadowsocks2022ClientConfig::from_psk(method, key.to_vec()).unwrap();
        Self {
            client: Shadowsocks2022UdpClient::new(socket, config).unwrap(),
        }
    }

    fn encode(&self, target: &Destination, payload: &[u8]) -> Result<Vec<u8>, ProxyError> {
        self.client.encode_packet(target, payload)
    }
}

#[tokio::test]
async fn multi_user_identity_eih_aes128_and_aes256() {
    for method in [aes128(), aes256()] {
        let (echo_address, echo_task) = udp_echo().await;
        let target = udp_dest(echo_address);
        let master = psk(method, 0x60);
        let user_one = psk(method, 0x61);
        let user_two = psk(method, 0x62);
        let unknown = psk(method, 0x63);
        let users = vec![
            Shadowsocks2022User::from_psk(method, user_one.clone())
                .unwrap()
                .with_email("u1"),
            Shadowsocks2022User::from_psk(method, user_two.clone())
                .unwrap()
                .with_email("u2"),
        ];
        let config =
            Shadowsocks2022ServerConfig::new_multi_user(method, &b64(&master), users).unwrap();
        let (server_address, server_task) = spawn_direct_server(config).await;

        for (user, label) in [(&user_one, "eih-one"), (&user_two, "eih-two")] {
            let key = format!("{}:{}", b64(&master), b64(user));
            let client = connect_client(method, &key, server_address).await;
            client.send_packet(&target, label.as_bytes()).await.unwrap();
            let mut buffer = [0u8; 128];
            let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buffer[..size], label.as_bytes());
            assert_eq!(source, target);
        }

        // Unknown user hash, wrong master PSK and garbage are dropped.
        let bad_keys = [
            format!("{}:{}", b64(&master), b64(&unknown)),
            format!("{}:{}", b64(&psk(method, 0x70)), b64(&user_one)),
        ];
        for key in bad_keys {
            let client = connect_client(method, &key, server_address).await;
            client.send_packet(&target, b"denied").await.unwrap();
            let mut buffer = [0u8; 64];
            assert!(
                timeout(NEGATIVE_WAIT, client.recv_packet(&mut buffer))
                    .await
                    .is_err()
            );
        }
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for packet in [
            vec![0u8; 1],
            vec![0xAA; 31],
            vec![0xBB; 80],
            vec![0u8; 9000],
        ] {
            let _ = raw.send_to(&packet, server_address).await;
        }

        // Valid user still works after rejected packets.
        let key = format!("{}:{}", b64(&master), b64(&user_two));
        let client = connect_client(method, &key, server_address).await;
        client.send_packet(&target, b"still-valid").await.unwrap();
        let mut buffer = [0u8; 64];
        let (size, _) = timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], b"still-valid");

        server_task.abort();
        echo_task.abort();
    }
}

#[tokio::test]
async fn timestamp_and_packet_id_replay_rejected() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let method = aes128();
    let key = psk(method, 0x81);
    let config = Shadowsocks2022ServerConfig::from_psk(method, key.clone()).unwrap();
    let (server_address, server_task) = spawn_direct_server(config).await;
    let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let session_id = 0x0102030405060708u64;
    let psk_list = [key.clone()];

    let encode = |packet_id: u64, timestamp: u64, payload: &[u8]| {
        let mut wire = Vec::new();
        encode_client_udp_packet(
            method,
            &psk_list,
            session_id,
            packet_id,
            timestamp,
            &[],
            &target,
            payload,
            None,
            &mut wire,
        )
        .unwrap();
        wire
    };
    let receive_reply = |wire: &[u8]| {
        let now = i64::try_from(unix_timestamp()).unwrap();
        let decoded = decode_server_udp_packet(method, &key, wire, session_id, now).unwrap();
        assert_eq!(decoded.header_type, 1);
        assert_eq!(decoded.destination, target);
        decoded
    };

    let now = unix_timestamp();
    let old = encode(0, now.saturating_sub(60), b"old");
    raw.send_to(&old, server_address).await.unwrap();
    expect_no_reply(&raw).await;
    let future = encode(0, now + 60, b"future");
    raw.send_to(&future, server_address).await.unwrap();
    expect_no_reply(&raw).await;

    // Rejected timestamp packets did not consume packet ID 0 or create a
    // session.
    let valid_zero = encode(0, unix_timestamp(), b"zero");
    raw.send_to(&valid_zero, server_address).await.unwrap();
    let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE];
    let (size, _) = timeout(WAIT, raw.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let reply = receive_reply(&buffer[..size]);
    assert_eq!(reply.payload, b"zero");

    // Exact replay.
    raw.send_to(&valid_zero, server_address).await.unwrap();
    expect_no_reply(&raw).await;

    let valid_one = encode(1, unix_timestamp(), b"one");
    raw.send_to(&valid_one, server_address).await.unwrap();
    let (size, _) = timeout(WAIT, raw.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let reply = receive_reply(&buffer[..size]);
    assert_eq!(reply.payload, b"one");

    // Same packet ID with different authenticated body is still replay.
    let conflicting = encode(1, unix_timestamp(), b"conflict");
    raw.send_to(&conflicting, server_address).await.unwrap();
    expect_no_reply(&raw).await;

    let valid_two = encode(2, unix_timestamp(), b"two");
    raw.send_to(&valid_two, server_address).await.unwrap();
    let (size, _) = timeout(WAIT, raw.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let reply = receive_reply(&buffer[..size]);
    assert_eq!(reply.payload, b"two");

    server_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn malformed_packets_and_fuzz_prefixes() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    for method in [aes128(), chacha()] {
        let key = psk(method, 0x91);
        let config = Shadowsocks2022ServerConfig::from_psk(method, key.clone()).unwrap();
        let (server_address, server_task) = spawn_direct_server(config).await;
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let now = unix_timestamp();
        let session_id = 0x1122334455667788u64;
        let mut valid = Vec::new();
        let nonce = if method.is_chacha() {
            Some([0x42u8; 24])
        } else {
            None
        };
        encode_client_udp_packet(
            method,
            std::slice::from_ref(&key),
            session_id,
            0,
            now,
            &[],
            &target,
            b"fuzz-base",
            nonce.as_ref(),
            &mut valid,
        )
        .unwrap();

        for len in [0, 1, 5, 15, 16, 24, 29, 30, 31, 32, 40, 60, valid.len() - 1] {
            if len < valid.len() {
                let _ = raw.send_to(&valid[..len], server_address).await;
            }
        }
        for index in [0, 5, 15, 16, 20, valid.len() - 1] {
            let mut mutated = valid.clone();
            mutated[index] ^= 0x80;
            let _ = raw.send_to(&mutated, server_address).await;
        }
        let mut server_header_packet = Vec::new();
        encode_server_udp_packet(
            method,
            &key,
            0xAABBCCDD,
            0,
            session_id,
            now,
            &[],
            &target,
            b"wrong-direction",
            nonce.as_ref(),
            &mut server_header_packet,
        )
        .unwrap();
        let _ = raw.send_to(&server_header_packet, server_address).await;
        let _ = raw.send_to(&vec![0u8; 9000], server_address).await;
        for seed in 0..16u8 {
            let junk = vec![seed.wrapping_mul(17); 64 + usize::from(seed)];
            let _ = raw.send_to(&junk, server_address).await;
        }

        let key_text = b64(&key);
        let client = connect_client(method, &key_text, server_address).await;
        client.send_packet(&target, b"alive").await.unwrap();
        let mut buffer = [0u8; 64];
        let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], b"alive");
        assert_eq!(source, target);

        server_task.abort();
    }
    echo_task.abort();
}

#[tokio::test]
async fn multiple_clients_and_targets() {
    let (echo_a, echo_task_a) = udp_echo().await;
    let (echo_b, echo_task_b) = udp_echo().await;
    let target_a = udp_dest(echo_a);
    let target_b = udp_dest(echo_b);
    let method = aes128();
    let key = psk(method, 0xA1);
    let config = Shadowsocks2022ServerConfig::from_psk(method, key.clone()).unwrap();
    let (server_address, server_task) = spawn_direct_server(config).await;
    let key_text = b64(&key);

    let mut tasks = Vec::new();
    for client_index in 0..4u8 {
        let client = connect_client(method, &key_text, server_address).await;
        let target_a = target_a.clone();
        let target_b = target_b.clone();
        tasks.push(tokio::spawn(async move {
            for packet_index in 0..3u8 {
                let target = if (client_index + packet_index) % 2 == 0 {
                    &target_a
                } else {
                    &target_b
                };
                let payload = format!("c{client_index}-p{packet_index}").into_bytes();
                client.send_packet(target, &payload).await.unwrap();
                let mut buffer = [0u8; 128];
                let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buffer[..size], payload);
                assert_eq!(&source, target);
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    server_task.abort();
    echo_task_a.abort();
    echo_task_b.abort();
}

#[tokio::test]
async fn nat_migration_updates_client_address() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let method = aes128();
    let key = psk(method, 0xA2);
    let config = Shadowsocks2022ServerConfig::from_psk(method, key.clone()).unwrap();
    let (server_address, server_task) = spawn_direct_server(config).await;
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let session_id = 0x9988776655443322u64;

    let encode = |packet_id: u64, payload: &[u8]| {
        let mut wire = Vec::new();
        encode_client_udp_packet(
            method,
            std::slice::from_ref(&key),
            session_id,
            packet_id,
            unix_timestamp(),
            &[],
            &target,
            payload,
            None,
            &mut wire,
        )
        .unwrap();
        wire
    };

    socket_a
        .send_to(&encode(0, b"from-a"), server_address)
        .await
        .unwrap();
    let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE];
    let (size, _) = timeout(WAIT, socket_a.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let now = i64::try_from(unix_timestamp()).unwrap();
    let first = decode_server_udp_packet(method, &key, &buffer[..size], session_id, now).unwrap();
    assert_eq!(first.payload, b"from-a");
    assert_eq!(first.packet_id, 0);
    assert_eq!(first.client_session_id, session_id);
    let server_session_id = first.session_id;
    assert_ne!(server_session_id, 0);

    // Same client session ID arrives from a new socket address (NAT rebind).
    socket_b
        .send_to(&encode(1, b"from-b"), server_address)
        .await
        .unwrap();
    let (size, _) = timeout(WAIT, socket_b.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let now = i64::try_from(unix_timestamp()).unwrap();
    let second = decode_server_udp_packet(method, &key, &buffer[..size], session_id, now).unwrap();
    assert_eq!(second.payload, b"from-b");
    assert_eq!(second.packet_id, 1);
    assert_eq!(second.session_id, server_session_id);
    // Replies now go to the updated address, not the original socket.
    expect_no_reply(&socket_a).await;

    server_task.abort();
    echo_task.abort();
}

#[derive(Clone)]
struct CountingConnector {
    inner: DirectUdpConnector,
    connects: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
    user_idle: Option<Duration>,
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

    fn user_connection_idle(&self, _level: u32) -> Option<Duration> {
        self.user_idle
    }
}

#[tokio::test]
async fn session_expiry_and_cancellation_cleanup() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let method = aes128();
    let key = psk(method, 0xA3);
    let connector = Arc::new(CountingConnector {
        inner: DirectUdpConnector::new(),
        connects: Arc::new(AtomicUsize::new(0)),
        active: Arc::new(AtomicUsize::new(0)),
        user_idle: None,
    });
    let config = Shadowsocks2022ServerConfig::from_psk(method, key.clone())
        .unwrap()
        .with_relay_timeout(Duration::from_millis(120));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let server_task = tokio::spawn(serve_shadowsocks_2022_udp(
        socket,
        Arc::clone(&connector),
        Arc::new(config),
    ));
    let client = connect_client(method, &b64(&key), server_address).await;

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

    // Client sends a new packet with a fresh packet ID in the same client
    // session; after expiry the server creates a new session and flow.
    client.send_packet(&target, b"three").await.unwrap();
    timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(connector.connects.load(Ordering::SeqCst), 2);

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

#[tokio::test]
async fn user_idle_policy_expires_the_udp_session_and_resets_server_session_id() {
    let (echo_address, echo_task) = udp_echo().await;
    let target = udp_dest(echo_address);
    let method = aes128();
    let key = psk(method, 0xC7);
    let connector = Arc::new(CountingConnector {
        inner: DirectUdpConnector::new(),
        connects: Arc::new(AtomicUsize::new(0)),
        active: Arc::new(AtomicUsize::new(0)),
        user_idle: Some(Duration::from_millis(120)),
    });
    let config = Shadowsocks2022ServerConfig::from_psk(method, key.clone())
        .unwrap()
        .with_relay_timeout(Duration::from_secs(5));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let server_task = tokio::spawn(serve_shadowsocks_2022_udp(
        socket,
        Arc::clone(&connector),
        Arc::new(config),
    ));
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let session_id = 0x1122334455667788u64;
    let send = |packet_id: u64, payload: &[u8]| {
        let mut wire = Vec::new();
        encode_client_udp_packet(
            method,
            std::slice::from_ref(&key),
            session_id,
            packet_id,
            unix_timestamp(),
            &[],
            &target,
            payload,
            None,
            &mut wire,
        )
        .unwrap();
        wire
    };
    let exchange = async |packet_id: u64, payload: &[u8]| {
        peer.send_to(&send(packet_id, payload), server_address)
            .await
            .unwrap();
        let mut buffer = [0u8; 512];
        let (size, _) = timeout(WAIT, peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let now = i64::try_from(unix_timestamp()).unwrap();
        decode_server_udp_packet(method, &key, &buffer[..size], session_id, now).unwrap()
    };
    let first = exchange(0, b"first").await;
    assert_eq!(first.payload, b"first");
    let first_server_id = first.session_id;
    assert_ne!(first_server_id, 0);
    assert_eq!(connector.connects.load(Ordering::SeqCst), 1);

    sleep(Duration::from_millis(260)).await;
    assert_eq!(connector.active.load(Ordering::SeqCst), 0);

    let second = exchange(1, b"second").await;
    assert_eq!(second.payload, b"second");
    assert_ne!(second.session_id, first_server_id);
    assert_eq!(connector.connects.load(Ordering::SeqCst), 2);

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

#[tokio::test]
async fn client_response_validation_and_server_sessions() {
    let fake_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = fake_server.local_addr().unwrap();
    let method = aes128();
    let key = psk(method, 0xB1);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server_address).await.unwrap();
    let client_peer = socket.local_addr().unwrap();
    let config = Shadowsocks2022ClientConfig::from_psk(method, key.clone()).unwrap();
    let client = Shadowsocks2022UdpClient::new(socket, config).unwrap();
    let client_id = client.client_session_id();
    let target = udp_dest(server_address);
    let source = Destination::new(
        Network::Udp,
        Address::from(std::net::IpAddr::from(std::net::Ipv4Addr::new(
            198, 51, 100, 9,
        ))),
        Port::new(53),
    )
    .unwrap();

    // Verify outgoing packet IDs increment in one client session.
    client.send_packet(&target, b"first").await.unwrap();
    let mut wire = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
    let (size, _) = timeout(WAIT, fake_server.recv_from(&mut wire))
        .await
        .unwrap()
        .unwrap();
    let now = i64::try_from(unix_timestamp()).unwrap();
    let first_request = decode_client_udp_packet(method, &key, &wire[..size], now).unwrap();
    assert_eq!(first_request.session_id, client_id);
    assert_eq!(first_request.packet_id, 0);
    assert_eq!(first_request.destination, target);
    assert_eq!(first_request.payload, b"first");

    client.send_packet(&target, b"second").await.unwrap();
    let (size, _) = timeout(WAIT, fake_server.recv_from(&mut wire))
        .await
        .unwrap()
        .unwrap();
    let second_request = decode_client_udp_packet(method, &key, &wire[..size], now).unwrap();
    assert_eq!(second_request.session_id, client_id);
    assert_eq!(second_request.packet_id, 1);
    assert_eq!(second_request.payload, b"second");

    let send_response = |psk: &[u8],
                         server_session_id: u64,
                         packet_id: u64,
                         client_session_id: u64,
                         timestamp: u64,
                         payload: &[u8]|
     -> Vec<u8> {
        let mut response = Vec::new();
        encode_server_udp_packet(
            method,
            psk,
            server_session_id,
            packet_id,
            client_session_id,
            timestamp,
            &[],
            &source,
            payload,
            None,
            &mut response,
        )
        .unwrap();
        response
    };
    // Wrong PSK.
    let wrong_key = psk(method, 0xFF);
    let wrong = send_response(&wrong_key, 1, 0, client_id, unix_timestamp(), b"wrong");
    fake_server.send_to(&wrong, client_peer).await.unwrap();
    assert!(matches!(
        expect_client_error(&client).await,
        ProxyError::Shadowsocks2022(_)
    ));

    // Timestamp outside ±30 seconds.
    let old = send_response(&key, 1, 0, client_id, unix_timestamp() - 60, b"old");
    fake_server.send_to(&old, client_peer).await.unwrap();
    assert!(matches!(
        expect_client_error(&client).await,
        ProxyError::Shadowsocks2022(Shadowsocks2022Error::BadTimestamp)
    ));
    let future = send_response(&key, 1, 0, client_id, unix_timestamp() + 60, b"future");
    fake_server.send_to(&future, client_peer).await.unwrap();
    assert!(matches!(
        expect_client_error(&client).await,
        ProxyError::Shadowsocks2022(Shadowsocks2022Error::BadTimestamp)
    ));

    // Wrong echoed client session ID.
    let mismatch = send_response(
        &key,
        1,
        0,
        client_id.wrapping_add(1),
        unix_timestamp(),
        b"mismatch",
    );
    fake_server.send_to(&mismatch, client_peer).await.unwrap();
    assert!(matches!(
        expect_client_error(&client).await,
        ProxyError::Shadowsocks2022(Shadowsocks2022Error::ClientSessionMismatch)
    ));

    // First valid response establishes server session 1 and packet ID 0.
    let s1_p0 = send_response(&key, 0x1111, 0, client_id, unix_timestamp(), b"r1");
    fake_server.send_to(&s1_p0, client_peer).await.unwrap();
    let mut buffer = [0u8; 128];
    let (size, got_source) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"r1");
    assert_eq!(got_source, source);

    // Duplicate packet ID in current server session.
    fake_server.send_to(&s1_p0, client_peer).await.unwrap();
    assert!(matches!(
        expect_client_error(&client).await,
        ProxyError::Shadowsocks2022(Shadowsocks2022Error::PacketIdNotUnique)
    ));

    // Transition to server session 2; old session 1 stays valid for 60 s.
    let s2_p0 = send_response(&key, 0x2222, 0, client_id, unix_timestamp(), b"r2");
    fake_server.send_to(&s2_p0, client_peer).await.unwrap();
    let (size, _) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"r2");

    let s1_p1 = send_response(&key, 0x1111, 1, client_id, unix_timestamp(), b"old-ok");
    fake_server.send_to(&s1_p1, client_peer).await.unwrap();
    let (size, _) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"old-ok");

    let s2_p1 = send_response(&key, 0x2222, 1, client_id, unix_timestamp(), b"new-ok");
    fake_server.send_to(&s2_p1, client_peer).await.unwrap();
    let (size, _) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"new-ok");

    // Replay on the old session is still rejected.
    fake_server.send_to(&s1_p1, client_peer).await.unwrap();
    assert!(matches!(
        expect_client_error(&client).await,
        ProxyError::Shadowsocks2022(Shadowsocks2022Error::PacketIdNotUnique)
    ));

    // A third server session is rejected while old session 1 is still fresh.
    let s3_p0 = send_response(&key, 0x3333, 0, client_id, unix_timestamp(), b"too-new");
    fake_server.send_to(&s3_p0, client_peer).await.unwrap();
    assert!(matches!(
        expect_client_error(&client).await,
        ProxyError::Shadowsocks2022(Shadowsocks2022Error::ServerSessionTooNew)
    ));

    // Old session still accepts a fresh packet ID.
    let s1_p2 = send_response(&key, 0x1111, 2, client_id, unix_timestamp(), b"old-again");
    fake_server.send_to(&s1_p2, client_peer).await.unwrap();
    let (size, _) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"old-again");

    // Config-based dial and socket helper are covered with a quick loopback.
    let (echo_address, echo_task) = udp_echo().await;
    let (real_server_address, server_task) =
        spawn_direct_server(Shadowsocks2022ServerConfig::from_psk(method, key.clone()).unwrap())
            .await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(real_server_address).await.unwrap();
    let helper = connect_shadowsocks_udp_2022_with_socket(socket, method, &b64(&key)).unwrap();
    assert_eq!(helper.config().method(), method);
    assert!(helper.local_addr().is_ok());
    helper
        .send_packet(&udp_dest(echo_address), b"helper")
        .await
        .unwrap();
    let (size, source) = timeout(WAIT, helper.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"helper");
    assert_eq!(source, udp_dest(echo_address));

    let config = Shadowsocks2022ClientConfig::from_psk(method, key)
        .unwrap()
        .with_server(udp_dest(real_server_address));
    let dialed = connect_shadowsocks_udp_2022_with_config(&config)
        .await
        .unwrap();
    dialed
        .send_packet(&udp_dest(echo_address), b"dialed")
        .await
        .unwrap();
    let (size, _) = timeout(WAIT, dialed.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"dialed");

    server_task.abort();
    echo_task.abort();
}
