mod vectors;

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use vectors::{
    S2022_NEXT_PSK16, S2022_PSK16, SS2022_TCP_REQ_AES128_MULTI_EARLY,
    SS2022_TCP_REQ_AES128_MULTI_PADDING_LEN, SS2022_TCP_REQ_AES128_MULTI_TIMESTAMP,
    SS2022_TCP_REQ_AES128_MULTI_VAR_LEN, SS2022_TCP_REQ_AES128_MULTI_WIRE,
    SS2022_UDP_CLIENT_AES128_MULTI_PACKET_ID, SS2022_UDP_CLIENT_AES128_MULTI_PAYLOAD,
    SS2022_UDP_CLIENT_AES128_MULTI_SESSION_ID, SS2022_UDP_CLIENT_AES128_MULTI_TIMESTAMP,
    SS2022_UDP_CLIENT_AES128_MULTI_WIRE,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::{
    common::net::{IpOrDomain, ip_or_domain},
    proxy::shadowsocks_2022 as proto,
};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, ProxyError,
    shadowsocks_2022::{
        CipherMethod, METHOD_AES_128_GCM, METHOD_AES_256_GCM, METHOD_CHACHA20_POLY1305,
        Shadowsocks2022ClientConfig, Shadowsocks2022ConfigError, Shadowsocks2022Error,
        Shadowsocks2022RelayConfig, Shadowsocks2022RelayDestination, Shadowsocks2022ServerConfig,
        Shadowsocks2022User, connect_shadowsocks_2022, connect_shadowsocks_2022_with_early_data,
        connect_shadowsocks_udp_2022, decode_client_request, decode_client_udp_packet,
        decode_server_udp_packet, derive_user_psk_hash, encode_client_request,
        encode_client_udp_packet, handle_shadowsocks_2022, handle_shadowsocks_2022_relay,
        rewrite_shadowsocks_2022_relay_udp_packet, serve_shadowsocks_2022_relay,
        serve_shadowsocks_2022_relay_udp, serve_shadowsocks_2022_udp,
    },
    udp::DirectUdpConnector,
};

const WAIT: Duration = Duration::from_secs(5);
const NEGATIVE_WAIT: Duration = Duration::from_millis(350);

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn b64(bytes: &[u8]) -> String {
    xrustcore_util::base64::STANDARD.encode(bytes)
}

fn key_string(byte: u8, key_len: usize) -> String {
    b64(&vec![byte; key_len])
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

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

fn spawn_echo_after_eof(listener: TcpListener, connections: usize) -> JoinHandle<Vec<Vec<u8>>> {
    tokio::spawn(async move {
        let mut workers = Vec::with_capacity(connections);
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().await.unwrap();
            workers.push(tokio::spawn(async move {
                let mut payload = Vec::new();
                stream.read_to_end(&mut payload).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
                payload
            }));
        }
        let mut payloads = Vec::with_capacity(connections);
        for worker in workers {
            payloads.push(worker.await.unwrap());
        }
        payloads
    })
}

fn spawn_echo_chunked(listener: TcpListener, connections: usize) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut workers = Vec::with_capacity(connections);
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().await.unwrap();
            workers.push(tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        stream.shutdown().await.unwrap();
                        break;
                    }
                    stream.write_all(&buffer[..read]).await.unwrap();
                }
            }));
        }
        for worker in workers {
            worker.await.unwrap();
        }
    })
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

fn spawn_ss_server<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: Shadowsocks2022ServerConfig,
    connections: usize,
) -> JoinHandle<Vec<Result<(), ProxyError>>>
where
    C: Connector + 'static,
{
    tokio::spawn(async move {
        let mut workers = Vec::with_capacity(connections);
        for _ in 0..connections {
            let (stream, _) = listener.accept().await.unwrap();
            let connector = Arc::clone(&connector);
            let config = config.clone();
            workers.push(tokio::spawn(async move {
                handle_shadowsocks_2022(stream, connector, &config).await
            }));
        }
        let mut results = Vec::with_capacity(connections);
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        results
    })
}

fn spawn_relay_server<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: Shadowsocks2022RelayConfig,
    connections: usize,
) -> JoinHandle<Vec<Result<(), ProxyError>>>
where
    C: Connector + 'static,
{
    tokio::spawn(async move {
        let mut workers = Vec::with_capacity(connections);
        for _ in 0..connections {
            let (stream, _) = listener.accept().await.unwrap();
            let connector = Arc::clone(&connector);
            let config = config.clone();
            workers.push(tokio::spawn(async move {
                handle_shadowsocks_2022_relay(stream, connector, &config).await
            }));
        }
        let mut results = Vec::with_capacity(connections);
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        results
    })
}

struct RecordingConnector {
    inner: DirectConnector,
    seen: Mutex<Vec<Destination>>,
    calls: AtomicUsize,
}

impl RecordingConnector {
    fn new() -> Self {
        Self {
            inner: DirectConnector::default(),
            seen: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<Destination> {
        self.seen.lock().unwrap().clone()
    }
}

#[async_trait]
impl Connector for RecordingConnector {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        self.seen.lock().unwrap().push(dest.clone());
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.connect(dest).await
    }
}

fn relay_destination(
    method: CipherMethod,
    key: &str,
    address: SocketAddr,
) -> Shadowsocks2022RelayDestination {
    Shadowsocks2022RelayDestination::from_key(method, key, tcp_destination(address)).unwrap()
}

fn build_raw_tcp_request(
    method: CipherMethod,
    psk_list: &[Vec<u8>],
    target: &Destination,
    salt: &[u8],
    timestamp: u64,
    padding: &[u8],
    early_data: &[u8],
) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_client_request(
        method, psk_list, target, salt, timestamp, padding, early_data, &mut wire,
    )
    .unwrap();
    wire
}

async fn run_relay_rejected(
    config: Shadowsocks2022RelayConfig,
    wire: &[u8],
) -> (Vec<u8>, Result<(), ProxyError>, usize) {
    let connector = Arc::new(RecordingConnector::new());
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let relay = spawn_relay_server(proxy, Arc::clone(&connector), config, 1);

    let mut client = TcpStream::connect(address).await.unwrap();
    if !wire.is_empty() {
        client.write_all(wire).await.unwrap();
    }
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await;
    let outcome = join(relay).await.into_iter().next().unwrap();
    (reply, outcome, connector.calls())
}

#[tokio::test]
async fn tcp_relay_all_aes_methods_echo_large_and_half_close() {
    for (method, key_len) in [(aes128(), 16usize), (aes256(), 32usize)] {
        let relay_key = key_string(0x11, key_len);
        let final_key = key_string(0x22, key_len);
        let target = listener().await;
        let target_addr = target.local_addr().unwrap();
        let echo = spawn_echo_after_eof(target, 1);

        let server_listener = listener().await;
        let server_addr = server_listener.local_addr().unwrap();
        let server_config = Shadowsocks2022ServerConfig::new(method, &final_key).unwrap();
        let server = spawn_ss_server(
            server_listener,
            Arc::new(DirectConnector::default()),
            server_config,
            1,
        );

        let relay_listener = listener().await;
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_config = Shadowsocks2022RelayConfig::new(
            method,
            &relay_key,
            [relay_destination(method, &final_key, server_addr)
                .with_email("hop@example.com")
                .with_level(4)],
        )
        .unwrap();
        assert_eq!(relay_config.method(), method);
        assert_eq!(relay_config.destination_count(), 1);
        assert_eq!(
            relay_config.destinations()[0].email.as_deref(),
            Some("hop@example.com")
        );
        assert_eq!(relay_config.destinations()[0].level, 4);
        assert_eq!(
            relay_config.destinations()[0].destination(),
            &tcp_destination(server_addr)
        );
        let rendered = format!("{relay_config:?} {:?}", relay_config.destinations()[0]);
        assert!(!rendered.contains(&relay_key));
        assert!(!rendered.contains(&final_key));
        let relay = spawn_relay_server(
            relay_listener,
            Arc::new(DirectConnector::default()),
            relay_config,
            1,
        );

        let client_key = format!("{relay_key}:{final_key}");
        let mut client = connect_shadowsocks_2022(
            TcpStream::connect(relay_addr).await.unwrap(),
            method,
            &client_key,
            tcp_destination(target_addr),
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..90_000).map(|index| (index % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        timeout(WAIT, client.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload, "method {}", method.name());
        assert!(join(relay).await[0].is_ok());
        assert!(join(server).await[0].is_ok());
        assert_eq!(join(echo).await[0], payload);
    }
}

#[tokio::test]
async fn tcp_relay_multi_hop_chain_aes256() {
    let method = aes256();
    let relay_one_key = key_string(0x31, 32);
    let relay_two_key = key_string(0x32, 32);
    let final_key = key_string(0x33, 32);

    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);

    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        Shadowsocks2022ServerConfig::new(method, &final_key).unwrap(),
        1,
    );

    let relay_two_listener = listener().await;
    let relay_two_addr = relay_two_listener.local_addr().unwrap();
    let relay_two_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_two_key,
        [relay_destination(method, &final_key, server_addr)],
    )
    .unwrap();
    let relay_two = spawn_relay_server(
        relay_two_listener,
        Arc::new(DirectConnector::default()),
        relay_two_config,
        1,
    );

    let relay_one_listener = listener().await;
    let relay_one_addr = relay_one_listener.local_addr().unwrap();
    let relay_one_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_one_key,
        [relay_destination(method, &relay_two_key, relay_two_addr)],
    )
    .unwrap();
    let relay_one = spawn_relay_server(
        relay_one_listener,
        Arc::new(DirectConnector::default()),
        relay_one_config,
        1,
    );

    let client_key = format!("{relay_one_key}:{relay_two_key}:{final_key}");
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(relay_one_addr).await.unwrap(),
        method,
        &client_key,
        tcp_destination(target_addr),
    )
    .await
    .unwrap();
    let payload: Vec<u8> = (0..40_000).map(|index| (index % 239) as u8).collect();
    client.write_all(&payload).await.unwrap();
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    timeout(WAIT, client.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);
    assert!(join(relay_one).await[0].is_ok());
    assert!(join(relay_two).await[0].is_ok());
    assert!(join(server).await[0].is_ok());
    assert_eq!(join(echo).await[0], payload);
}

#[tokio::test]
async fn tcp_relay_multi_user_next_hop_identity() {
    for (method, key_len) in [(aes128(), 16usize), (aes256(), 32usize)] {
        let relay_key = key_string(0x41, key_len);
        let master_key = key_string(0x42, key_len);
        let user_one_key = key_string(0x43, key_len);
        let user_two_key = key_string(0x44, key_len);
        let user_one = Shadowsocks2022User::from_key(method, &user_one_key)
            .unwrap()
            .with_email("one@example.com")
            .with_level(1);
        let user_two = Shadowsocks2022User::from_key(method, &user_two_key)
            .unwrap()
            .with_email("two@example.com")
            .with_level(2);
        let server_config =
            Shadowsocks2022ServerConfig::new_multi_user(method, &master_key, [user_one, user_two])
                .unwrap();

        let target = listener().await;
        let target_addr = target.local_addr().unwrap();
        let echo = spawn_echo_after_eof(target, 2);
        let server_listener = listener().await;
        let server_addr = server_listener.local_addr().unwrap();
        let server = spawn_ss_server(
            server_listener,
            Arc::new(DirectConnector::default()),
            server_config,
            2,
        );
        let relay_listener = listener().await;
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_config = Shadowsocks2022RelayConfig::new(
            method,
            &relay_key,
            [relay_destination(method, &master_key, server_addr)],
        )
        .unwrap();
        let relay = spawn_relay_server(
            relay_listener,
            Arc::new(DirectConnector::default()),
            relay_config,
            2,
        );

        for (index, (user_key, label)) in [
            (user_one_key.as_str(), "user one"),
            (user_two_key.as_str(), "user two"),
        ]
        .into_iter()
        .enumerate()
        {
            let client_key = format!("{relay_key}:{master_key}:{user_key}");
            let mut client = connect_shadowsocks_2022(
                TcpStream::connect(relay_addr).await.unwrap(),
                method,
                &client_key,
                tcp_destination(target_addr),
            )
            .await
            .unwrap();
            let payload = format!("{label}-{index}").into_bytes();
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            timeout(WAIT, client.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, payload);
        }
        assert!(join(relay).await.iter().all(Result::is_ok));
        assert!(join(server).await.iter().all(Result::is_ok));
        let echoed = join(echo).await;
        assert_eq!(echoed.len(), 2);
        assert_eq!(echoed[0], b"user one-0");
        assert_eq!(echoed[1], b"user two-1");
    }

    // Unknown inner user: the relay accepts its outer EIH (destination key is
    // the master PSK) and dials the multi-user next hop, which rejects EIH2.
    let method = aes128();
    let relay_key = key_string(0x41, 16);
    let master_key = key_string(0x42, 16);
    let user_key = key_string(0x43, 16);
    let user = Shadowsocks2022User::from_key(method, &user_key).unwrap();
    let final_config =
        Shadowsocks2022ServerConfig::new_multi_user(method, &master_key, [user]).unwrap();
    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        final_config,
        1,
    );
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_connector = Arc::new(RecordingConnector::new());
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &master_key, server_addr)],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::clone(&relay_connector),
        relay_config,
        1,
    );
    let unknown_user = key_string(0x99, 16);
    let client_key = format!("{relay_key}:{master_key}:{unknown_user}");
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(relay_addr).await.unwrap(),
        method,
        &client_key,
        tcp_destination("127.0.0.1:9".parse().unwrap()),
    )
    .await
    .unwrap();
    let mut received = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut received)).await;
    assert!(received.is_empty());
    assert_eq!(relay_connector.calls(), 1);
    assert_eq!(relay_connector.seen(), vec![tcp_destination(server_addr)]);
    let server_results = join(server).await;
    assert!(matches!(
        server_results[0],
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::InvalidRequest
        ))
    ));
    let _ = timeout(WAIT, relay).await;

    // Wrong master key: outer EIH does not match any configured destination,
    // so the relay rejects locally without dialing the next hop.
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_connector = Arc::new(RecordingConnector::new());
    let wrong_master = key_string(0x98, 16);
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &master_key, server_addr)],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::clone(&relay_connector),
        relay_config,
        1,
    );
    let client_key = format!("{relay_key}:{wrong_master}:{user_key}");
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(relay_addr).await.unwrap(),
        method,
        &client_key,
        tcp_destination("127.0.0.1:9".parse().unwrap()),
    )
    .await
    .unwrap();
    let mut received = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut received)).await;
    assert!(received.is_empty());
    assert_eq!(relay_connector.calls(), 0);
    let relay_results = join(relay).await;
    assert!(matches!(
        relay_results[0],
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::InvalidRequest
        ))
    ));
}

#[tokio::test]
async fn tcp_relay_timestamp_and_replay_rejected_at_next_hop() {
    let method = aes128();
    let relay_psk = vec![0x51u8; 16];
    let final_psk = vec![0x52u8; 16];
    let relay_key = b64(&relay_psk);
    let final_key = b64(&final_psk);
    let now = unix_timestamp();

    for timestamp in [now.saturating_sub(60), now + 60] {
        let server_listener = listener().await;
        let server_addr = server_listener.local_addr().unwrap();
        let server = spawn_ss_server(
            server_listener,
            Arc::new(DirectConnector::default()),
            Shadowsocks2022ServerConfig::new(method, &final_key).unwrap(),
            1,
        );
        let relay_listener = listener().await;
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_config = Shadowsocks2022RelayConfig::new(
            method,
            &relay_key,
            [relay_destination(method, &final_key, server_addr)],
        )
        .unwrap();
        let relay = spawn_relay_server(
            relay_listener,
            Arc::new(DirectConnector::default()),
            relay_config,
            1,
        );
        let wire = build_raw_tcp_request(
            method,
            &[relay_psk.clone(), final_psk.clone()],
            &tcp_destination("127.0.0.1:9".parse().unwrap()),
            &[0x61u8; 16],
            timestamp,
            &[0u8; 32],
            b"stale",
        );
        let mut client = TcpStream::connect(relay_addr).await.unwrap();
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        let _ = timeout(WAIT, client.read_to_end(&mut received)).await;
        assert!(received.is_empty());
        let server_results = join(server).await;
        assert!(matches!(
            server_results[0],
            Err(ProxyError::Shadowsocks2022(
                Shadowsocks2022Error::BadTimestamp
            ))
        ));
        let _ = timeout(WAIT, relay).await;
    }

    // Replay: the relay forwards both connections (it has no salt filter),
    // while the final server accepts the first salt and rejects the repeat.
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);
    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server_config = Shadowsocks2022ServerConfig::new(method, &final_key).unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        server_config,
        2,
    );
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &final_key, server_addr)],
    )
    .unwrap();
    let relay_connector = Arc::new(RecordingConnector::new());
    let relay = spawn_relay_server(
        relay_listener,
        Arc::clone(&relay_connector),
        relay_config,
        2,
    );
    let wire = build_raw_tcp_request(
        method,
        &[relay_psk, final_psk],
        &tcp_destination(target_addr),
        &[0x62u8; 16],
        unix_timestamp(),
        &[0u8; 8],
        b"replay-data",
    );
    let mut first = TcpStream::connect(relay_addr).await.unwrap();
    first.write_all(&wire).await.unwrap();
    first.shutdown().await.unwrap();
    let mut first_reply = Vec::new();
    timeout(WAIT, first.read_to_end(&mut first_reply))
        .await
        .unwrap()
        .unwrap();
    assert!(!first_reply.is_empty());
    let mut second = TcpStream::connect(relay_addr).await.unwrap();
    second.write_all(&wire).await.unwrap();
    second.shutdown().await.unwrap();
    let mut second_reply = Vec::new();
    timeout(WAIT, second.read_to_end(&mut second_reply))
        .await
        .unwrap()
        .unwrap();
    assert!(second_reply.is_empty());
    assert_eq!(relay_connector.calls(), 2);
    let server_results = join(server).await;
    assert!(server_results[0].is_ok(), "{:?}", server_results[0]);
    assert!(matches!(server_results[1], Err(ProxyError::Authentication)));
    let relay_results = join(relay).await;
    assert!(relay_results.iter().all(Result::is_ok));
    assert_eq!(join(echo).await.len(), 1);
}

#[tokio::test]
async fn tcp_relay_wrong_psk_and_next_hop_down() {
    let method = aes128();
    let relay_key = key_string(0x71, 16);
    let final_key = key_string(0x72, 16);
    let wrong_relay_key = key_string(0x73, 16);
    let other_final_key = key_string(0x74, 16);

    // Unknown destination hash: no dial.
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_connector = Arc::new(RecordingConnector::new());
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(
            method,
            &final_key,
            "127.0.0.1:9".parse().unwrap(),
        )],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::clone(&relay_connector),
        relay_config,
        1,
    );
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(relay_addr).await.unwrap(),
        method,
        &format!("{relay_key}:{wrong_relay_key}"),
        tcp_destination("127.0.0.1:9".parse().unwrap()),
    )
    .await
    .unwrap();
    let mut received = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut received)).await;
    assert!(received.is_empty());
    assert_eq!(relay_connector.calls(), 0);
    let relay_results = join(relay).await;
    assert!(matches!(
        relay_results[0],
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::InvalidRequest
        ))
    ));

    // Destination matches, but the next hop server uses a different final key
    // and rejects the encrypted header after the relay dials it.
    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        Shadowsocks2022ServerConfig::new(method, &other_final_key).unwrap(),
        1,
    );
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_connector = Arc::new(RecordingConnector::new());
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &final_key, server_addr)],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::clone(&relay_connector),
        relay_config,
        1,
    );
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(relay_addr).await.unwrap(),
        method,
        &format!("{relay_key}:{final_key}"),
        tcp_destination("127.0.0.1:9".parse().unwrap()),
    )
    .await
    .unwrap();
    let mut received = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut received)).await;
    assert!(received.is_empty());
    assert_eq!(relay_connector.calls(), 1);
    let server_results = join(server).await;
    assert!(matches!(
        server_results[0],
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::Authentication
        ))
    ));
    let relay_results = join(relay).await;
    assert!(matches!(
        relay_results[0],
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::Authentication
        )) | Err(ProxyError::Io(_))
    ));

    // Next hop down: dial fails and the client sees a closed connection.
    let closed = listener().await;
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &final_key, closed_addr)],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::new(DirectConnector::default()),
        relay_config,
        1,
    );
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(relay_addr).await.unwrap(),
        method,
        &format!("{relay_key}:{final_key}"),
        tcp_destination("127.0.0.1:9".parse().unwrap()),
    )
    .await
    .unwrap();
    let _ = client.write_all(b"unreachable").await;
    let _ = client.shutdown().await;
    let mut received = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut received)).await;
    assert!(received.is_empty());
    let relay_results = join(relay).await;
    assert!(relay_results[0].is_err());
}

#[tokio::test]
async fn tcp_relay_concurrent_early_data_and_banner() {
    let method = aes128();
    let relay_key = key_string(0x81, 16);
    let final_key = key_string(0x82, 16);

    // Four concurrent clients through one relay.
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 4);
    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        Shadowsocks2022ServerConfig::new(method, &final_key).unwrap(),
        4,
    );
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &final_key, server_addr)],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::new(DirectConnector::default()),
        relay_config,
        4,
    );
    let mut tasks = Vec::new();
    for index in 0u8..4 {
        let key = format!("{relay_key}:{final_key}");
        tasks.push(tokio::spawn(async move {
            let mut client = connect_shadowsocks_2022(
                TcpStream::connect(relay_addr).await.unwrap(),
                method,
                &key,
                tcp_destination(target_addr),
            )
            .await
            .unwrap();
            let payload = vec![index; 10_000];
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            timeout(WAIT, client.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, payload);
        }));
    }
    for task in tasks {
        join(task).await;
    }
    assert!(join(relay).await.iter().all(Result::is_ok));
    assert!(join(server).await.iter().all(Result::is_ok));
    assert_eq!(join(echo).await.len(), 4);

    // Early data inside the variable request header passes through the relay.
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1);
    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        Shadowsocks2022ServerConfig::new(method, &final_key).unwrap(),
        1,
    );
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &final_key, server_addr)],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::new(DirectConnector::default()),
        relay_config,
        1,
    );
    let early = b"early through relay";
    let mut client = connect_shadowsocks_2022_with_early_data(
        TcpStream::connect(relay_addr).await.unwrap(),
        method,
        &format!("{relay_key}:{final_key}"),
        tcp_destination(target_addr),
        early,
    )
    .await
    .unwrap();
    let mut early_reply = vec![0u8; early.len()];
    timeout(WAIT, client.read_exact(&mut early_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&early_reply, early);
    client.write_all(b"more").await.unwrap();
    let mut more = [0u8; 4];
    timeout(WAIT, client.read_exact(&mut more))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&more, b"more");
    client.shutdown().await.unwrap();
    let mut tail = Vec::new();
    timeout(WAIT, client.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert!(tail.is_empty());
    assert!(join(server).await[0].is_ok());
    assert!(join(relay).await[0].is_ok());
    join(echo).await;

    // Server-first banner response passes back through the relay root.
    let banner_listener = listener().await;
    let banner_addr = banner_listener.local_addr().unwrap();
    let banner = tokio::spawn(async move {
        let (mut stream, _) = banner_listener.accept().await.unwrap();
        stream.write_all(b"banner-from-target").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut sink = Vec::new();
        let _ = stream.read_to_end(&mut sink).await;
    });
    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        Shadowsocks2022ServerConfig::new(method, &final_key).unwrap(),
        1,
    );
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &final_key, server_addr)],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::new(DirectConnector::default()),
        relay_config,
        1,
    );
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(relay_addr).await.unwrap(),
        method,
        &format!("{relay_key}:{final_key}"),
        tcp_destination(banner_addr),
    )
    .await
    .unwrap();
    let mut received = Vec::new();
    timeout(WAIT, client.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, b"banner-from-target");
    client.shutdown().await.unwrap();
    assert!(join(server).await[0].is_ok());
    assert!(join(relay).await[0].is_ok());
    join(banner).await;
}

#[tokio::test]
async fn tcp_relay_timeouts_and_abort() {
    let method = aes128();
    let relay_key = key_string(0x91, 16);
    let final_key = key_string(0x92, 16);

    // Handshake timeout: client connects and stays silent.
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_connector = Arc::new(RecordingConnector::new());
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(
            method,
            &final_key,
            "127.0.0.1:9".parse().unwrap(),
        )],
    )
    .unwrap()
    .with_handshake_timeout(Duration::from_millis(100));
    let relay = spawn_relay_server(
        relay_listener,
        Arc::clone(&relay_connector),
        relay_config,
        1,
    );
    let _silent = TcpStream::connect(relay_addr).await.unwrap();
    let results = join(relay).await;
    assert!(matches!(
        results[0],
        Err(ProxyError::Timeout("Shadowsocks 2022 relay handshake"))
    ));
    assert_eq!(relay_connector.calls(), 0);

    // Relay timeout: next hop accepts and holds the stream open.
    let raw_target = listener().await;
    let raw_target_addr = raw_target.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let (mut stream, _) = raw_target.accept().await.unwrap();
        let mut buffer = [0u8; 1024];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &final_key, raw_target_addr)],
    )
    .unwrap()
    .with_handshake_timeout(Duration::from_secs(1))
    .with_relay_timeout(Duration::from_millis(150));
    let relay = spawn_relay_server(
        relay_listener,
        Arc::new(DirectConnector::default()),
        relay_config,
        1,
    );
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(relay_addr).await.unwrap(),
        method,
        &format!("{relay_key}:{final_key}"),
        tcp_destination("127.0.0.1:9".parse().unwrap()),
    )
    .await
    .unwrap();
    let results = join(relay).await;
    assert!(matches!(results[0], Err(ProxyError::Timeout("relay"))));
    join(hold).await;
    let mut tail = [0u8; 1];
    let _ = timeout(Duration::from_secs(1), client.read(&mut tail)).await;

    // Aborting the handler closes both connections.
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1);
    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        Shadowsocks2022ServerConfig::new(method, &final_key).unwrap(),
        1,
    );
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(method, &final_key, server_addr)],
    )
    .unwrap()
    .with_handshake_timeout(Duration::from_secs(5));
    let handler = tokio::spawn(async move {
        let (stream, _) = proxy.accept().await.unwrap();
        handle_shadowsocks_2022_relay(stream, Arc::new(DirectConnector::default()), &config).await
    });
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(proxy_addr).await.unwrap(),
        method,
        &format!("{relay_key}:{final_key}"),
        tcp_destination(target_addr),
    )
    .await
    .unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    timeout(WAIT, client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"ping");
    handler.abort();
    let error = timeout(WAIT, handler).await.unwrap().unwrap_err();
    assert!(error.is_cancelled());
    let mut bytes = [0u8; 16];
    let read = timeout(WAIT, client.read(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
    let _ = timeout(WAIT, server).await;
    let _ = timeout(WAIT, echo).await;
}

#[tokio::test]
async fn tcp_relay_accept_loop_serves_multiple_and_aborts() {
    let method = aes128();
    let relay_key = key_string(0xa1, 16);
    let final_key = key_string(0xa2, 16);
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 2);
    let server_listener = listener().await;
    let server_addr = server_listener.local_addr().unwrap();
    let server = spawn_ss_server(
        server_listener,
        Arc::new(DirectConnector::default()),
        Shadowsocks2022ServerConfig::new(method, &final_key).unwrap(),
        2,
    );
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let config = Arc::new(
        Shadowsocks2022RelayConfig::new(
            method,
            &relay_key,
            [relay_destination(method, &final_key, server_addr)],
        )
        .unwrap(),
    );
    let serve = tokio::spawn(serve_shadowsocks_2022_relay(
        relay_listener,
        Arc::new(DirectConnector::default()),
        config,
    ));
    for index in 0u8..2 {
        let mut client = connect_shadowsocks_2022(
            TcpStream::connect(relay_addr).await.unwrap(),
            method,
            &format!("{relay_key}:{final_key}"),
            tcp_destination(target_addr),
        )
        .await
        .unwrap();
        let payload = vec![index; 2000];
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        timeout(WAIT, client.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload);
    }
    join(echo).await;
    assert!(join(server).await.iter().all(Result::is_ok));
    serve.abort();
    let error = timeout(WAIT, serve).await.unwrap().unwrap_err();
    assert!(error.is_cancelled());
}

#[tokio::test]
async fn tcp_relay_go_golden_multi_key_forwarding() {
    let method = aes128();
    let relay_psk = hex_bytes(S2022_PSK16);
    let dest_psk = hex_bytes(S2022_NEXT_PSK16);
    let relay_key = b64(&relay_psk);
    let dest_key = b64(&dest_psk);
    let wire = hex_bytes(SS2022_TCP_REQ_AES128_MULTI_WIRE);

    let capture_listener = listener().await;
    let capture_addr = capture_listener.local_addr().unwrap();
    let capture = tokio::spawn(async move {
        let (mut stream, _) = capture_listener.accept().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        let _ = stream.shutdown().await;
        received
    });
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [Shadowsocks2022RelayDestination::from_key(
            method,
            &dest_key,
            tcp_destination(capture_addr),
        )
        .unwrap()],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::new(DirectConnector::default()),
        config,
        1,
    );
    let mut client = TcpStream::connect(relay_addr).await.unwrap();
    client.write_all(&wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await;
    let forwarded = join(capture).await;
    let mut expected = Vec::new();
    expected.extend_from_slice(&wire[..16]);
    expected.extend_from_slice(&wire[32..]);
    assert_eq!(forwarded, expected);
    let decoded = decode_client_request(
        method,
        &dest_psk,
        &forwarded,
        SS2022_TCP_REQ_AES128_MULTI_TIMESTAMP as i64,
    )
    .unwrap();
    assert_eq!(
        decoded.destination,
        tcp_destination("127.0.0.1:8388".parse().unwrap())
    );
    assert_eq!(
        decoded.early_data,
        SS2022_TCP_REQ_AES128_MULTI_EARLY.as_bytes()
    );
    assert_eq!(decoded.padding_len, SS2022_TCP_REQ_AES128_MULTI_PADDING_LEN);
    assert_eq!(decoded.var_header_len, SS2022_TCP_REQ_AES128_MULTI_VAR_LEN);
    assert!(join(relay).await[0].is_ok());
}

#[tokio::test]
async fn tcp_relay_fragmented_handshake_single_write_forwarding() {
    let method = aes128();
    let relay_psk = hex_bytes(S2022_PSK16);
    let dest_psk = hex_bytes(S2022_NEXT_PSK16);
    let relay_key = b64(&relay_psk);
    let dest_key = b64(&dest_psk);
    let wire = hex_bytes(SS2022_TCP_REQ_AES128_MULTI_WIRE);

    let capture_listener = listener().await;
    let capture_addr = capture_listener.local_addr().unwrap();
    let capture = tokio::spawn(async move {
        let (mut stream, _) = capture_listener.accept().await.unwrap();
        let mut first = vec![0u8; 4096];
        let first_read = timeout(WAIT, stream.read(&mut first))
            .await
            .unwrap()
            .unwrap();
        first.truncate(first_read);
        let mut rest = Vec::new();
        timeout(WAIT, stream.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        let _ = stream.shutdown().await;
        first.extend_from_slice(&rest);
        (first_read, first)
    });
    let relay_listener = listener().await;
    let relay_addr = relay_listener.local_addr().unwrap();
    let config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [Shadowsocks2022RelayDestination::from_key(
            method,
            &dest_key,
            tcp_destination(capture_addr),
        )
        .unwrap()],
    )
    .unwrap();
    let relay = spawn_relay_server(
        relay_listener,
        Arc::new(DirectConnector::default()),
        config,
        1,
    );

    // Send salt, EIH and the rest in separate writes with pauses so the
    // relay's read loop sees a fragmented handshake. The forwarded handshake
    // must still arrive as one initial write containing at least salt+fixed.
    let mut client = TcpStream::connect(relay_addr).await.unwrap();
    client.write_all(&wire[..16]).await.unwrap();
    client.flush().await.unwrap();
    sleep(Duration::from_millis(5)).await;
    client.write_all(&wire[16..32]).await.unwrap();
    client.flush().await.unwrap();
    sleep(Duration::from_millis(5)).await;
    client.write_all(&wire[32..]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await;
    let (first_read, forwarded) = join(capture).await;
    let mut expected = Vec::new();
    expected.extend_from_slice(&wire[..16]);
    expected.extend_from_slice(&wire[32..]);
    assert_eq!(forwarded, expected);
    // The first forwarded write starts with salt + fixed ciphertext, matching
    // the Go downstream single-read handshake expectation.
    assert!(
        first_read >= 16 + 27,
        "first forwarded read was only {first_read} bytes"
    );
    assert!(join(relay).await[0].is_ok());
}

#[test]
fn relay_proto_configs_and_errors() {
    let relay_psk = hex_bytes(S2022_PSK16);
    let dest_psk = hex_bytes(S2022_NEXT_PSK16);
    let relay_key = b64(&relay_psk);
    let dest_key = b64(&dest_psk);
    let relay_proto = proto::RelayServerConfig {
        method: METHOD_AES_128_GCM.to_owned(),
        key: relay_key.clone(),
        destinations: vec![
            proto::RelayDestination {
                key: dest_key.clone(),
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                }),
                port: 8388,
                email: "hop@example.com".to_owned(),
                level: 5,
            },
            proto::RelayDestination {
                key: dest_key.clone(),
                address: Some(IpOrDomain {
                    address: Some(ip_or_domain::Address::Domain("example.com".to_owned())),
                }),
                port: 443,
                email: String::new(),
                level: 0,
            },
        ],
        network: vec![],
    };
    let config = Shadowsocks2022RelayConfig::try_from(&relay_proto).unwrap();
    assert_eq!(config.method(), aes128());
    assert_eq!(config.destination_count(), 2);
    let destinations = config.destinations();
    assert_eq!(
        destinations[0].destination(),
        &tcp_destination("127.0.0.1:8388".parse().unwrap())
    );
    assert_eq!(destinations[0].email.as_deref(), Some("hop@example.com"));
    assert_eq!(destinations[0].level, 5);
    assert_eq!(destinations[0].psk_hash(), &derive_user_psk_hash(&dest_psk));
    assert_eq!(
        destinations[1].destination(),
        &Destination::new(
            Network::Tcp,
            Address::parse_host("example.com").unwrap(),
            Port::new(443),
        )
        .unwrap()
    );
    assert_eq!(destinations[1].email, None);
    let rendered = format!("{config:?} {:?}", destinations[0]);
    assert!(!rendered.contains(&relay_key));
    assert!(!rendered.contains(&dest_key));
    assert!(!rendered.contains("AAECAwQFBgcICQoLDA0ODw"));

    let with_timeouts = config
        .clone()
        .with_handshake_timeout(Duration::from_millis(50))
        .with_relay_timeout(Duration::from_millis(75));
    assert_eq!(with_timeouts.handshake_timeout, Duration::from_millis(50));
    assert_eq!(with_timeouts.relay_timeout, Duration::from_millis(75));
    assert_eq!(config.destinations().len(), 2);

    let chacha_proto = proto::RelayServerConfig {
        method: METHOD_CHACHA20_POLY1305.to_owned(),
        key: b64(&[0u8; 32]),
        destinations: vec![],
        network: vec![],
    };
    assert!(matches!(
        Shadowsocks2022RelayConfig::try_from(&chacha_proto),
        Err(Shadowsocks2022ConfigError::RelayChaCha)
    ));
    let bad_method = proto::RelayServerConfig {
        method: "not-a-method".to_owned(),
        ..relay_proto.clone()
    };
    assert!(matches!(
        Shadowsocks2022RelayConfig::try_from(&bad_method),
        Err(Shadowsocks2022ConfigError::Protocol(
            Shadowsocks2022Error::UnsupportedMethod(_)
        ))
    ));
    let bad_relay_key = proto::RelayServerConfig {
        key: "bad-psk".to_owned(),
        ..relay_proto.clone()
    };
    assert!(matches!(
        Shadowsocks2022RelayConfig::try_from(&bad_relay_key),
        Err(Shadowsocks2022ConfigError::Protocol(
            Shadowsocks2022Error::BadKey
        ))
    ));
    let missing_address = proto::RelayServerConfig {
        destinations: vec![proto::RelayDestination {
            key: dest_key.clone(),
            address: None,
            port: 8388,
            email: String::new(),
            level: 0,
        }],
        ..relay_proto.clone()
    };
    assert!(matches!(
        Shadowsocks2022RelayConfig::try_from(&missing_address),
        Err(Shadowsocks2022ConfigError::MissingAddress)
    ));
    let zero_port = proto::RelayServerConfig {
        destinations: vec![proto::RelayDestination {
            key: dest_key.clone(),
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
            }),
            port: 0,
            email: String::new(),
            level: 0,
        }],
        ..relay_proto.clone()
    };
    assert!(matches!(
        Shadowsocks2022RelayConfig::try_from(&zero_port),
        Err(Shadowsocks2022ConfigError::InvalidPort(0))
    ));
    let large_port = proto::RelayServerConfig {
        destinations: vec![proto::RelayDestination {
            key: dest_key.clone(),
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
            }),
            port: 70_000,
            email: String::new(),
            level: 0,
        }],
        ..relay_proto.clone()
    };
    assert!(matches!(
        Shadowsocks2022RelayConfig::try_from(&large_port),
        Err(Shadowsocks2022ConfigError::InvalidPort(70_000))
    ));
    let bad_ip = proto::RelayServerConfig {
        destinations: vec![proto::RelayDestination {
            key: dest_key.clone(),
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![1, 2, 3])),
            }),
            port: 8388,
            email: String::new(),
            level: 0,
        }],
        ..relay_proto.clone()
    };
    assert!(matches!(
        Shadowsocks2022RelayConfig::try_from(&bad_ip),
        Err(Shadowsocks2022ConfigError::InvalidIpLength(3))
    ));
    let bad_dest_key = proto::RelayServerConfig {
        destinations: vec![proto::RelayDestination {
            key: "bad-psk".to_owned(),
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
            }),
            port: 8388,
            email: String::new(),
            level: 0,
        }],
        ..relay_proto.clone()
    };
    assert!(matches!(
        Shadowsocks2022RelayConfig::try_from(&bad_dest_key),
        Err(Shadowsocks2022ConfigError::Protocol(
            Shadowsocks2022Error::BadKey
        ))
    ));
    assert!(matches!(
        Shadowsocks2022ServerConfig::try_from(&relay_proto),
        Err(Shadowsocks2022ConfigError::RelayUnsupported)
    ));

    // Programmatic constructors validate keys/methods.
    assert!(matches!(
        Shadowsocks2022RelayConfig::new(chacha(), &b64(&[0u8; 32]), Vec::new()),
        Err(Shadowsocks2022ConfigError::RelayChaCha)
    ));
    assert!(matches!(
        Shadowsocks2022RelayConfig::new(
            aes128(),
            &b64(&[0u8; 15]),
            [relay_destination(
                aes128(),
                &dest_key,
                "127.0.0.1:1".parse().unwrap()
            )]
        ),
        Err(Shadowsocks2022ConfigError::Protocol(
            Shadowsocks2022Error::BadKey
        ))
    ));
    let dest = tcp_destination("127.0.0.1:1".parse().unwrap());
    assert!(matches!(
        Shadowsocks2022RelayDestination::from_psk(aes128(), vec![0u8; 15], dest.clone()),
        Err(Shadowsocks2022Error::InvalidKeyLength {
            expected: 16,
            actual: 15
        })
    ));
    let destination = Shadowsocks2022RelayDestination::from_psk(aes128(), dest_psk.clone(), dest)
        .unwrap()
        .with_email("dest@example.com")
        .with_level(7);
    assert_eq!(destination.email.as_deref(), Some("dest@example.com"));
    assert_eq!(destination.level, 7);
    assert_eq!(destination.psk_hash(), &derive_user_psk_hash(&dest_psk));

    // Client multi-key chains are accepted for AES and rejected for ChaCha.
    let client_config =
        Shadowsocks2022ClientConfig::from_key(aes128(), &format!("{relay_key}:{dest_key}"))
            .unwrap();
    assert_eq!(client_config.psk_count(), 2);
    assert_eq!(client_config.final_psk(), Some(dest_psk.as_slice()));
    assert!(matches!(
        Shadowsocks2022ClientConfig::from_key(
            chacha(),
            &format!("{}:{}", b64(&[1u8; 32]), b64(&[2u8; 32]))
        ),
        Err(Shadowsocks2022Error::MultiKeyChaCha)
    ));
}

#[tokio::test]
async fn tcp_relay_malformed_and_fuzz_prefixes_no_panic() {
    let method = aes128();
    let relay_psk = hex_bytes(S2022_PSK16);
    let next_psk = hex_bytes(S2022_NEXT_PSK16);
    let relay_key = b64(&relay_psk);
    let final_key = b64(&next_psk);
    let config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [relay_destination(
            method,
            &final_key,
            "127.0.0.1:9".parse().unwrap(),
        )],
    )
    .unwrap();
    let golden = hex_bytes(SS2022_TCP_REQ_AES128_MULTI_WIRE);

    // Truncated prefixes shorter than salt + EIH + fixed ciphertext never dial.
    for length in [0usize, 1, 15, 16, 17, 31, 32, 33, 48, 58] {
        let prefix = golden.get(..length).unwrap_or_default();
        let (reply, result, calls) = run_relay_rejected(config.clone(), prefix).await;
        assert!(result.is_err(), "prefix {length}");
        assert_eq!(calls, 0, "prefix {length}");
        assert!(reply.is_empty(), "prefix {length}");
    }

    // Garbage bytes of different sizes and a corrupted outer EIH never dial.
    for seed in 0u8..6 {
        let garbage: Vec<u8> = (0..(seed as usize * 137 + 7))
            .map(|index| (index as u8).wrapping_mul(37).wrapping_add(seed))
            .collect();
        let (reply, result, calls) = run_relay_rejected(config.clone(), &garbage).await;
        assert!(result.is_err());
        assert_eq!(calls, 0);
        assert!(reply.is_empty());
    }
    let mut corrupted = golden.clone();
    corrupted[20] ^= 0x40;
    let (reply, result, calls) = run_relay_rejected(config.clone(), &corrupted).await;
    assert!(result.is_err());
    assert_eq!(calls, 0);
    assert!(reply.is_empty());

    // Valid outer EIH but corrupted encrypted fixed/variable header is
    // forwarded to the next hop and fails there without panicking.
    for index in [32usize, 40, 60, 120] {
        let mut mutated = golden.clone();
        mutated[index] ^= 0x01;
        let sink = listener().await;
        let sink_addr = sink.local_addr().unwrap();
        let sink_task = tokio::spawn(async move {
            let (mut stream, _) = sink.accept().await.unwrap();
            let mut buffer = [0u8; 256];
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let mutated_config = Shadowsocks2022RelayConfig::new(
            method,
            &relay_key,
            [relay_destination(method, &final_key, sink_addr)],
        )
        .unwrap();
        let connector = Arc::new(RecordingConnector::new());
        let proxy = listener().await;
        let address = proxy.local_addr().unwrap();
        let relay = spawn_relay_server(proxy, Arc::clone(&connector), mutated_config, 1);
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&mutated).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let _ = timeout(WAIT, client.read_to_end(&mut reply)).await;
        assert!(reply.is_empty());
        assert_eq!(connector.calls(), 1);
        let _ = timeout(WAIT, relay).await;
        join(sink_task).await;
    }
}

#[test]
fn udp_relay_go_golden_forwarding_and_malformed_packets() {
    let method = aes128();
    let relay_psk = hex_bytes(S2022_PSK16);
    let dest_psk = hex_bytes(S2022_NEXT_PSK16);
    let relay_key = b64(&relay_psk);
    let dest_key = b64(&dest_psk);
    let destination = udp_destination("127.0.0.1:5353".parse().unwrap());
    let config = Shadowsocks2022RelayConfig::new(
        method,
        &relay_key,
        [
            Shadowsocks2022RelayDestination::from_key(method, &dest_key, destination.clone())
                .unwrap(),
        ],
    )
    .unwrap();
    let wire = hex_bytes(SS2022_UDP_CLIENT_AES128_MULTI_WIRE);
    let mut output = Vec::new();
    let rewritten = rewrite_shadowsocks_2022_relay_udp_packet(&config, &wire, &mut output)
        .unwrap()
        .unwrap();
    assert_eq!(
        rewritten.session_id,
        SS2022_UDP_CLIENT_AES128_MULTI_SESSION_ID
    );
    assert_eq!(rewritten.destination.destination(), &destination);
    assert_eq!(output.len(), wire.len() - 16);
    assert_eq!(&output[16..], &wire[32..]);
    let decoded = decode_client_udp_packet(
        method,
        &dest_psk,
        &output,
        SS2022_UDP_CLIENT_AES128_MULTI_TIMESTAMP as i64,
    )
    .unwrap();
    assert_eq!(
        decoded.session_id,
        SS2022_UDP_CLIENT_AES128_MULTI_SESSION_ID
    );
    assert_eq!(decoded.packet_id, SS2022_UDP_CLIENT_AES128_MULTI_PACKET_ID);
    assert_eq!(
        decoded.payload,
        SS2022_UDP_CLIENT_AES128_MULTI_PAYLOAD.as_bytes()
    );
    assert_eq!(decoded.destination, destination);

    // Short packets and unknown hashes are silently dropped with `output`
    // unchanged (matching Go relay UDP).
    for length in 0..32 {
        let mut output = Vec::new();
        let result =
            rewrite_shadowsocks_2022_relay_udp_packet(&config, &wire[..length], &mut output)
                .unwrap();
        assert!(result.is_none(), "length {length}");
        assert!(output.is_empty());
    }
    let wrong_config = Shadowsocks2022RelayConfig::new(
        method,
        &b64(&[0x77u8; 16]),
        [
            Shadowsocks2022RelayDestination::from_key(method, &dest_key, destination.clone())
                .unwrap(),
        ],
    )
    .unwrap();
    let mut output = Vec::new();
    assert!(
        rewrite_shadowsocks_2022_relay_udp_packet(&wrong_config, &wire, &mut output)
            .unwrap()
            .is_none()
    );
    assert!(output.is_empty());

    // Garbage/mutations never panic; successful rewrites preserve the body
    // and decrypt only under the destination key.
    for seed in 0u8..8 {
        let garbage: Vec<u8> = (0..(seed as usize * 31 + 32))
            .map(|index| (index as u8).wrapping_mul(53).wrapping_add(seed))
            .collect();
        let mut output = Vec::new();
        let result =
            rewrite_shadowsocks_2022_relay_udp_packet(&config, &garbage, &mut output).unwrap();
        assert!(result.is_none());
        assert!(output.is_empty());
    }
    for index in [0usize, 15, 16, 20, 31, 32, 50] {
        let mut mutated = wire.clone();
        mutated[index] ^= 0x80;
        let mut output = Vec::new();
        let result =
            rewrite_shadowsocks_2022_relay_udp_packet(&config, &mutated, &mut output).unwrap();
        if let Some(_rewritten) = result {
            assert_eq!(output.len(), mutated.len() - 16);
            assert_eq!(&output[16..], &mutated[32..]);
            let _ = decode_client_udp_packet(
                method,
                &dest_psk,
                &output,
                SS2022_UDP_CLIENT_AES128_MULTI_TIMESTAMP as i64,
            );
        } else {
            assert!(output.is_empty());
        }
    }
}

#[tokio::test]
async fn udp_relay_end_to_end_aes_multihop_multiuser_and_replay() {
    // Single-hop relay for both AES methods.
    for (method, key_len) in [(aes128(), 16usize), (aes256(), 32usize)] {
        let relay_key = key_string(0xb1, key_len);
        let final_key = key_string(0xb2, key_len);
        let (echo_addr, echo) = spawn_udp_echo().await;
        let echo_target = udp_destination(echo_addr);

        let final_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let final_addr = final_socket.local_addr().unwrap();
        let final_config = Arc::new(Shadowsocks2022ServerConfig::new(method, &final_key).unwrap());
        let final_server = tokio::spawn(serve_shadowsocks_2022_udp(
            final_socket,
            Arc::new(DirectUdpConnector::new()),
            final_config,
        ));
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_socket.local_addr().unwrap();
        let relay_config = Arc::new(
            Shadowsocks2022RelayConfig::new(
                method,
                &relay_key,
                [Shadowsocks2022RelayDestination::from_key(
                    method,
                    &final_key,
                    udp_destination(final_addr),
                )
                .unwrap()],
            )
            .unwrap(),
        );
        let relay = tokio::spawn(serve_shadowsocks_2022_relay_udp(
            relay_socket,
            Arc::new(DirectUdpConnector::new()),
            relay_config,
        ));
        let client = connect_shadowsocks_udp_2022(
            method,
            &format!("{relay_key}:{final_key}"),
            udp_destination(relay_addr),
        )
        .await
        .unwrap();
        let payload = b"udp relay payload";
        client.send_packet(&echo_target, payload).await.unwrap();
        let mut buffer = [0u8; 128];
        let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..size], payload);
        assert_eq!(source, echo_target);
        relay.abort();
        final_server.abort();
        echo.abort();
        let _ = relay.await;
        let _ = final_server.await;
        let _ = echo.await;
    }

    // Two relay hops for UDP (multi-hop EIH rewrite chain).
    let method = aes128();
    let relay_one_key = key_string(0xc1, 16);
    let relay_two_key = key_string(0xc2, 16);
    let final_key = key_string(0xc3, 16);
    let (echo_addr, echo) = spawn_udp_echo().await;
    let echo_target = udp_destination(echo_addr);
    let final_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let final_addr = final_socket.local_addr().unwrap();
    let final_server = tokio::spawn(serve_shadowsocks_2022_udp(
        final_socket,
        Arc::new(DirectUdpConnector::new()),
        Arc::new(Shadowsocks2022ServerConfig::new(method, &final_key).unwrap()),
    ));
    let relay_two_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_two_addr = relay_two_socket.local_addr().unwrap();
    let relay_two_config = Arc::new(
        Shadowsocks2022RelayConfig::new(
            method,
            &relay_two_key,
            [Shadowsocks2022RelayDestination::from_key(
                method,
                &final_key,
                udp_destination(final_addr),
            )
            .unwrap()],
        )
        .unwrap(),
    );
    let relay_two = tokio::spawn(serve_shadowsocks_2022_relay_udp(
        relay_two_socket,
        Arc::new(DirectUdpConnector::new()),
        relay_two_config,
    ));
    let relay_one_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_one_addr = relay_one_socket.local_addr().unwrap();
    let relay_one_config = Arc::new(
        Shadowsocks2022RelayConfig::new(
            method,
            &relay_one_key,
            [Shadowsocks2022RelayDestination::from_key(
                method,
                &relay_two_key,
                udp_destination(relay_two_addr),
            )
            .unwrap()],
        )
        .unwrap(),
    );
    let relay_one = tokio::spawn(serve_shadowsocks_2022_relay_udp(
        relay_one_socket,
        Arc::new(DirectUdpConnector::new()),
        relay_one_config,
    ));
    let client = connect_shadowsocks_udp_2022(
        method,
        &format!("{relay_one_key}:{relay_two_key}:{final_key}"),
        udp_destination(relay_one_addr),
    )
    .await
    .unwrap();
    client
        .send_packet(&echo_target, b"multi-hop udp")
        .await
        .unwrap();
    let mut buffer = [0u8; 128];
    let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"multi-hop udp");
    assert_eq!(source, echo_target);
    relay_one.abort();
    relay_two.abort();
    final_server.abort();
    echo.abort();
    let _ = relay_one.await;
    let _ = relay_two.await;
    let _ = final_server.await;
    let _ = echo.await;

    // Multi-user next hop EIH: relay destination key is the master PSK.
    let master_key = key_string(0xd2, 16);
    let user_key = key_string(0xd3, 16);
    let relay_key = key_string(0xd1, 16);
    let user = Shadowsocks2022User::from_key(method, &user_key)
        .unwrap()
        .with_email("u1@example.com");
    let (echo_addr, echo) = spawn_udp_echo().await;
    let echo_target = udp_destination(echo_addr);
    let final_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let final_addr = final_socket.local_addr().unwrap();
    let final_config =
        Arc::new(Shadowsocks2022ServerConfig::new_multi_user(method, &master_key, [user]).unwrap());
    let final_server = tokio::spawn(serve_shadowsocks_2022_udp(
        final_socket,
        Arc::new(DirectUdpConnector::new()),
        final_config,
    ));
    let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    let relay_config = Arc::new(
        Shadowsocks2022RelayConfig::new(
            method,
            &relay_key,
            [Shadowsocks2022RelayDestination::from_key(
                method,
                &master_key,
                udp_destination(final_addr),
            )
            .unwrap()],
        )
        .unwrap(),
    );
    let relay = tokio::spawn(serve_shadowsocks_2022_relay_udp(
        relay_socket,
        Arc::new(DirectUdpConnector::new()),
        relay_config,
    ));
    let client = connect_shadowsocks_udp_2022(
        method,
        &format!("{relay_key}:{master_key}:{user_key}"),
        udp_destination(relay_addr),
    )
    .await
    .unwrap();
    client
        .send_packet(&echo_target, b"multi-user udp")
        .await
        .unwrap();
    let mut buffer = [0u8; 128];
    let (size, source) = timeout(WAIT, client.recv_packet(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"multi-user udp");
    assert_eq!(source, echo_target);
    relay.abort();
    final_server.abort();
    echo.abort();
    let _ = relay.await;
    let _ = final_server.await;
    let _ = echo.await;

    // Stale timestamp and replayed packet ID through the relay are dropped by
    // the next-hop server (relay UDP does not validate timestamps itself).
    let relay_psk = vec![0xe1u8; 16];
    let final_psk = vec![0xe2u8; 16];
    let relay_key = b64(&relay_psk);
    let final_key = b64(&final_psk);
    let (echo_addr, echo) = spawn_udp_echo().await;
    let echo_target = udp_destination(echo_addr);
    let final_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let final_addr = final_socket.local_addr().unwrap();
    let final_server = tokio::spawn(serve_shadowsocks_2022_udp(
        final_socket,
        Arc::new(DirectUdpConnector::new()),
        Arc::new(Shadowsocks2022ServerConfig::new(method, &final_key).unwrap()),
    ));
    let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    let relay_config = Arc::new(
        Shadowsocks2022RelayConfig::new(
            method,
            &relay_key,
            [Shadowsocks2022RelayDestination::from_key(
                method,
                &final_key,
                udp_destination(final_addr),
            )
            .unwrap()],
        )
        .unwrap(),
    );
    let relay = tokio::spawn(serve_shadowsocks_2022_relay_udp(
        relay_socket,
        Arc::new(DirectUdpConnector::new()),
        relay_config,
    ));
    let raw_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let session_id = 0x1122_3344_5566_7788u64;
    let psk_list = vec![relay_psk.clone(), final_psk.clone()];
    let mut stale_wire = Vec::new();
    encode_client_udp_packet(
        method,
        &psk_list,
        session_id,
        7,
        unix_timestamp().saturating_sub(60),
        &[],
        &echo_target,
        b"stale udp",
        None,
        &mut stale_wire,
    )
    .unwrap();
    raw_socket.send_to(&stale_wire, relay_addr).await.unwrap();
    let mut raw_buffer = [0u8; 256];
    assert!(
        timeout(NEGATIVE_WAIT, raw_socket.recv_from(&mut raw_buffer))
            .await
            .is_err()
    );

    let timestamp = unix_timestamp();
    let mut wire = Vec::new();
    encode_client_udp_packet(
        method,
        &psk_list,
        session_id,
        8,
        timestamp,
        &[],
        &echo_target,
        b"valid udp",
        None,
        &mut wire,
    )
    .unwrap();
    raw_socket.send_to(&wire, relay_addr).await.unwrap();
    let (size, _) = timeout(WAIT, raw_socket.recv_from(&mut raw_buffer))
        .await
        .unwrap()
        .unwrap();
    let decoded = decode_server_udp_packet(
        method,
        &final_psk,
        &raw_buffer[..size],
        session_id,
        unix_timestamp() as i64,
    )
    .unwrap();
    assert_eq!(decoded.payload, b"valid udp");
    assert_eq!(decoded.destination, echo_target);

    raw_socket.send_to(&wire, relay_addr).await.unwrap();
    assert!(
        timeout(NEGATIVE_WAIT, raw_socket.recv_from(&mut raw_buffer))
            .await
            .is_err()
    );
    relay.abort();
    final_server.abort();
    echo.abort();
    let _ = relay.await;
    let _ = final_server.await;
    let _ = echo.await;
}
