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
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use vectors::{
    S2022_PSK16, S2022_PSK16_B64, S2022_PSK32_B64, S2022_SALT16, SS2022_TCP_REQ_AES128_TIMESTAMP,
    SS2022_TCP_REQ_AES128_VAR_LEN, SS2022_TCP_REQ_AES128_WIRE, SS2022_TCP_RESP_AES128_INITIAL_LEN,
    SS2022_TCP_RESP_AES128_WIRE,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        common::{
            net::{IpOrDomain, ip_or_domain},
            protocol::User,
        },
        proxy::shadowsocks_2022 as proto,
    },
};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, ProxyError,
    shadowsocks_2022::{
        CipherMethod, METHOD_AES_128_GCM, METHOD_AES_256_GCM, METHOD_CHACHA20_POLY1305,
        Shadowsocks2022ClientConfig, Shadowsocks2022ConfigError, Shadowsocks2022Error,
        Shadowsocks2022ServerConfig, Shadowsocks2022User, connect_shadowsocks_2022,
        connect_shadowsocks_2022_with_config, connect_shadowsocks_2022_with_early_data,
        decode_client_fixed_header, decode_server_fixed_header, encode_client_request,
        handle_shadowsocks_2022, serve_shadowsocks_2022,
    },
};

const WAIT: Duration = Duration::from_secs(5);
const KEY16_B64: &str = S2022_PSK16_B64;
const KEY32_B64: &str = S2022_PSK32_B64;

fn hex_bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn key16() -> Vec<u8> {
    hex_bytes(S2022_PSK16)
}

fn key16_b64(bytes: &[u8]) -> String {
    xrustcore_util::base64::STANDARD.encode(bytes)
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

fn spawn_server<C>(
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

struct RecordingConnector {
    seen: Mutex<Vec<Destination>>,
    calls: AtomicUsize,
    target: SocketAddr,
}

impl RecordingConnector {
    fn new(target: SocketAddr) -> Self {
        Self {
            seen: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            target,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Connector for RecordingConnector {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        self.seen.lock().unwrap().push(dest);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let stream = TcpStream::connect(self.target).await?;
        Ok(Box::new(stream))
    }
}

async fn run_rejected(
    config: Shadowsocks2022ServerConfig,
    wire: &[u8],
) -> (Vec<u8>, Result<(), ProxyError>, usize) {
    let connector = Arc::new(RecordingConnector::new("127.0.0.1:9".parse().unwrap()));
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::clone(&connector), config, 1);

    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await;
    let outcome = join(server).await.into_iter().next().unwrap();
    (reply, outcome, connector.calls())
}

#[tokio::test]
async fn all_methods_echo_half_close_and_large_data() {
    for (method, key) in [
        (aes128(), KEY16_B64),
        (aes256(), KEY32_B64),
        (chacha(), KEY32_B64),
    ] {
        let target = listener().await;
        let target_addr = target.local_addr().unwrap();
        let echo = spawn_echo_after_eof(target, 1);
        let proxy = listener().await;
        let proxy_addr = proxy.local_addr().unwrap();
        let config = Shadowsocks2022ServerConfig::new(method, key).unwrap();
        let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);

        let mut client = connect_shadowsocks_2022(
            TcpStream::connect(proxy_addr).await.unwrap(),
            method,
            key,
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
        let results = join(server).await;
        assert!(results[0].is_ok(), "{}: {:?}", method.name(), results[0]);
        assert_eq!(join(echo).await[0], payload);
    }
}

#[tokio::test]
async fn multiple_concurrent_connections() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 4);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = Shadowsocks2022ServerConfig::new(aes128(), KEY16_B64).unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 4);

    let mut tasks = Vec::new();
    for index in 0u8..4 {
        tasks.push(tokio::spawn(async move {
            let mut client = connect_shadowsocks_2022(
                TcpStream::connect(proxy_addr).await.unwrap(),
                aes128(),
                KEY16_B64,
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
    assert!(join(server).await.iter().all(Result::is_ok));
    assert_eq!(join(echo).await.len(), 4);
}

#[tokio::test]
async fn early_data_server_first_and_header_only_responses() {
    // Early data inside the variable header is echoed immediately.
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = Shadowsocks2022ServerConfig::new(aes128(), KEY16_B64).unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);

    let mut client = connect_shadowsocks_2022_with_early_data(
        TcpStream::connect(proxy_addr).await.unwrap(),
        aes128(),
        KEY16_B64,
        tcp_destination(target_addr),
        b"early payload",
    )
    .await
    .unwrap();
    let mut early_reply = [0u8; 13];
    timeout(WAIT, client.read_exact(&mut early_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&early_reply, b"early payload");
    client.write_all(b"more").await.unwrap();
    let mut more_reply = [0u8; 4];
    timeout(WAIT, client.read_exact(&mut more_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&more_reply, b"more");
    client.shutdown().await.unwrap();
    let mut tail = Vec::new();
    timeout(WAIT, client.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert!(tail.is_empty());
    assert!(join(server).await[0].is_ok());
    join(echo).await;

    // Server-first target with a banner; response initial payload carries it.
    let banner_target = listener().await;
    let banner_addr = banner_target.local_addr().unwrap();
    let banner = tokio::spawn(async move {
        let (mut stream, _) = banner_target.accept().await.unwrap();
        stream.write_all(b"banner-from-target").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut sink = Vec::new();
        stream.read_to_end(&mut sink).await.unwrap();
    });
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = Shadowsocks2022ServerConfig::new(aes128(), KEY16_B64).unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(proxy_addr).await.unwrap(),
        aes128(),
        KEY16_B64,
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
    join(banner).await;

    // Target closes without sending data: server emits a header-only response.
    let empty_target = listener().await;
    let empty_addr = empty_target.local_addr().unwrap();
    let close_without_data = tokio::spawn(async move {
        let (mut stream, _) = empty_target.accept().await.unwrap();
        let mut sink = Vec::new();
        stream.read_to_end(&mut sink).await.unwrap();
    });
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = Shadowsocks2022ServerConfig::new(aes128(), KEY16_B64).unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(proxy_addr).await.unwrap(),
        aes128(),
        KEY16_B64,
        tcp_destination(empty_addr),
    )
    .await
    .unwrap();
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    timeout(WAIT, client.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert!(received.is_empty());
    assert!(join(server).await[0].is_ok());
    join(close_without_data).await;
}

#[tokio::test]
async fn multi_user_identity_eih_selects_user() {
    for (method, key_len) in [(aes128(), 16usize), (aes256(), 32usize)] {
        let master = vec![0x55u8; key_len];
        let user_one_key = vec![0x21u8; key_len];
        let user_two_key = vec![0x22u8; key_len];
        let master_b64 = key16_b64(&master);
        let user_one_b64 = key16_b64(&user_one_key);
        let user_two_b64 = key16_b64(&user_two_key);

        let user_one = Shadowsocks2022User::from_key(method, &user_one_b64)
            .unwrap()
            .with_email("one@example.com")
            .with_level(1);
        let user_two = Shadowsocks2022User::from_key(method, &user_two_b64)
            .unwrap()
            .with_email("two@example.com")
            .with_level(2);
        assert_eq!(user_one.psk_hash().len(), 16);
        let config = Shadowsocks2022ServerConfig::new_multi_user(
            method,
            &master_b64,
            vec![user_one, user_two],
        )
        .unwrap();
        assert!(config.is_multi_user());
        assert_eq!(config.user_count(), 2);
        assert!(format!("{config:?}").contains("multi_user"));

        for (user_key, payload) in [
            (user_one_b64.as_str(), b"user one".as_slice()),
            (user_two_b64.as_str(), b"user two".as_slice()),
        ] {
            let target = listener().await;
            let target_addr = target.local_addr().unwrap();
            let echo = spawn_echo_after_eof(target, 1);
            let proxy = listener().await;
            let proxy_addr = proxy.local_addr().unwrap();
            let server = spawn_server(
                proxy,
                Arc::new(DirectConnector::default()),
                config.clone(),
                1,
            );
            let client_key = format!("{master_b64}:{user_key}");
            let mut client = connect_shadowsocks_2022(
                TcpStream::connect(proxy_addr).await.unwrap(),
                method,
                &client_key,
                tcp_destination(target_addr),
            )
            .await
            .unwrap();
            client.write_all(payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            timeout(WAIT, client.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, payload);
            assert!(join(server).await[0].is_ok());
            join(echo).await;
        }

        // Unknown user hash (valid EIH under the master key) is rejected.
        let target = listener().await;
        let target_addr = target.local_addr().unwrap();
        let connector = Arc::new(RecordingConnector::new(target_addr));
        let proxy = listener().await;
        let proxy_addr = proxy.local_addr().unwrap();
        let server = spawn_server(proxy, Arc::clone(&connector), config.clone(), 1);
        let unknown = key16_b64(&vec![0x99u8; key_len]);
        let client_key = format!("{master_b64}:{unknown}");
        let mut client = connect_shadowsocks_2022(
            TcpStream::connect(proxy_addr).await.unwrap(),
            method,
            &client_key,
            tcp_destination(target_addr),
        )
        .await
        .unwrap();
        let mut received = Vec::new();
        let _ = client.read_to_end(&mut received).await;
        let results = join(server).await;
        assert!(results[0].is_err());
        assert_eq!(connector.calls(), 0);
    }

    // Wrong identity/master key cannot decrypt EIH to a configured user hash.
    let master_b64 = key16_b64(&[0x55u8; 16]);
    let user_b64 = key16_b64(&[0x21u8; 16]);
    let user = Shadowsocks2022User::from_key(aes128(), &user_b64).unwrap();
    let config =
        Shadowsocks2022ServerConfig::new_multi_user(aes128(), &master_b64, vec![user]).unwrap();
    let wrong_master = key16_b64(&[0x77u8; 16]);
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let connector = Arc::new(RecordingConnector::new(target_addr));
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::clone(&connector), config, 1);
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(proxy_addr).await.unwrap(),
        aes128(),
        &format!("{wrong_master}:{user_b64}"),
        tcp_destination(target_addr),
    )
    .await
    .unwrap();
    let mut received = Vec::new();
    let _ = client.read_to_end(&mut received).await;
    assert!(join(server).await[0].is_err());
    assert_eq!(connector.calls(), 0);

    // Multi-user rejects ChaCha.
    assert!(matches!(
        Shadowsocks2022ServerConfig::new_multi_user(chacha(), KEY32_B64, Vec::new()),
        Err(Shadowsocks2022ConfigError::MultiUserChaCha)
    ));
}

fn build_raw_request(
    method: CipherMethod,
    psk: &[u8],
    target: &Destination,
    salt: &[u8],
    timestamp: u64,
    padding: &[u8],
    early_data: &[u8],
) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_client_request(
        method,
        &[psk.to_vec()],
        target,
        salt,
        timestamp,
        padding,
        early_data,
        &mut wire,
    )
    .unwrap();
    wire
}

#[tokio::test]
async fn timestamps_old_future_and_replay_rejected() {
    let method = aes128();
    let psk = key16();
    let now = unix_timestamp();
    let destination = tcp_destination("127.0.0.1:9".parse().unwrap());
    let salt = vec![0x10u8; 16];

    for timestamp in [now.saturating_sub(60), now + 60] {
        let wire = build_raw_request(method, &psk, &destination, &salt, timestamp, &[0, 1], b"");
        let (_, result, calls) = run_rejected(
            Shadowsocks2022ServerConfig::new(method, KEY16_B64).unwrap(),
            &wire,
        )
        .await;
        assert!(matches!(
            result,
            Err(ProxyError::Shadowsocks2022(
                Shadowsocks2022Error::BadTimestamp
            ))
        ));
        assert_eq!(calls, 0);
    }

    // Replay: identical salt/request accepted once, rejected on the second
    // connection using the same shared server config.
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);
    let connector = Arc::new(RecordingConnector::new(target_addr));
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = Shadowsocks2022ServerConfig::new(method, KEY16_B64).unwrap();
    let server = spawn_server(proxy, Arc::clone(&connector), config, 2);
    let wire = build_raw_request(
        method,
        &psk,
        &tcp_destination(target_addr),
        &salt,
        unix_timestamp(),
        &[],
        b"replay-data",
    );

    let mut first = TcpStream::connect(proxy_addr).await.unwrap();
    first.write_all(&wire).await.unwrap();
    first.shutdown().await.unwrap();
    let mut first_reply = Vec::new();
    timeout(WAIT, first.read_to_end(&mut first_reply))
        .await
        .unwrap()
        .unwrap();
    assert!(!first_reply.is_empty());

    let mut second = TcpStream::connect(proxy_addr).await.unwrap();
    second.write_all(&wire).await.unwrap();
    second.shutdown().await.unwrap();
    let mut second_reply = Vec::new();
    timeout(WAIT, second.read_to_end(&mut second_reply))
        .await
        .unwrap()
        .unwrap();
    assert!(second_reply.is_empty());

    let results = join(server).await;
    assert!(results[0].is_ok(), "{:?}", results[0]);
    assert!(matches!(results[1], Err(ProxyError::Authentication)));
    assert_eq!(connector.calls(), 1);
    assert_eq!(join(echo).await.len(), 1);
}

#[tokio::test]
async fn rejects_wrong_key_bad_tag_truncated_and_oversized() {
    let method = aes128();
    let psk = key16();
    let now = unix_timestamp();
    let destination = tcp_destination("127.0.0.1:9".parse().unwrap());
    let salt = vec![0x20u8; 16];
    let valid = build_raw_request(method, &psk, &destination, &salt, now, &[0, 1], b"");

    // Wrong PSK.
    let wrong_psk = vec![0x99u8; 16];
    let wrong = build_raw_request(method, &wrong_psk, &destination, &salt, now, &[0, 1], b"");
    let (reply, result, calls) = run_rejected(
        Shadowsocks2022ServerConfig::new(method, KEY16_B64).unwrap(),
        &wrong,
    )
    .await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::Authentication
        ))
    ));
    assert_eq!(calls, 0);

    // Corrupted fixed-header tag.
    let mut bad_tag = valid.clone();
    let tag_offset = 16 + 11 + 16 - 1;
    bad_tag[tag_offset] ^= 0x01;
    let (_, result, calls) = run_rejected(
        Shadowsocks2022ServerConfig::new(method, KEY16_B64).unwrap(),
        &bad_tag,
    )
    .await;
    assert!(matches!(
        result,
        Err(ProxyError::Shadowsocks2022(
            Shadowsocks2022Error::Authentication
        ))
    ));
    assert_eq!(calls, 0);

    // Truncated prefixes never panic and never dial.
    for length in [0usize, 1, 15, 16, 26, 16 + 27, 16 + 27 + 5, valid.len() - 1] {
        let prefix = valid.get(..length).unwrap_or_default();
        let (_, result, calls) = run_rejected(
            Shadowsocks2022ServerConfig::new(method, KEY16_B64).unwrap(),
            prefix,
        )
        .await;
        assert!(result.is_err(), "prefix {length}");
        assert_eq!(calls, 0, "prefix {length}");
    }

    // Garbage bytes of different sizes.
    for seed in 0u8..6 {
        let garbage: Vec<u8> = (0..(seed as usize * 137 + 7))
            .map(|index| (index as u8).wrapping_mul(37).wrapping_add(seed))
            .collect();
        let (_, result, calls) = run_rejected(
            Shadowsocks2022ServerConfig::new(method, KEY16_B64).unwrap(),
            &garbage,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(calls, 0);
    }

    // Valid fixed header with a large (but u16-bounded) variable header that is
    // truncated: the server must fail cleanly without dialing.
    let large_early = build_raw_request(
        method,
        &psk,
        &destination,
        &salt,
        now,
        &[],
        &vec![0x5au8; 65_000],
    );
    let (_, result, calls) = run_rejected(
        Shadowsocks2022ServerConfig::new(method, KEY16_B64).unwrap(),
        &large_early[..16 + 27 + 100],
    )
    .await;
    assert!(result.is_err());
    assert_eq!(calls, 0);
}

#[tokio::test]
async fn handshake_relay_timeouts_and_cancellation() {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let config = Shadowsocks2022ServerConfig::new(aes128(), KEY16_B64)
        .unwrap()
        .with_handshake_timeout(Duration::from_millis(100));
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let _silent = TcpStream::connect(address).await.unwrap();
    let results = join(server).await;
    assert!(matches!(
        results[0],
        Err(ProxyError::Timeout("Shadowsocks 2022 handshake"))
    ));

    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1);
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let config = Shadowsocks2022ServerConfig::new(aes128(), KEY16_B64)
        .unwrap()
        .with_relay_timeout(Duration::from_millis(150));
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let mut client = connect_shadowsocks_2022(
        TcpStream::connect(address).await.unwrap(),
        aes128(),
        KEY16_B64,
        tcp_destination(target_addr),
    )
    .await
    .unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut buffer = [0u8; 4];
    timeout(WAIT, client.read_exact(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer, b"ping");
    let results = join(server).await;
    assert!(matches!(results[0], Err(ProxyError::Timeout("relay"))));
    join(echo).await;
    let mut tail = [0u8; 1];
    let _ = timeout(Duration::from_secs(1), client.read(&mut tail)).await;

    // Abort cancels the handler and closes the connection.
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let config = Shadowsocks2022ServerConfig::new(aes128(), KEY16_B64)
        .unwrap()
        .with_handshake_timeout(Duration::from_secs(5));
    let handler = {
        let config = config.clone();
        tokio::spawn(async move {
            let (stream, _) = proxy.accept().await.unwrap();
            handle_shadowsocks_2022(stream, Arc::new(DirectConnector::default()), &config).await
        })
    };
    let mut client = TcpStream::connect(address).await.unwrap();
    sleep(Duration::from_millis(30)).await;
    handler.abort();
    let error = timeout(WAIT, handler).await.unwrap().unwrap_err();
    assert!(error.is_cancelled());
    let mut bytes = [0u8; 16];
    let read = timeout(WAIT, client.read(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
}

#[tokio::test]
async fn serve_shadowsocks_2022_accepts_multiple_clients() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 2);
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let config = Arc::new(Shadowsocks2022ServerConfig::new(aes128(), KEY16_B64).unwrap());
    let serve = tokio::spawn(serve_shadowsocks_2022(
        proxy,
        Arc::new(DirectConnector::default()),
        config,
    ));

    let mut tasks = Vec::new();
    for index in 0u8..2 {
        tasks.push(tokio::spawn(async move {
            let mut client = connect_shadowsocks_2022(
                TcpStream::connect(address).await.unwrap(),
                aes128(),
                KEY16_B64,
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
        }));
    }
    for task in tasks {
        join(task).await;
    }
    join(echo).await;
    serve.abort();
    let error = timeout(WAIT, serve).await.unwrap().unwrap_err();
    assert!(error.is_cancelled());
}

#[test]
fn golden_fixed_headers_and_proto_config_conversions() {
    // New streaming helpers accept the Go golden request/response vectors.
    let psk = hex_bytes(S2022_PSK16);
    let salt = hex_bytes(S2022_SALT16);
    let request_wire = hex_bytes(SS2022_TCP_REQ_AES128_WIRE);
    let fixed = decode_client_fixed_header(
        aes128(),
        &psk,
        &salt,
        &request_wire[16..16 + 27],
        SS2022_TCP_REQ_AES128_TIMESTAMP as i64,
    )
    .unwrap();
    assert_eq!(fixed.timestamp, SS2022_TCP_REQ_AES128_TIMESTAMP);
    assert_eq!(fixed.var_header_len, SS2022_TCP_REQ_AES128_VAR_LEN);

    let response_wire = hex_bytes(SS2022_TCP_RESP_AES128_WIRE);
    let server_salt = &response_wire[..16];
    let fixed_cipher = &response_wire[16..16 + 43];
    let response_fixed = decode_server_fixed_header(
        aes128(),
        &psk,
        &salt,
        server_salt,
        fixed_cipher,
        SS2022_TCP_REQ_AES128_TIMESTAMP as i64,
    )
    .unwrap();
    assert_eq!(
        response_fixed.initial_payload_len,
        SS2022_TCP_RESP_AES128_INITIAL_LEN
    );
    assert_eq!(response_fixed.timestamp, SS2022_TCP_REQ_AES128_TIMESTAMP);

    // ServerConfig conversion (single user).
    let single_proto = proto::ServerConfig {
        method: METHOD_AES_128_GCM.to_owned(),
        key: KEY16_B64.to_owned(),
        email: "single@example.com".to_owned(),
        level: 7,
        network: vec![],
    };
    let single = Shadowsocks2022ServerConfig::try_from(&single_proto).unwrap();
    assert!(!single.is_multi_user());
    assert_eq!(single.user_count(), 1);
    assert_eq!(single.email(), Some("single@example.com"));
    assert_eq!(single.level(), 7);
    assert_eq!(single.method(), aes128());
    assert!(!format!("{single:?}").contains(KEY16_B64));

    // MultiUserServerConfig conversion.
    let master = key16_b64(&[0x44u8; 16]);
    let user_key = key16_b64(&[0x33u8; 16]);
    let multi_proto = proto::MultiUserServerConfig {
        method: METHOD_AES_128_GCM.to_owned(),
        key: master.clone(),
        users: vec![User {
            level: 2,
            email: "multi@example.com".to_owned(),
            account: Some(TypedMessage::pack(&proto::Account {
                key: user_key.clone(),
            })),
        }],
        network: vec![],
    };
    let multi = Shadowsocks2022ServerConfig::try_from(&multi_proto).unwrap();
    assert!(multi.is_multi_user());
    assert_eq!(multi.user_count(), 1);

    let missing_account = proto::MultiUserServerConfig {
        method: METHOD_AES_128_GCM.to_owned(),
        key: KEY16_B64.to_owned(),
        users: vec![User::default()],
        network: vec![],
    };
    assert!(matches!(
        Shadowsocks2022ServerConfig::try_from(&missing_account),
        Err(Shadowsocks2022ConfigError::MissingAccount)
    ));
    let chacha_multi = proto::MultiUserServerConfig {
        method: METHOD_CHACHA20_POLY1305.to_owned(),
        key: KEY32_B64.to_owned(),
        users: vec![],
        network: vec![],
    };
    assert!(matches!(
        Shadowsocks2022ServerConfig::try_from(&chacha_multi),
        Err(Shadowsocks2022ConfigError::MultiUserChaCha)
    ));
    let relay_proto = proto::RelayServerConfig {
        method: METHOD_AES_128_GCM.to_owned(),
        key: KEY16_B64.to_owned(),
        destinations: vec![],
        network: vec![],
    };
    assert!(matches!(
        Shadowsocks2022ServerConfig::try_from(&relay_proto),
        Err(Shadowsocks2022ConfigError::RelayUnsupported)
    ));

    // ClientConfig conversion with multi-key PSK list.
    let client_proto = proto::ClientConfig {
        address: Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
        }),
        port: 8388,
        method: METHOD_AES_128_GCM.to_owned(),
        key: format!("{master}:{user_key}"),
    };
    let client = Shadowsocks2022ClientConfig::try_from(&client_proto).unwrap();
    assert_eq!(client.method(), aes128());
    assert_eq!(client.psk_count(), 2);
    let expected_user_key = vec![0x33u8; 16];
    assert_eq!(client.final_psk(), Some(expected_user_key.as_slice()));
    assert_eq!(
        client.server,
        Some(tcp_destination("127.0.0.1:8388".parse().unwrap()))
    );
    assert!(!format!("{client:?}").contains(&user_key));

    let bad_method = proto::ClientConfig {
        method: "not-a-method".to_owned(),
        ..client_proto.clone()
    };
    assert!(matches!(
        Shadowsocks2022ClientConfig::try_from(&bad_method),
        Err(Shadowsocks2022ConfigError::Protocol(
            Shadowsocks2022Error::UnsupportedMethod(_)
        ))
    ));
    let bad_port = proto::ClientConfig {
        port: 0,
        ..client_proto
    };
    assert!(matches!(
        Shadowsocks2022ClientConfig::try_from(&bad_port),
        Err(Shadowsocks2022ConfigError::InvalidPort(0))
    ));
    assert!(matches!(
        Shadowsocks2022ClientConfig::from_key(chacha(), &format!("{KEY32_B64}:{KEY32_B64}")),
        Err(Shadowsocks2022Error::MultiKeyChaCha)
    ));
    assert!(Shadowsocks2022User::from_key(aes128(), "short").is_err());
    assert!(Shadowsocks2022ServerConfig::new(aes128(), "short").is_err());
}

#[tokio::test]
async fn client_rejects_unsupported_targets_before_writing() {
    let (stream, _peer) = tokio::io::duplex(256);
    let result = connect_shadowsocks_2022(
        stream,
        aes128(),
        KEY16_B64,
        udp_destination("127.0.0.1:53".parse().unwrap()),
    )
    .await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("Shadowsocks 2022 UDP"))
    ));

    let (stream, _peer) = tokio::io::duplex(256);
    let unix = Destination::new(
        Network::Unix,
        Address::unix("/tmp/xray.sock").unwrap(),
        Port::default(),
    )
    .unwrap();
    let result = connect_shadowsocks_2022(stream, aes128(), KEY16_B64, unix).await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("Shadowsocks 2022 Unix destination"))
    ));

    let config = Shadowsocks2022ClientConfig::from_key(aes128(), KEY16_B64).unwrap();
    let (stream, _peer) = tokio::io::duplex(256);
    let result = connect_shadowsocks_2022_with_config(
        stream,
        &config,
        udp_destination("127.0.0.1:53".parse().unwrap()),
    )
    .await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("Shadowsocks 2022 UDP"))
    ));
}
