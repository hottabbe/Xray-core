mod vectors;

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use vectors::LEGACY_AES_128_GCM_TCPSTREAM;
use xrustcore_net::{Address, AddressCodec, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        common::{
            net::{IpOrDomain, ip_or_domain},
            protocol::{ServerEndpoint, User},
        },
        proxy::shadowsocks as proto,
    },
};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, ProxyError,
    shadowsocks::{
        AeadStreamWriter, DecodedChunk, LegacyMethod, ShadowsocksClientConfig,
        ShadowsocksConfigError, ShadowsocksServerConfig, ShadowsocksUser, connect_shadowsocks,
        connect_shadowsocks_with_config, connect_shadowsocks_with_early_data,
        decode_tcp_request_header, derive_key_for_method, encode_tcp_request_header,
        handle_shadowsocks, serve_shadowsocks,
    },
};

const WAIT: Duration = Duration::from_secs(5);
const PASSWORD: &str = "password";

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn single_config(method: LegacyMethod, password: &str) -> ShadowsocksServerConfig {
    ShadowsocksServerConfig::new(vec![ShadowsocksUser::new(method, password)])
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

fn spawn_server<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: ShadowsocksServerConfig,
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
                handle_shadowsocks(stream, connector, &config).await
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

    fn destinations(&self) -> Vec<Destination> {
        self.seen.lock().unwrap().clone()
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

fn decode_response(method: LegacyMethod, password: &str, wire: &[u8]) -> Vec<u8> {
    let key = derive_key_for_method(password.as_bytes(), method);
    let iv_len = method.iv_len();
    let salt = &wire[..iv_len];
    let mut reader =
        xrustcore_proxy::shadowsocks::AeadStreamReader::new(method, &key, salt).unwrap();
    let mut rest = &wire[iv_len..];
    let mut plain = Vec::new();
    while !rest.is_empty() {
        match reader.open_chunk(rest, &mut plain).unwrap() {
            DecodedChunk::Data { consumed, .. } => {
                assert!(consumed > 0 && consumed <= rest.len());
                rest = &rest[consumed..];
            }
            DecodedChunk::End { consumed } => {
                rest = &rest[consumed..];
                break;
            }
        }
    }
    assert!(rest.is_empty(), "trailing response bytes");
    plain
}

async fn run_raw_rejected(
    config: ShadowsocksServerConfig,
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
    for method in LegacyMethod::ALL {
        let target = listener().await;
        let target_addr = target.local_addr().unwrap();
        let echo = spawn_echo_after_eof(target, 1);
        let proxy = listener().await;
        let proxy_addr = proxy.local_addr().unwrap();
        let server = spawn_server(
            proxy,
            Arc::new(DirectConnector::default()),
            single_config(method, PASSWORD),
            1,
        );

        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let mut client =
            connect_shadowsocks(stream, method, PASSWORD, tcp_destination(target_addr))
                .await
                .unwrap();
        let payload: Vec<u8> = (0..40_000).map(|index| (index % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        timeout(WAIT, client.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload, "method {method:?}");
        let results = join(server).await;
        assert!(results[0].is_ok(), "method {method:?}: {:?}", results[0]);
        assert_eq!(join(echo).await[0], payload);
    }
}

#[tokio::test]
async fn concurrent_connections_and_early_data() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 4);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = single_config(LegacyMethod::Aes128Gcm, PASSWORD);
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 4);

    let mut tasks = Vec::new();
    for index in 0u8..4 {
        tasks.push(tokio::spawn(async move {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let early = vec![b'e', index, b'a'];
            let mut client = connect_shadowsocks_with_early_data(
                stream,
                LegacyMethod::Aes128Gcm,
                PASSWORD,
                tcp_destination(target_addr),
                &early,
            )
            .await
            .unwrap();
            let mut payload = early;
            payload.extend(std::iter::repeat_n(index, 20_000));
            client.write_all(&payload[3..]).await.unwrap();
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
    let results = join(server).await;
    assert!(results.iter().all(Result::is_ok));
    let payloads = join(echo).await;
    assert_eq!(payloads.len(), 4);
}

#[tokio::test]
async fn raw_early_data_in_header_chunk_and_fragmented_write() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let method = LegacyMethod::Aes128Gcm;
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        single_config(method, PASSWORD),
        1,
    );

    let key = derive_key_for_method(PASSWORD.as_bytes(), method);
    let salt = [0x42u8; 16];
    let mut address = Vec::new();
    let destination = tcp_destination(target_addr);
    AddressCodec::Socks
        .encode(&destination.address, destination.port, &mut address)
        .unwrap();
    let mut first_chunk = address;
    first_chunk.extend_from_slice(b"early-in-chunk");
    let mut writer = AeadStreamWriter::new(method, &key, &salt).unwrap();
    let mut wire = salt.to_vec();
    writer.seal_chunk(&first_chunk, &mut wire).unwrap();
    writer.seal_chunk(b"later-chunk", &mut wire).unwrap();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    for (index, byte) in wire.iter().enumerate() {
        client.write_all(&[*byte]).await.unwrap();
        if index % 16 == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    }
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        decode_response(method, PASSWORD, &reply),
        b"early-in-chunklater-chunk"
    );
    assert!(join(server).await[0].is_ok());
    join(echo).await;
}

#[tokio::test]
async fn multi_user_selects_user_by_method_and_password() {
    let users = vec![
        ShadowsocksUser::new(LegacyMethod::Aes128Gcm, "alice").with_email("alice@example.com"),
        ShadowsocksUser::new(LegacyMethod::Aes256Gcm, "bob").with_level(1),
        ShadowsocksUser::new(LegacyMethod::ChaCha20Poly1305, "carol"),
        ShadowsocksUser::new(LegacyMethod::XChaCha20Poly1305, "dave"),
        ShadowsocksUser::new(LegacyMethod::Aes128Gcm, "erin"),
    ];
    let config = ShadowsocksServerConfig::new(users);
    for (method, password) in [
        (LegacyMethod::Aes128Gcm, "alice"),
        (LegacyMethod::Aes256Gcm, "bob"),
        (LegacyMethod::ChaCha20Poly1305, "carol"),
        (LegacyMethod::XChaCha20Poly1305, "dave"),
        (LegacyMethod::Aes128Gcm, "erin"),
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
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let mut client =
            connect_shadowsocks(stream, method, password, tcp_destination(target_addr))
                .await
                .unwrap();
        client.write_all(password.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        timeout(WAIT, client.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, password.as_bytes());
        assert!(join(server).await[0].is_ok());
        join(echo).await;
    }

    // A wrong password for a known method is rejected before dialing.
    let connector = Arc::new(RecordingConnector::new("127.0.0.1:9".parse().unwrap()));
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::clone(&connector), config.clone(), 1);
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let wrong_target = tcp_destination("127.0.0.1:9".parse().unwrap());
    let mut client = connect_shadowsocks(stream, LegacyMethod::Aes256Gcm, "wrong", wrong_target)
        .await
        .unwrap();
    let mut received = Vec::new();
    let _ = client.read_to_end(&mut received).await;
    let results = join(server).await;
    assert!(matches!(results[0], Err(ProxyError::Authentication)));
    assert_eq!(connector.calls(), 0);

    // Method mismatch is also rejected without dialing.
    let connector = Arc::new(RecordingConnector::new("127.0.0.1:9".parse().unwrap()));
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::clone(&connector), config, 1);
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_shadowsocks(
        stream,
        LegacyMethod::Aes256Gcm,
        "alice",
        tcp_destination("127.0.0.1:9".parse().unwrap()),
    )
    .await
    .unwrap();
    let mut received = Vec::new();
    let _ = client.read_to_end(&mut received).await;
    let results = join(server).await;
    assert!(matches!(results[0], Err(ProxyError::Authentication)));
    assert_eq!(connector.calls(), 0);
}

#[tokio::test]
async fn golden_go_tcp_stream_is_served_and_response_decryptable() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1);
    let connector = Arc::new(RecordingConnector::new(target_addr));
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let method = LegacyMethod::Aes128Gcm;
    let server = spawn_server(
        proxy,
        Arc::clone(&connector),
        single_config(method, PASSWORD),
        1,
    );

    let golden: Vec<u8> = {
        let (pairs, remainder) = LEGACY_AES_128_GCM_TCPSTREAM.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    let parsed = decode_tcp_request_header(
        method,
        &derive_key_for_method(PASSWORD.as_bytes(), method),
        &golden,
    )
    .unwrap();
    assert_eq!(
        parsed.destination,
        tcp_destination("127.0.0.1:1234".parse().unwrap())
    );
    let expected_payload = {
        let mut reader = parsed.reader;
        let mut output = parsed.early_data;
        let mut rest = &golden[parsed.consumed..];
        while !rest.is_empty() {
            match reader.open_chunk(rest, &mut output).unwrap() {
                DecodedChunk::Data { consumed, .. } => rest = &rest[consumed..],
                DecodedChunk::End { .. } => break,
            }
        }
        output
    };

    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&golden).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decode_response(method, PASSWORD, &reply), expected_payload);
    assert!(join(server).await[0].is_ok());
    assert_eq!(
        connector.destinations(),
        vec![tcp_destination("127.0.0.1:1234".parse().unwrap())]
    );
    join(echo).await;
}

#[tokio::test]
async fn rejects_malformed_and_truncated_without_dialing() {
    let method = LegacyMethod::Aes128Gcm;
    let key = derive_key_for_method(PASSWORD.as_bytes(), method);
    let salt = [0x11u8; 16];

    // Garbage bytes.
    let (reply, result, calls) =
        run_raw_rejected(single_config(method, PASSWORD), &[0xde; 64]).await;
    assert!(reply.is_empty());
    assert!(result.is_err());
    assert_eq!(calls, 0);

    // Empty stream.
    let (reply, result, calls) = run_raw_rejected(single_config(method, PASSWORD), &[]).await;
    assert!(reply.is_empty());
    assert!(result.is_err());
    assert_eq!(calls, 0);

    // Truncated salt.
    let (reply, result, calls) =
        run_raw_rejected(single_config(method, PASSWORD), &salt[..8]).await;
    assert!(reply.is_empty());
    assert!(result.is_err());
    assert_eq!(calls, 0);

    // Valid salt, corrupted length tag.
    let mut bad_tag = salt.to_vec();
    bad_tag.extend_from_slice(&[0u8; 18]);
    let (reply, result, calls) = run_raw_rejected(single_config(method, PASSWORD), &bad_tag).await;
    assert!(reply.is_empty());
    assert!(result.is_err());
    assert_eq!(calls, 0);

    // Authenticated chunk with an unknown address type.
    let mut writer = AeadStreamWriter::new(method, &key, &salt).unwrap();
    let mut bad_address = salt.to_vec();
    writer
        .seal_chunk(&[0x09, 1, 2, 3, 4], &mut bad_address)
        .unwrap();
    let (reply, result, calls) =
        run_raw_rejected(single_config(method, PASSWORD), &bad_address).await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Shadowsocks(
            xrustcore_proxy::shadowsocks::ShadowsocksError::Address(_)
        ))
    ));
    assert_eq!(calls, 0);

    // Truncated valid headers and arbitrary garbage never panic.
    let mut valid = Vec::new();
    encode_tcp_request_header(
        method,
        &key,
        &salt,
        &tcp_destination("127.0.0.1:9".parse().unwrap()),
        &mut valid,
    )
    .unwrap();
    for length in [0usize, 1, 15, 16, 17, 33, valid.len() - 1] {
        let (reply, result, calls) = run_raw_rejected(
            single_config(method, PASSWORD),
            valid.get(..length).unwrap_or_default(),
        )
        .await;
        assert!(reply.is_empty(), "prefix {length}");
        assert!(result.is_err(), "prefix {length}");
        assert_eq!(calls, 0, "prefix {length}");
    }
    for seed in 0u8..6 {
        let garbage: Vec<u8> = (0..(seed as usize * 17 + 5))
            .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed))
            .collect();
        let (_, result, calls) = run_raw_rejected(single_config(method, PASSWORD), &garbage).await;
        assert!(result.is_err());
        assert_eq!(calls, 0);
    }
}

#[tokio::test]
async fn handshake_relay_timeouts_and_cancellation() {
    // Handshake timeout with a silent client.
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let config = single_config(LegacyMethod::Aes128Gcm, PASSWORD)
        .with_handshake_timeout(Duration::from_millis(100));
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let _silent = TcpStream::connect(address).await.unwrap();
    let results = join(server).await;
    assert!(matches!(
        results[0],
        Err(ProxyError::Timeout("Shadowsocks handshake"))
    ));

    // Relay timeout closes both directions.
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1);
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let config = single_config(LegacyMethod::Aes128Gcm, PASSWORD)
        .with_relay_timeout(Duration::from_millis(150));
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let mut client = connect_shadowsocks(
        TcpStream::connect(address).await.unwrap(),
        LegacyMethod::Aes128Gcm,
        PASSWORD,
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

    // Aborting the handler task cancels it and closes the stream.
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let config = single_config(LegacyMethod::Aes128Gcm, PASSWORD)
        .with_handshake_timeout(Duration::from_secs(5));
    let handler = {
        let config = config.clone();
        tokio::spawn(async move {
            let (stream, _) = proxy.accept().await.unwrap();
            handle_shadowsocks(stream, Arc::new(DirectConnector::default()), &config).await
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
async fn serve_shadowsocks_accepts_multiple_clients() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 2);
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let config = Arc::new(single_config(LegacyMethod::Aes128Gcm, PASSWORD));
    let serve = tokio::spawn(serve_shadowsocks(
        proxy,
        Arc::new(DirectConnector::default()),
        config,
    ));

    let mut tasks = Vec::new();
    for index in 0u8..2 {
        tasks.push(tokio::spawn(async move {
            let mut client = connect_shadowsocks(
                TcpStream::connect(address).await.unwrap(),
                LegacyMethod::Aes128Gcm,
                PASSWORD,
                tcp_destination(target_addr),
            )
            .await
            .unwrap();
            let payload = vec![index; 1000];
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

fn ipv4_address() -> IpOrDomain {
    IpOrDomain {
        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
    }
}

fn legacy_account(password: &str, cipher_type: proto::CipherType) -> proto::Account {
    proto::Account {
        password: password.to_owned(),
        cipher_type: cipher_type as i32,
        iv_check: false,
    }
}

#[test]
fn client_and_server_config_proto_conversions() {
    let server_proto = proto::ServerConfig {
        users: vec![User {
            level: 3,
            email: "user@example.com".to_owned(),
            account: Some(TypedMessage::pack(&legacy_account(
                "secret",
                proto::CipherType::Xchacha20Poly1305,
            ))),
        }],
        network: vec![],
    };
    let config = ShadowsocksServerConfig::try_from(&server_proto).unwrap();
    assert_eq!(config.users.len(), 1);
    assert_eq!(config.users[0].method, LegacyMethod::XChaCha20Poly1305);
    assert_eq!(config.users[0].email.as_deref(), Some("user@example.com"));
    assert_eq!(config.users[0].level, 3);
    assert!(format!("{:?}", config.users[0]).contains("<redacted>"));
    assert!(!format!("{:?}", config.users[0]).contains("secret"));

    let endpoint = ServerEndpoint {
        address: Some(ipv4_address()),
        port: 8388,
        user: Some(User {
            level: 1,
            email: "client@example.com".to_owned(),
            account: Some(TypedMessage::pack(&legacy_account(
                "client-password",
                proto::CipherType::Aes256Gcm,
            ))),
        }),
    };
    let client_proto = proto::ClientConfig {
        server: Some(endpoint),
    };
    let client = ShadowsocksClientConfig::try_from(&client_proto).unwrap();
    assert_eq!(client.method(), LegacyMethod::Aes256Gcm);
    assert_eq!(
        client.server,
        Some(tcp_destination("127.0.0.1:8388".parse().unwrap()))
    );
    assert!(format!("{client:?}").contains("<redacted>"));

    // Error paths.
    let missing_account = proto::ServerConfig {
        users: vec![User::default()],
        network: vec![],
    };
    assert!(matches!(
        ShadowsocksServerConfig::try_from(&missing_account),
        Err(ShadowsocksConfigError::MissingAccount)
    ));
    let unsupported = proto::ServerConfig {
        users: vec![User {
            level: 0,
            email: String::new(),
            account: Some(TypedMessage::pack(&legacy_account(
                "secret",
                proto::CipherType::Unknown,
            ))),
        }],
        network: vec![],
    };
    assert!(matches!(
        ShadowsocksServerConfig::try_from(&unsupported),
        Err(ShadowsocksConfigError::UnsupportedCipherType(0))
    ));
    let empty_password = proto::ServerConfig {
        users: vec![User {
            level: 0,
            email: String::new(),
            account: Some(TypedMessage::pack(&legacy_account(
                "",
                proto::CipherType::Aes128Gcm,
            ))),
        }],
        network: vec![],
    };
    assert!(matches!(
        ShadowsocksServerConfig::try_from(&empty_password),
        Err(ShadowsocksConfigError::EmptyPassword)
    ));
    assert!(matches!(
        ShadowsocksClientConfig::try_from(proto::ClientConfig { server: None }),
        Err(ShadowsocksConfigError::MissingServer)
    ));
    let no_user = proto::ClientConfig {
        server: Some(ServerEndpoint {
            address: Some(ipv4_address()),
            port: 8388,
            user: None,
        }),
    };
    assert!(matches!(
        ShadowsocksClientConfig::try_from(&no_user),
        Err(ShadowsocksConfigError::MissingUser)
    ));
    let bad_port = proto::ClientConfig {
        server: Some(ServerEndpoint {
            address: Some(ipv4_address()),
            port: 0,
            user: Some(User {
                level: 0,
                email: String::new(),
                account: Some(TypedMessage::pack(&legacy_account(
                    "secret",
                    proto::CipherType::Aes128Gcm,
                ))),
            }),
        }),
    };
    assert!(matches!(
        ShadowsocksClientConfig::try_from(&bad_port),
        Err(ShadowsocksConfigError::InvalidPort(0))
    ));
    let bad_ip = proto::ClientConfig {
        server: Some(ServerEndpoint {
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![1, 2, 3])),
            }),
            port: 8388,
            user: Some(User {
                level: 0,
                email: String::new(),
                account: Some(TypedMessage::pack(&legacy_account(
                    "secret",
                    proto::CipherType::Aes128Gcm,
                ))),
            }),
        }),
    };
    assert!(matches!(
        ShadowsocksClientConfig::try_from(&bad_ip),
        Err(ShadowsocksConfigError::InvalidIpLength(3))
    ));

    let empty = ShadowsocksClientConfig::from_password(LegacyMethod::Aes128Gcm, "pw")
        .with_timeout(WAIT)
        .with_server(tcp_destination("127.0.0.1:1".parse().unwrap()));
    assert_eq!(empty.method(), LegacyMethod::Aes128Gcm);
    assert_eq!(empty.handshake_timeout, WAIT);
    assert!(ShadowsocksClientConfig::from_master_key(LegacyMethod::Aes128Gcm, vec![0; 3]).is_err());
    assert!(matches!(
        LegacyMethod::parse("aes-192-gcm"),
        Err(xrustcore_proxy::shadowsocks::ShadowsocksError::UnsupportedMethod(_))
    ));
}

#[tokio::test]
async fn client_rejects_unsupported_targets_before_writing() {
    let stream = tokio::io::duplex(256);
    let result = connect_shadowsocks(
        stream.0,
        LegacyMethod::Aes128Gcm,
        PASSWORD,
        udp_destination("127.0.0.1:53".parse().unwrap()),
    )
    .await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("Shadowsocks UDP"))
    ));

    let stream = tokio::io::duplex(256);
    let unix = Destination::new(
        Network::Unix,
        Address::unix("/tmp/xray.sock").unwrap(),
        Port::default(),
    )
    .unwrap();
    let result = connect_shadowsocks(stream.0, LegacyMethod::Aes128Gcm, PASSWORD, unix).await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("Shadowsocks Unix destination"))
    ));

    // Config-based helper shares the same validation.
    let config = ShadowsocksClientConfig::from_password(LegacyMethod::Aes256Gcm, PASSWORD);
    let stream = tokio::io::duplex(256);
    let result = connect_shadowsocks_with_config(
        stream.0,
        &config,
        udp_destination("127.0.0.1:53".parse().unwrap()),
    )
    .await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("Shadowsocks UDP"))
    ));
}
