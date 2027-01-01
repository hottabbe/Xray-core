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
    net::{TcpListener, TcpSocket, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proto::xray::{
    common::{
        net::{IpOrDomain, ip_or_domain},
        protocol::{ServerEndpoint, User},
        serial::TypedMessage,
    },
    proxy::trojan as proto,
};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, DirectFallbackConnector, FallbackConfig,
    FallbackMetadata, FallbackRequest, FallbackTable, PolicyTimeouts, ProxyError,
    trojan::{
        MAX_REQUEST_HEADER_LEN, RequestHeader, TrojanClientConfig, TrojanCommand,
        TrojanConfigError, TrojanError, TrojanServerConfig, TrojanUser, UdpFrameReader,
        connect_trojan, connect_trojan_udp, connect_trojan_with_early_data, encode_request_header,
        handle_trojan, handle_trojan_with_fallback, handle_trojan_with_udp_and_fallback_connector,
        hash_password,
    },
    udp::{DirectUdpConnector, UdpSession},
};

const WAIT: Duration = Duration::from_secs(5);
const PASSWORD: &str = "password";
const SECOND_PASSWORD: &str = "second-password";
const PASSWORD_HASH: &str = "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn server_config() -> TrojanServerConfig {
    TrojanServerConfig::new(vec![TrojanUser::new(PASSWORD)])
}

fn client_config() -> TrojanClientConfig {
    TrojanClientConfig::from_password(PASSWORD).with_timeout(WAIT)
}

fn encode_header(password: &str, command: TrojanCommand, destination: Destination) -> Vec<u8> {
    let header = RequestHeader::new(password, command, destination);
    let mut wire = Vec::new();
    encode_request_header(&header, &mut wire).unwrap();
    wire
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

fn spawn_server<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: TrojanServerConfig,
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
                handle_trojan(stream, connector, &config).await
            }));
        }
        let mut results = Vec::with_capacity(connections);
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        results
    })
}

fn spawn_fallback_server(
    listener: TcpListener,
    config: TrojanServerConfig,
    meta: FallbackMetadata,
) -> JoinHandle<Vec<Result<(), ProxyError>>> {
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let result = handle_trojan_with_fallback(
            stream,
            Arc::new(DirectConnector::default()),
            &config,
            meta,
        )
        .await;
        vec![result]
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

struct CountingConnector {
    calls: AtomicUsize,
}

impl CountingConnector {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Connector for CountingConnector {
    async fn connect(&self, _dest: Destination) -> Result<BoxStream, ProxyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ProxyError::Authentication)
    }
}

async fn run_rejected_server(
    header: &[u8],
    config: TrojanServerConfig,
) -> (Vec<u8>, Vec<Result<(), ProxyError>>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(header).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    let results = join(server).await;
    (reply, results)
}

async fn raw_exchange(proxy: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(request).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

#[test]
fn password_hash_constants_match_go_vectors() {
    let user = TrojanUser::new(PASSWORD);
    assert_eq!(
        String::from_utf8(user.hash.to_vec()).unwrap(),
        PASSWORD_HASH
    );
    assert_eq!(user.hash_hex(), PASSWORD_HASH);
    assert_eq!(
        TrojanUser::new(PASSWORD),
        TrojanUser::from_password(PASSWORD)
    );
    let parsed = TrojanUser::from_hash(hash_password(PASSWORD)).unwrap();
    assert_eq!(parsed.hash, user.hash);
    assert_eq!(
        TrojanUser::from_hash_hex(PASSWORD_HASH).unwrap().hash,
        user.hash
    );
    assert!(TrojanUser::from_hash([b'G'; 56]).is_err());
    assert!(TrojanUser::from_hash_hex("abcd").is_err());
    assert!(TrojanUser::from_hash_hex(&PASSWORD_HASH.to_uppercase()).is_err());
    assert!(user.matches_hash(&hash_password(PASSWORD)));
    assert!(!user.matches_hash(&hash_password("other")));

    let client = TrojanClientConfig::from_hash(user.hash).unwrap();
    assert_eq!(client.hash(), &user.hash);
    assert_eq!(
        TrojanClientConfig::from_password(PASSWORD).hash(),
        &user.hash
    );
    assert!(TrojanClientConfig::from_hash([b' '; 56]).is_err());
    assert_eq!(MAX_REQUEST_HEADER_LEN, 320);

    let max_domain = "a".repeat(255);
    let destination =
        Destination::new(Network::Tcp, Address::Domain(max_domain), Port::new(65535)).unwrap();
    let header = encode_header(PASSWORD, TrojanCommand::Tcp, destination);
    assert_eq!(header.len(), MAX_REQUEST_HEADER_LEN);
}

#[tokio::test]
async fn trojan_echo_roundtrip_and_half_close() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        1,
    );

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_trojan(stream, &client_config(), tcp_destination(target_addr))
        .await
        .unwrap();
    stream.write_all(b"hello trojan").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, b"hello trojan");

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![b"hello trojan".to_vec()]);
}

#[tokio::test]
async fn trojan_client_early_data_matches_one_write_and_preserves_banner() {
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let target = tcp_destination(proxy_addr);
    let expected_header = encode_header(PASSWORD, TrojanCommand::Tcp, target.clone());
    let expected_header_len = expected_header.len();
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = vec![0u8; expected_header_len + 5];
        timeout(WAIT, stream.read_exact(&mut request))
            .await
            .unwrap()
            .unwrap();
        let mut expected = expected_header;
        expected.extend_from_slice(b"early");
        assert_eq!(request, expected);
        stream.write_all(b"banner").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_trojan_with_early_data(stream, &client_config(), target, b"early")
        .await
        .unwrap();
    let mut banner = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut banner))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(banner, b"banner");
    join(server).await;

    // The plain helper must also send exactly the encoded header and leave
    // server-first bytes in the stream.
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let target = tcp_destination(proxy_addr);
    let expected = encode_header(PASSWORD, TrojanCommand::Tcp, target.clone());
    let expected_len = expected.len();
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = vec![0u8; expected_len];
        timeout(WAIT, stream.read_exact(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request, expected);
        stream.write_all(b"hello-from-server").await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_trojan(stream, &client_config(), target)
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, b"hello-from-server");
    join(server).await;
}

#[tokio::test]
async fn trojan_client_with_early_data_echoes_through_server() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        1,
    );

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_trojan_with_early_data(
        stream,
        &client_config(),
        tcp_destination(target_addr),
        b"early payload",
    )
    .await
    .unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, b"early payload");
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![b"early payload".to_vec()]);
}

#[tokio::test]
async fn trojan_server_preserves_early_data_after_header() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        1,
    );

    let mut request = encode_header(PASSWORD, TrojanCommand::Tcp, tcp_destination(target_addr));
    request.extend_from_slice(b"early-data");
    let reply = raw_exchange(proxy_addr, &request).await;
    assert_eq!(reply, b"early-data");
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![b"early-data".to_vec()]);
}

#[tokio::test]
async fn trojan_server_reads_fragmented_request_header() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, 1);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        1,
    );

    let mut request = encode_header(PASSWORD, TrojanCommand::Tcp, tcp_destination(target_addr));
    request.extend_from_slice(b"fragmented");
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    for byte in request {
        client.write_all(&[byte]).await.unwrap();
        sleep(Duration::from_millis(1)).await;
    }
    let mut reply = vec![0u8; 10];
    timeout(WAIT, client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"fragmented");
    client.shutdown().await.unwrap();

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    join(echo).await;
}

#[tokio::test]
async fn trojan_multiple_concurrent_connections() {
    const CONNECTIONS: usize = 4;
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_chunked(target, CONNECTIONS);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        CONNECTIONS,
    );

    let mut clients = Vec::new();
    for index in 0..CONNECTIONS {
        clients.push(tokio::spawn(async move {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let mut stream = connect_trojan(stream, &client_config(), tcp_destination(target_addr))
                .await
                .unwrap();
            let message = format!("message-{index}");
            stream.write_all(message.as_bytes()).await.unwrap();
            let mut reply = vec![0u8; message.len()];
            timeout(WAIT, stream.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply, message.as_bytes());
            stream.shutdown().await.unwrap();
        }));
    }
    for client in clients {
        join(client).await;
    }
    let results = join(server).await;
    assert_eq!(results.len(), CONNECTIONS);
    assert!(results.iter().all(Result::is_ok));
    join(echo).await;
}

#[tokio::test]
async fn trojan_multiple_users_authenticate() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 2);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = TrojanServerConfig::new(vec![
        TrojanUser::new(PASSWORD),
        TrojanUser::new(SECOND_PASSWORD),
    ]);
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 2);

    for password in [PASSWORD, SECOND_PASSWORD] {
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let client_config = TrojanClientConfig::from_password(password).with_timeout(WAIT);
        let mut stream = connect_trojan(stream, &client_config, tcp_destination(target_addr))
            .await
            .unwrap();
        stream.write_all(password.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        timeout(WAIT, stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, password.as_bytes());
    }
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(()), Ok(())]));
    let echoed = join(echo).await;
    assert_eq!(echoed.len(), 2);
}

#[tokio::test]
async fn trojan_wrong_password_rejected_without_dialing() {
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let connector = Arc::new(CountingConnector::new());
    let server = spawn_server(proxy, Arc::clone(&connector), server_config(), 1);

    let header = encode_header(
        "wrong-password",
        TrojanCommand::Tcp,
        "tcp:127.0.0.1:9".parse().unwrap(),
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Authentication)]
    ));
    assert_eq!(connector.calls(), 0);
}

#[tokio::test]
async fn trojan_invalid_headers_return_errors_without_panicking() {
    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let valid = encode_header(PASSWORD, TrojanCommand::Tcp, target.clone());

    // Non-hexadecimal prefix / non-Trojan probe.
    let (reply, results) = run_rejected_server(b"GET / HTTP/1.1\r\n\r\n", server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::InvalidHashHex))]
    ));

    // Bad first CRLF (byte 56).
    let mut bad_first = valid.clone();
    bad_first[56] = b'\n';
    let (reply, results) = run_rejected_server(&bad_first, server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::InvalidCrlf))]
    ));

    // Bad command (0x02 and 0x00).
    for command in [0x00u8, 0x02, 0xff] {
        let mut bad_command = valid.clone();
        bad_command[58] = command;
        let (reply, results) = run_rejected_server(&bad_command, server_config()).await;
        assert!(reply.is_empty());
        assert!(matches!(
            results.as_slice(),
            [Err(ProxyError::Trojan(TrojanError::UnknownCommand(value)))] if *value == command
        ));
    }

    // Unknown ATYP.
    let mut bad_atyp = valid.clone();
    bad_atyp[59] = 0x05;
    let (reply, results) = run_rejected_server(&bad_atyp, server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::Address(
            AddressError::Type(5)
        )))]
    ));

    // Bad second CRLF after the address/port.
    let mut bad_second = valid.clone();
    let last = bad_second.len() - 2;
    bad_second[last] = b'X';
    let (reply, results) = run_rejected_server(&bad_second, server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::InvalidCrlf))]
    ));

    // Invalid first CRLF second byte (byte 57) with valid hash and byte 56.
    let mut bad_crlf = valid.clone();
    bad_crlf[57] = b'X';
    let (reply, results) = run_rejected_server(&bad_crlf, server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::InvalidCrlf))]
    ));

    // Truncated valid header at EOF.
    let truncated = valid[..valid.len() - 1].to_vec();
    let (reply, results) = run_rejected_server(&truncated, server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::Truncated))]
    ));

    // Truncated hash/prefix at EOF.
    let (reply, results) = run_rejected_server(&valid[..8], server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::Truncated))]
    ));

    // Empty stream.
    let (reply, results) = run_rejected_server(&[], server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::Truncated))]
    ));
}

#[tokio::test]
async fn trojan_udp_command_rejected_before_dial() {
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let connector = Arc::new(CountingConnector::new());
    let server = spawn_server(proxy, Arc::clone(&connector), server_config(), 1);
    let header = encode_header(
        PASSWORD,
        TrojanCommand::Udp,
        "udp:127.0.0.1:53".parse().unwrap(),
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Unsupported("Trojan UDP"))]
    ));
    assert_eq!(connector.calls(), 0);

    // Client helper rejects UDP and Unix destinations before writing.
    let (client_stream, mut peer) = tokio::io::duplex(64);
    let result = connect_trojan(
        client_stream,
        &client_config(),
        udp_destination("127.0.0.1:53".parse().unwrap()),
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Unsupported("Trojan UDP"))));
    let mut bytes = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.is_empty());

    let (client_stream, mut peer) = tokio::io::duplex(64);
    let unix = Destination::new(
        Network::Unix,
        Address::unix("/tmp/trojan-not-used.sock").unwrap(),
        Port::default(),
    )
    .unwrap();
    let result = connect_trojan(client_stream, &client_config(), unix).await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("Trojan Unix destination"))
    ));
    let mut bytes = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.is_empty());
}

#[tokio::test]
async fn trojan_udp_roundtrip_frames_and_relay() {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let (size, peer) = echo.recv_from(&mut buffer).await.unwrap();
            echo.send_to(&buffer[..size], peer).await.unwrap();
            if &buffer[..size] == b"done" {
                break;
            }
        }
    });

    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server_config = server_config();
    let server_task = tokio::spawn(async move {
        let (stream, peer) = proxy.accept().await.unwrap();
        let tcp_connector = Arc::new(DirectConnector::default());
        let fallback = DirectFallbackConnector::new(Arc::new(DirectConnector::default()));
        handle_trojan_with_udp_and_fallback_connector(
            stream,
            tcp_connector,
            &DirectUdpConnector::new(),
            peer,
            &server_config,
            &fallback,
            FallbackMetadata::new(),
        )
        .await
    });

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let target = udp_destination(echo_addr);
    let client = connect_trojan_udp(stream, &client_config(), target.clone())
        .await
        .unwrap();
    client.send_to(&target, b"hello udp").await.unwrap();
    let mut buffer = vec![0u8; 64];
    let (size, source) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"hello udp");
    assert_eq!(source, target);

    // Go's PacketReader produces an empty MultiBuffer for a zero-length
    // payload and the server loop drops it without forwarding a datagram.
    client.send_to(&target, b"").await.unwrap();
    assert!(
        timeout(Duration::from_millis(120), client.recv_from(&mut buffer))
            .await
            .is_err()
    );

    // A different destination on the same association opens another session
    // when the connector is not target-aware (Go reuses its UDPDispatcher
    // link and switches the payload destination).
    let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_addr = second.local_addr().unwrap();
    let second_target = udp_destination(second_addr);
    let second_task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let (size, peer) = second.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..size], b"second target");
        second.send_to(b"from second", peer).await.unwrap();
    });
    client
        .send_to(&second_target, b"second target")
        .await
        .unwrap();
    let (size, source) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"from second");
    assert_eq!(source, second_target);
    second_task.await.unwrap();

    client.send_to(&target, b"done").await.unwrap();
    let (size, source) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"done");
    assert_eq!(source, target);
    assert!(client.supports_target_change());
    drop(client);
    assert!(matches!(join(server_task).await, Ok(())));
    join(echo_task).await;
}

#[tokio::test]
async fn trojan_udp_frame_reader_accepts_coalesced_maximum_frames() {
    use xrustcore_proxy::trojan::{MAX_UDP_PAYLOAD, encode_udp_packet};

    let first = udp_destination("127.0.0.1:5353".parse().unwrap());
    let second = udp_destination("[::1]:5354".parse().unwrap());
    let packets = [
        (first, vec![0x41; MAX_UDP_PAYLOAD]),
        (second, vec![0x42; MAX_UDP_PAYLOAD]),
    ];
    let mut wire = Vec::new();
    for (target, packet) in &packets {
        encode_udp_packet(target, packet, &mut wire).unwrap();
    }

    // Both frames are already available to the reader, even when it needs
    // another read to finish the first one.
    let mut reader = UdpFrameReader::new(std::io::Cursor::new(wire));
    for packet in packets {
        assert_eq!(reader.read_packet().await.unwrap(), Some(packet));
    }
    assert_eq!(reader.read_packet().await.unwrap(), None);
}

#[tokio::test]
async fn trojan_udp_frame_reader_keeps_partial_frames_across_cancel() {
    use tokio::io::{AsyncWriteExt, duplex};

    let (mut writer, reader) = duplex(64);
    let mut frames = UdpFrameReader::new(reader);
    let target = udp_destination("127.0.0.1:5353".parse().unwrap());
    let mut wire = Vec::new();
    xrustcore_proxy::trojan::encode_udp_packet(&target, b"partial", &mut wire).unwrap();
    let split = wire.len() / 2;
    writer.write_all(&wire[..split]).await.unwrap();
    // Cancel the read after the first half was buffered.
    assert!(
        timeout(Duration::from_millis(30), frames.read_packet())
            .await
            .is_err()
    );
    writer.write_all(&wire[split..]).await.unwrap();
    let (dest, payload) = timeout(WAIT, frames.read_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(dest, target);
    assert_eq!(payload, b"partial");
}

#[tokio::test]
async fn trojan_udp_client_rejects_non_udp_before_write() {
    let (client_stream, mut peer) = tokio::io::duplex(64);
    let result = connect_trojan_udp(
        client_stream,
        &client_config(),
        tcp_destination("127.0.0.1:53".parse().unwrap()),
    )
    .await;
    assert!(matches!(
        result,
        Err(ProxyError::Unsupported("Trojan TCP destination"))
    ));
    let mut bytes = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.is_empty());
}

#[tokio::test]
async fn trojan_unreachable_target_returns_error() {
    let reserved = TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let destination = tcp_destination(reserved.local_addr().unwrap());
    drop(reserved);

    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        1,
    );
    let header = encode_header(PASSWORD, TrojanCommand::Tcp, destination);
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header).await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Socket(_))] | [Err(ProxyError::Io(_))]
    ));
}

#[tokio::test]
async fn trojan_dial_failure_closes_connection() {
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let connector = Arc::new(CountingConnector::new());
    let server = spawn_server(proxy, Arc::clone(&connector), server_config(), 1);
    let header = encode_header(
        PASSWORD,
        TrojanCommand::Tcp,
        "tcp:127.0.0.1:80".parse().unwrap(),
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Authentication)]
    ));
    assert_eq!(connector.calls(), 1);
}

#[tokio::test]
async fn trojan_server_handshake_timeout_closes_connection() {
    let config = TrojanServerConfig {
        handshake_timeout: Duration::from_millis(100),
        ..server_config()
    };
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let header = encode_header(
        PASSWORD,
        TrojanCommand::Tcp,
        "tcp:127.0.0.1:9".parse().unwrap(),
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header[..5]).await.unwrap();

    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Timeout("Trojan handshake"))]
    ));
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
}

#[tokio::test]
async fn trojan_server_handshake_timeout_partial_known_header() {
    let config = TrojanServerConfig {
        handshake_timeout: Duration::from_millis(100),
        ..server_config()
    };
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let header = encode_header(
        PASSWORD,
        TrojanCommand::Tcp,
        "tcp:127.0.0.1:9".parse().unwrap(),
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header[..60]).await.unwrap();

    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Timeout("Trojan handshake"))]
    ));
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
}

#[tokio::test]
async fn trojan_server_relay_timeout_closes_both_sides() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).await.unwrap();
        payload
    });
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = TrojanServerConfig {
        relay_timeout: Duration::from_millis(150),
        ..server_config()
    };
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_trojan(stream, &client_config(), tcp_destination(target_addr))
        .await
        .unwrap();
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Timeout("relay"))]
    ));
    let mut reply = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    assert!(join(target_task).await.is_empty());
}

#[tokio::test]
async fn trojan_abort_closes_both_streams_without_leaking_tasks() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let _ = accepted_tx.send(());
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).await.unwrap();
        payload
    });

    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = server_config();
    let proxy_task = tokio::spawn(async move {
        let (stream, _) = proxy.accept().await.unwrap();
        handle_trojan(stream, Arc::new(DirectConnector::default()), &config).await
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut header = encode_header(PASSWORD, TrojanCommand::Tcp, tcp_destination(target_addr));
    header.extend_from_slice(b"before-abort");
    client.write_all(&header).await.unwrap();
    timeout(WAIT, accepted_rx).await.unwrap().unwrap();

    proxy_task.abort();
    let join_error = timeout(WAIT, proxy_task).await.unwrap().unwrap_err();
    assert!(join_error.is_cancelled());

    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());

    let received = join(target_task).await;
    assert!(b"before-abort".starts_with(received.as_slice()));
}

struct FallbackPolicyConnector {
    inner: DirectConnector,
}

#[async_trait]
impl Connector for FallbackPolicyConnector {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        self.inner.connect(dest).await
    }

    fn relay_policy(&self, _level: u32) -> Option<PolicyTimeouts> {
        Some(PolicyTimeouts::new(
            Duration::from_millis(120),
            Duration::from_secs(1),
            Duration::from_secs(1),
        ))
    }
}

#[tokio::test]
async fn trojan_fallback_uses_connector_level_zero_policy() {
    let backend = listener().await;
    let backend_addr = backend.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let (mut stream, _) = backend.accept().await.unwrap();
        let mut request = vec![0u8; 64];
        let _ = stream.read(&mut request).await.unwrap();
        // Keep the backend open so only the fallback policy closes the relay.
        let mut tail = Vec::new();
        let _ = stream.read_to_end(&mut tail).await;
    });
    let fallback = FallbackTable::new(vec![
        FallbackConfig::tcp("", "", "", backend_addr.to_string(), 0).unwrap(),
    ]);
    let config = server_config().with_fallbacks(fallback);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let connector = Arc::new(FallbackPolicyConnector {
        inner: DirectConnector::default(),
    });
    let server_task = tokio::spawn(async move {
        let (stream, _) = proxy.accept().await.unwrap();
        handle_trojan_with_fallback(stream, connector, &config, FallbackMetadata::new()).await
    });
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: fallback.test\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
    let result = join(server_task).await;
    assert!(
        matches!(result, Err(ProxyError::Timeout("fallback relay"))),
        "{result:?}"
    );
    join(backend_task).await;
}

#[tokio::test]
async fn trojan_fallback_forwards_http_with_proxy_protocol() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&received);
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        *recorder.lock().unwrap() = data;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    let fallback = FallbackTable::new(vec![
        FallbackConfig::tcp(
            "example.com",
            "h2",
            "/hidden",
            format!("127.0.0.1:{}", target_addr.port()),
            1,
        )
        .unwrap(),
    ]);
    let config = server_config().with_fallbacks(fallback);
    let meta = FallbackMetadata::new()
        .with_name("www.example.com")
        .with_alpn("H2")
        .with_addresses(
            Some("127.0.0.1:40000".parse().unwrap()),
            Some("127.0.0.1:443".parse().unwrap()),
        );
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_fallback_server(proxy, config, meta);

    let request = b"GET /hidden?q=1 HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&request[..20]).await.unwrap();
    sleep(Duration::from_millis(10)).await;
    client.write_all(&request[20..]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert_eq!(
        reply,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    );

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    join(target_task).await;
    let received = received.lock().unwrap().clone();
    let expected_prefix = b"PROXY TCP4 127.0.0.1 127.0.0.1 40000 443\r\n";
    assert!(
        received.starts_with(expected_prefix),
        "got {:?}",
        String::from_utf8_lossy(&received)
    );
    assert_eq!(&received[expected_prefix.len()..], request);
}

#[tokio::test]
async fn trojan_fallback_unknown_hash_preserves_all_bytes() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);
    let fallback = FallbackTable::new(vec![
        FallbackConfig::tcp("", "", "", format!("127.0.0.1:{}", target_addr.port()), 0).unwrap(),
    ]);
    let config = server_config().with_fallbacks(fallback);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_fallback_server(proxy, config, FallbackMetadata::new());

    let mut request = encode_header(
        "unknown-password",
        TrojanCommand::Tcp,
        tcp_destination(target_addr),
    );
    request.extend_from_slice(b"fallback-payload");
    let reply = raw_exchange(proxy_addr, &request).await;
    assert_eq!(reply, request);
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![request]);
}

#[tokio::test]
async fn trojan_fallback_not_used_for_valid_user_bad_header() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let fallback = FallbackTable::new(vec![
        FallbackConfig::tcp("", "", "", format!("127.0.0.1:{}", target_addr.port()), 0).unwrap(),
    ]);
    let config = server_config().with_fallbacks(fallback);

    let mut header = encode_header(PASSWORD, TrojanCommand::Tcp, tcp_destination(target_addr));
    let last = header.len() - 2;
    header[last] = b'X';
    let (reply, results) =
        run_rejected_fallback_server(&header, config, FallbackMetadata::new()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Trojan(TrojanError::InvalidCrlf))]
    ));
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
}

async fn run_rejected_fallback_server(
    header: &[u8],
    config: TrojanServerConfig,
    meta: FallbackMetadata,
) -> (Vec<u8>, Vec<Result<(), ProxyError>>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let server = spawn_fallback_server(proxy, config, meta);
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(header).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    let results = join(server).await;
    (reply, results)
}

#[tokio::test]
async fn trojan_fallback_server_uses_default_name_alpn_path() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);
    let fallback = FallbackTable::new(vec![
        FallbackConfig::tcp("", "", "", format!("127.0.0.1:{}", target_addr.port()), 0).unwrap(),
        FallbackConfig::tcp("other.example", "http/1.1", "/other", "127.0.0.1:9", 0).unwrap(),
    ]);
    let config = server_config().with_fallbacks(fallback);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_fallback_server(proxy, config, FallbackMetadata::new());
    let request = b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n";
    let reply = raw_exchange(proxy_addr, request).await;
    assert_eq!(reply, request);
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![request.to_vec()]);
}

#[tokio::test]
async fn trojan_convert_proto_configs() {
    let server_proto = proto::ServerConfig {
        users: vec![
            User {
                level: 2,
                email: "alice@example.com".into(),
                account: Some(TypedMessage::pack(&proto::Account {
                    password: "secret".into(),
                })),
            },
            User {
                level: 0,
                email: String::new(),
                account: Some(TypedMessage::pack(&proto::Account {
                    password: PASSWORD.into(),
                })),
            },
        ],
        fallbacks: vec![proto::Fallback {
            name: "example.com".into(),
            alpn: "h2".into(),
            path: "/ws".into(),
            r#type: "tcp".into(),
            dest: "127.0.0.1:8080".into(),
            xver: 1,
        }],
    };
    let server = TrojanServerConfig::try_from(&server_proto).unwrap();
    assert_eq!(server.users.len(), 2);
    assert_eq!(server.users[0].hash, hash_password("secret"));
    assert_eq!(server.users[0].email.as_deref(), Some("alice@example.com"));
    assert_eq!(server.users[0].level, 2);
    assert_eq!(server.users[1].hash, hash_password(PASSWORD));
    assert_eq!(server.users[1].email, None);
    assert_eq!(server.users[1].level, 0);
    let selected = server
        .fallbacks
        .select(&FallbackRequest::new("EXAMPLE.COM", "H2", "/ws"))
        .unwrap();
    assert_eq!(selected.xver.xver(), 1);
    assert_eq!(
        selected.target,
        xrustcore_proxy::FallbackTarget::Tcp(
            Destination::new(
                Network::Tcp,
                Address::Ipv4("127.0.0.1".parse().unwrap()),
                Port::new(8080)
            )
            .unwrap()
        )
    );

    // Invalid server conversions.
    let mut missing_account = server_proto.clone();
    missing_account.users[0].account = None;
    assert!(matches!(
        TrojanServerConfig::try_from(&missing_account),
        Err(TrojanConfigError::MissingAccount)
    ));
    let mut wrong_account = server_proto.clone();
    wrong_account.users[0].account = Some(TypedMessage::pack(&proto::Fallback::default()));
    assert!(matches!(
        TrojanServerConfig::try_from(&wrong_account),
        Err(TrojanConfigError::Account(_))
    ));
    for (path, type_, dest, xver) in [
        ("no-slash", "tcp", "127.0.0.1:80", 0u64),
        ("", "serve", "serve-ws-none", 0),
        ("", "tcp", "127.0.0.1:80", 3),
        ("", "", "", 0),
    ] {
        let mut invalid = server_proto.clone();
        invalid.fallbacks = vec![proto::Fallback {
            name: String::new(),
            alpn: String::new(),
            path: path.into(),
            r#type: type_.into(),
            dest: dest.into(),
            xver,
        }];
        assert!(matches!(
            TrojanServerConfig::try_from(&invalid),
            Err(TrojanConfigError::Fallback(_))
        ));
    }

    let client_proto = proto::ClientConfig {
        server: Some(ServerEndpoint {
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
            }),
            port: 443,
            user: Some(User {
                level: 1,
                email: "bob@example.com".into(),
                account: Some(TypedMessage::pack(&proto::Account {
                    password: "client-pass".into(),
                })),
            }),
        }),
    };
    let client = TrojanClientConfig::try_from(&client_proto).unwrap();
    assert_eq!(client.user.hash, hash_password("client-pass"));
    assert_eq!(client.user.email.as_deref(), Some("bob@example.com"));
    assert_eq!(client.user.level, 1);
    assert_eq!(
        client.server,
        Some(tcp_destination("127.0.0.1:443".parse().unwrap()))
    );

    let domain_client = proto::ClientConfig {
        server: Some(ServerEndpoint {
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Domain("example.com".into())),
            }),
            port: 8443,
            user: client_proto.server.as_ref().unwrap().user.clone(),
        }),
    };
    let domain_client = TrojanClientConfig::try_from(domain_client).unwrap();
    assert_eq!(
        domain_client.server.unwrap().address,
        Address::Domain("example.com".into())
    );

    assert!(matches!(
        TrojanClientConfig::try_from(&proto::ClientConfig { server: None }),
        Err(TrojanConfigError::MissingServer)
    ));
    let mut missing_user = client_proto.clone();
    missing_user.server.as_mut().unwrap().user = None;
    assert!(matches!(
        TrojanClientConfig::try_from(&missing_user),
        Err(TrojanConfigError::MissingUser)
    ));
    let mut missing_address = client_proto.clone();
    missing_address.server.as_mut().unwrap().address = None;
    assert!(matches!(
        TrojanClientConfig::try_from(&missing_address),
        Err(TrojanConfigError::MissingAddress)
    ));
    for port in [0u32, 70_000] {
        let mut invalid_port = client_proto.clone();
        invalid_port.server.as_mut().unwrap().port = port;
        assert!(matches!(
            TrojanClientConfig::try_from(&invalid_port),
            Err(TrojanConfigError::InvalidPort(0)) | Err(TrojanConfigError::InvalidPort(70_000))
        ));
    }
    let mut invalid_ip = client_proto.clone();
    invalid_ip.server.as_mut().unwrap().address = Some(IpOrDomain {
        address: Some(ip_or_domain::Address::Ip(vec![1, 2, 3])),
    });
    assert!(matches!(
        TrojanClientConfig::try_from(&invalid_ip),
        Err(TrojanConfigError::InvalidIpLength(3))
    ));
    let mut invalid_domain = client_proto.clone();
    invalid_domain.server.as_mut().unwrap().address = Some(IpOrDomain {
        address: Some(ip_or_domain::Address::Domain("bad domain".into())),
    });
    assert!(matches!(
        TrojanClientConfig::try_from(&invalid_domain),
        Err(TrojanConfigError::Address(_))
    ));
    let mut invalid_account = client_proto.clone();
    invalid_account
        .server
        .as_mut()
        .unwrap()
        .user
        .as_mut()
        .unwrap()
        .account = None;
    assert!(matches!(
        TrojanClientConfig::try_from(&invalid_account),
        Err(TrojanConfigError::MissingAccount)
    ));
    let mut wrong_client_account = client_proto;
    wrong_client_account
        .server
        .as_mut()
        .unwrap()
        .user
        .as_mut()
        .unwrap()
        .account = Some(TypedMessage::pack(&proto::Fallback::default()));
    assert!(matches!(
        TrojanClientConfig::try_from(&wrong_client_account),
        Err(TrojanConfigError::Account(_))
    ));
}
