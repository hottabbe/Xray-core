use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, ProxyError,
    vless::{
        Addons, RequestCommand, RequestHeader, ResponseHeader, Uuid, VLESS_VERSION, VlessError,
        XRV_FLOW,
        client::{VlessClientConfig, connect_vless},
        encode_request_header, encode_response_header,
        server::{VlessServerConfig, VlessUser, handle_vless},
    },
};

const WAIT: Duration = Duration::from_secs(3);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";
const GOLDEN_REQUEST_IPV6: &str =
    "007ac4c931134f4380930de3b003600b29000120fb0320010db8000000000000000000000001";
const GOLDEN_RESPONSE: [u8; 2] = [0, 0];

fn hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn user() -> VlessUser {
    VlessUser::new(user_id())
}

fn server_config() -> VlessServerConfig {
    VlessServerConfig::new(vec![user()])
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn tcp_header(uuid: &Uuid, destination: Destination) -> RequestHeader {
    RequestHeader {
        version: VLESS_VERSION,
        uuid: *uuid,
        addons: Addons::default(),
        command: RequestCommand::Tcp,
        destination,
    }
}

fn encode_header(header: &RequestHeader) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_request_header(header, &mut wire).unwrap();
    wire
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

fn spawn_server<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: VlessServerConfig,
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
                handle_vless(stream, connector, &config).await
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
        let mut workers = Vec::new();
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
        let mut payloads = Vec::new();
        for worker in workers {
            payloads.push(worker.await.unwrap());
        }
        payloads
    })
}

fn spawn_echo_chunked(listener: TcpListener, connections: usize) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut workers = Vec::new();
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
    target: SocketAddr,
}

impl RecordingConnector {
    fn new(target: SocketAddr) -> Self {
        Self {
            seen: Mutex::new(Vec::new()),
            target,
        }
    }

    fn destinations(&self) -> Vec<Destination> {
        self.seen.lock().unwrap().clone()
    }
}

#[async_trait]
impl Connector for RecordingConnector {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        self.seen.lock().unwrap().push(dest);
        let stream = TcpStream::connect(self.target).await?;
        Ok(Box::new(stream))
    }
}

async fn run_rejected_server(
    header: &[u8],
    config: VlessServerConfig,
) -> (Vec<u8>, Vec<Result<(), ProxyError>>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(header).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let results = join(server).await;
    (reply, results)
}

async fn client_with_fake_response(response: Vec<u8>) -> Result<TcpStream, ProxyError> {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let expected = encode_header(&tcp_header(&user_id(), target.clone()));
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = vec![0u8; expected.len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
        stream.write_all(&response).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let stream = TcpStream::connect(address).await.unwrap();
    let config = VlessClientConfig::new(user_id()).with_timeout(Duration::from_millis(500));
    let result = connect_vless(stream, &config, target).await;
    join(server).await;
    result
}

#[tokio::test]
async fn vless_client_server_echo_half_close() {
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
    let config = VlessClientConfig::new(user_id());
    let mut stream = connect_vless(stream, &config, tcp_destination(target_addr))
        .await
        .unwrap();
    stream.write_all(b"hello via vless").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, b"hello via vless");

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![b"hello via vless".to_vec()]);
}

#[tokio::test]
async fn vless_multiple_concurrent_connections() {
    const CONNECTIONS: usize = 3;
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
            let config = VlessClientConfig::new(user_id());
            let mut stream = connect_vless(stream, &config, tcp_destination(target_addr))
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
async fn vless_server_preserves_early_data_after_header() {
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

    let header = encode_header(&tcp_header(&user_id(), tcp_destination(target_addr)));
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header).await.unwrap();
    client.write_all(b"early-data").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let mut expected = GOLDEN_RESPONSE.to_vec();
    expected.extend_from_slice(b"early-data");
    assert_eq!(reply, expected);

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![b"early-data".to_vec()]);
}

#[tokio::test]
async fn vless_server_reads_fragmented_request_header() {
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

    let header = encode_header(&tcp_header(&user_id(), tcp_destination(target_addr)));
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    for byte in header {
        client.write_all(&[byte]).await.unwrap();
        sleep(Duration::from_millis(1)).await;
    }
    let mut response_header = [0u8; 2];
    timeout(WAIT, client.read_exact(&mut response_header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response_header, GOLDEN_RESPONSE);
    client.write_all(b"fragmented").await.unwrap();
    let mut reply = [0u8; 10];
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
async fn vless_server_matches_go_golden_request_and_response() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target, 1);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let connector = Arc::new(RecordingConnector::new(target_addr));
    let server = spawn_server(proxy, Arc::clone(&connector), server_config(), 1);

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&hex(GOLDEN_REQUEST_IPV6)).await.unwrap();
    client.write_all(b"golden-data").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let mut expected = GOLDEN_RESPONSE.to_vec();
    expected.extend_from_slice(b"golden-data");
    assert_eq!(reply, expected);

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![b"golden-data".to_vec()]);
    let seen = connector.destinations();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].network, Network::Tcp);
    assert_eq!(seen[0].port, Port::new(8443));
    assert_eq!(
        seen[0].address,
        Address::Ipv6("2001:db8::1".parse().unwrap())
    );
}

#[tokio::test]
async fn vless_client_matches_go_golden_request_and_response() {
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let expected_request = hex(GOLDEN_REQUEST_IPV6);
    let expected_len = expected_request.len();
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = vec![0u8; expected_len];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected_request);
        stream.write_all(&GOLDEN_RESPONSE[..1]).await.unwrap();
        stream.flush().await.unwrap();
        sleep(Duration::from_millis(2)).await;
        let mut tail = GOLDEN_RESPONSE[1..].to_vec();
        tail.extend_from_slice(b"banner");
        stream.write_all(&tail).await.unwrap();
        stream.flush().await.unwrap();
        let mut payload = [0u8; 4];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ping");
        stream.write_all(b"pong").await.unwrap();
        stream.flush().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
    });

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = VlessClientConfig::new(user_id());
    let target: Destination = "tcp:[2001:db8::1]:8443".parse().unwrap();
    let mut stream = connect_vless(stream, &config, target).await.unwrap();
    let mut banner = [0u8; 6];
    timeout(WAIT, stream.read_exact(&mut banner))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&banner, b"banner");
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"pong");
    stream.shutdown().await.unwrap();
    join(server).await;
}

#[tokio::test]
async fn vless_uuid_matching_ignores_bytes_six_and_seven() {
    let configured = user_id();
    let account = VlessUser::new(configured);
    let mut sent_bytes = configured.into_bytes();
    sent_bytes[6] = 0x12;
    sent_bytes[7] = 0x34;
    let sent = Uuid::from_bytes(sent_bytes);
    assert_eq!(sent.route(), 0x1234);
    assert!(account.matches(&sent));
    assert_eq!(Uuid::from(sent.into_bytes()), sent);
    assert_eq!(<[u8; 16]>::from(sent), sent_bytes);
    let mut other_bytes = configured.into_bytes();
    other_bytes[0] ^= 0x01;
    assert!(!account.matches(&Uuid::from_bytes(other_bytes)));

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

    let header = encode_header(&tcp_header(&sent, tcp_destination(target_addr)));
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header).await.unwrap();
    client.write_all(b"route").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let mut expected = GOLDEN_RESPONSE.to_vec();
    expected.extend_from_slice(b"route");
    assert_eq!(reply, expected);
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    assert_eq!(join(echo).await, vec![b"route".to_vec()]);
}

#[tokio::test]
async fn vless_server_rejects_unknown_uuid_before_rest_of_header() {
    let unknown = Uuid::from_bytes([0x11; 16]);
    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let header = encode_header(&tcp_header(&unknown, target));
    // Go checks the validator right after version + UUID, without waiting for
    // the addons, command or address fields.
    let (reply, results) = run_rejected_server(&header[..17], server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Authentication)]
    ));
}

#[tokio::test]
async fn vless_server_rejects_invalid_version_and_truncated_headers() {
    let (reply, results) = run_rejected_server(&[1], server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Vless(VlessError::InvalidVersion(1)))]
    ));

    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let header = encode_header(&tcp_header(&user_id(), target));
    let (reply, results) = run_rejected_server(&header[..10], server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Vless(VlessError::Truncated))]
    ));
}

#[tokio::test]
async fn vless_server_rejects_malformed_addons() {
    let mut header = vec![VLESS_VERSION];
    header.extend_from_slice(user_id().as_bytes());
    header.extend_from_slice(&[1, 0x0a]);
    let (reply, results) = run_rejected_server(&header, server_config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Vless(VlessError::Addons(_)))]
    ));
}

#[tokio::test]
async fn vless_server_rejects_unsupported_commands_and_flows() {
    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let mux_destination = Destination::new(
        Network::Tcp,
        Address::Domain("v1.mux.cool".into()),
        Port::default(),
    )
    .unwrap();
    let rvs_destination = Destination::new(
        Network::Tcp,
        Address::Domain("v1.rvs.cool".into()),
        Port::default(),
    )
    .unwrap();
    let udp_destination: Destination = "udp:192.0.2.53:53".parse().unwrap();
    let vision_addons = Addons {
        flow: XRV_FLOW.to_owned(),
        seed: Vec::new(),
    };
    let cases = [
        (
            encode_header(&RequestHeader {
                command: RequestCommand::Udp,
                destination: udp_destination,
                ..tcp_header(&user_id(), target.clone())
            }),
            "VLESS UDP",
        ),
        (
            encode_header(&RequestHeader {
                command: RequestCommand::Mux,
                destination: mux_destination,
                ..tcp_header(&user_id(), target.clone())
            }),
            "VLESS mux",
        ),
        (
            encode_header(&RequestHeader {
                command: RequestCommand::Rvs,
                destination: rvs_destination,
                ..tcp_header(&user_id(), target.clone())
            }),
            "VLESS reverse",
        ),
        (
            encode_header(&RequestHeader {
                addons: vision_addons,
                ..tcp_header(&user_id(), target.clone())
            }),
            "VLESS flow",
        ),
    ];
    for (header, expected) in cases {
        let (reply, results) = run_rejected_server(&header, server_config()).await;
        assert!(reply.is_empty());
        assert_eq!(results.len(), 1);
        assert!(
            matches!(
                &results[0],
                Err(ProxyError::Unsupported(message)) if *message == expected
            ),
            "unexpected result for {expected}: {:?}",
            results[0]
        );
    }

    let vision_user = VlessUser::new(user_id()).with_flow(XRV_FLOW);
    let config = VlessServerConfig::new(vec![vision_user]);
    let header = encode_header(&tcp_header(&user_id(), target));
    let (reply, results) = run_rejected_server(&header, config).await;
    assert!(reply.is_empty());
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Unsupported("VLESS flow"))]
    ));
}

#[tokio::test]
async fn vless_server_dial_failure_closes_without_response() {
    let reserved = TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let destination = tcp_destination(reserved.local_addr().unwrap());
    let header = encode_header(&tcp_header(&user_id(), destination));
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        1,
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header).await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Err(ProxyError::Socket(_))]));
}

#[tokio::test]
async fn vless_server_handshake_timeout_closes_connection() {
    let config = VlessServerConfig {
        handshake_timeout: Duration::from_millis(100),
        ..server_config()
    };
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);
    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let header = encode_header(&tcp_header(&user_id(), target));
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&header[..5]).await.unwrap();

    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Timeout("VLESS handshake"))]
    ));
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
}

#[tokio::test]
async fn vless_server_relay_timeout_closes_both_sides() {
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
    let config = VlessServerConfig {
        relay_timeout: Duration::from_millis(150),
        ..server_config()
    };
    let server = spawn_server(proxy, Arc::new(DirectConnector::default()), config, 1);

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let client_config = VlessClientConfig::new(user_id());
    let mut stream = connect_vless(stream, &client_config, tcp_destination(target_addr))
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
async fn vless_client_rejects_bad_response_headers() {
    assert!(matches!(
        client_with_fake_response(Vec::new()).await,
        Err(ProxyError::Vless(VlessError::Truncated))
    ));
    assert!(matches!(
        client_with_fake_response(vec![1, 0]).await,
        Err(ProxyError::Vless(VlessError::VersionMismatch {
            expected: 0,
            actual: 1,
        }))
    ));
    assert!(matches!(
        client_with_fake_response(vec![0]).await,
        Err(ProxyError::Vless(VlessError::Truncated))
    ));
    assert!(matches!(
        client_with_fake_response(vec![0, 2, 0x0a]).await,
        Err(ProxyError::Vless(VlessError::Truncated))
    ));
    assert!(matches!(
        client_with_fake_response(vec![0, 1, 0x0a]).await,
        Err(ProxyError::Vless(VlessError::Addons(_)))
    ));
    let response = ResponseHeader {
        version: VLESS_VERSION,
        addons: Addons {
            flow: XRV_FLOW.to_owned(),
            seed: Vec::new(),
        },
    };
    let mut wire = Vec::new();
    encode_response_header(&response, &mut wire).unwrap();
    assert!(matches!(
        client_with_fake_response(wire).await,
        Err(ProxyError::Unsupported("VLESS response addons"))
    ));
}

#[tokio::test]
async fn vless_client_response_timeout() {
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let expected = encode_header(&tcp_header(&user_id(), target.clone()));
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = vec![0u8; expected.len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
        let mut eof = [0u8; 1];
        assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
    });
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = VlessClientConfig::new(user_id()).with_timeout(Duration::from_millis(100));
    let result = connect_vless(stream, &config, target).await;
    assert!(matches!(result, Err(ProxyError::Timeout("VLESS response"))));
    join(server).await;
}

#[tokio::test]
async fn vless_client_rejects_udp_and_flow_before_writing() {
    let (client, mut peer) = tokio::io::duplex(64);
    let config = VlessClientConfig::new(user_id());
    let target: Destination = "udp:127.0.0.1:53".parse().unwrap();
    let result = connect_vless(client, &config, target).await;
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS UDP"))));
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(WAIT, peer.read(&mut byte)).await.unwrap().unwrap(),
        0
    );

    let (client, mut peer) = tokio::io::duplex(64);
    let vision_config = VlessClientConfig {
        user: VlessUser::new(user_id()).with_flow(XRV_FLOW),
        handshake_timeout: Duration::from_secs(1),
    };
    let target: Destination = "tcp:127.0.0.1:80".parse().unwrap();
    let result = connect_vless(client, &vision_config, target).await;
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS flow"))));
    assert_eq!(
        timeout(WAIT, peer.read(&mut byte)).await.unwrap().unwrap(),
        0
    );
}
