//! Loopback tests for asynchronous VMess server/client handlers.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::{
    common::{
        net::{IpOrDomain, ip_or_domain},
        protocol::{
            SecurityConfig, SecurityType as ProtoSecurityType, ServerEndpoint, User as ProtoUser,
        },
        serial::TypedMessage,
    },
    proxy::vmess::{Account as ProtoAccount, inbound as proto_inbound, outbound as proto_outbound},
};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, ProxyError,
    vmess::{
        AUTH_ID_LEN, CONNECTION_NONCE_LEN, MAX_REQUEST_PLAINTEXT_HEADER_LEN, RequestCommand,
        RequestHeader, RequestOption, ResponseHeader, SecurityType, VMESS_VERSION, VmessBodyKeys,
        VmessBodyReader, VmessBodyWriter, VmessClientConfig, VmessConfigError, VmessError,
        VmessHandshakeInputs, VmessServerConfig, VmessStream, VmessUser, cmd_key_from_bytes,
        connect_vmess, connect_vmess_with_early_data, connect_vmess_with_inputs, create_auth_id,
        decode_auth_id, decode_request_header, decode_response_header, encode_request_header,
        encode_request_header_plain, encode_response_header, handle_vmess, response_body_iv,
        response_body_key, seal_aead_request_header, serve_vmess,
    },
};

const WAIT: Duration = Duration::from_secs(5);
const UUID1: &str = "7ac4c931-134f-4380-930d-e3b003600b29";
const UUID2: &str = "27848739-7e62-4138-9fd3-098a63964b6b";

fn uuid_bytes(text: &str) -> [u8; 16] {
    *xrustcore_proxy::vmess::Uuid::parse(text)
        .unwrap()
        .as_bytes()
}

fn uuid1() -> [u8; 16] {
    uuid_bytes(UUID1)
}

fn uuid2() -> [u8; 16] {
    uuid_bytes(UUID2)
}

fn current_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn tcp_destination(addr: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, addr.ip().into(), Port::new(addr.port())).unwrap()
}

fn udp_destination(addr: SocketAddr) -> Destination {
    Destination::new(Network::Udp, addr.ip().into(), Port::new(addr.port())).unwrap()
}

fn local_tcp_destination() -> Destination {
    Destination::new(
        Network::Tcp,
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        Port::new(9),
    )
    .unwrap()
}

fn unix_destination() -> Destination {
    Destination::new(
        Network::Unix,
        Address::unix("xrustcore-vmess-test.sock").unwrap(),
        Port::default(),
    )
    .unwrap()
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

fn request_key() -> [u8; 16] {
    let mut key = [0u8; 16];
    for (index, slot) in key.iter_mut().enumerate() {
        *slot = 0x20 + index as u8;
    }
    key
}

fn request_iv() -> [u8; 16] {
    let mut iv = [0u8; 16];
    for (index, slot) in iv.iter_mut().enumerate() {
        *slot = index as u8;
    }
    iv
}

fn seq(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(37).wrapping_add(11))
        .collect()
}

fn option(mask: bool, pad: bool, auth_len: bool) -> RequestOption {
    let mut bits = RequestOption::CHUNK_STREAM.bits();
    if mask {
        bits |= RequestOption::CHUNK_MASKING.bits();
    }
    if pad {
        bits |= RequestOption::GLOBAL_PADDING.bits();
    }
    if auth_len {
        bits |= RequestOption::AUTHENTICATED_LENGTH.bits();
    }
    RequestOption::from_bits(bits)
}

fn server_config(users: Vec<VmessUser>) -> VmessServerConfig {
    VmessServerConfig::new(users)
        .with_handshake_timeout(WAIT)
        .with_relay_timeout(WAIT)
}

fn client_config(id: [u8; 16], security: SecurityType) -> VmessClientConfig {
    VmessClientConfig::new(id)
        .with_security(security)
        .with_timeout(WAIT)
}

fn spawn_server<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: VmessServerConfig,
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
                handle_vmess(stream, connector, &config).await
            }));
        }
        let mut results = Vec::with_capacity(connections);
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        results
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

fn spawn_banner(listener: TcpListener, banner: Vec<u8>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(&banner).await.unwrap();
        stream.shutdown().await.unwrap();
    })
}

fn spawn_sink_target(listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 512];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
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
        Err(ProxyError::Unsupported("test connector"))
    }
}

#[derive(Clone)]
struct RawRequest {
    user_id: [u8; 16],
    command: RequestCommand,
    destination: Destination,
    security: SecurityType,
    option: RequestOption,
    body_key: [u8; 16],
    body_iv: [u8; 16],
    response_header: u8,
    timestamp: i64,
    auth_random: [u8; 4],
    connection_nonce: [u8; 8],
    padding: Vec<u8>,
}

impl RawRequest {
    fn new(
        user_id: [u8; 16],
        destination: Destination,
        security: SecurityType,
        option: RequestOption,
    ) -> Self {
        Self {
            user_id,
            command: RequestCommand::Tcp,
            destination,
            security,
            option,
            body_key: [0x33; 16],
            body_iv: [0x44; 16],
            response_header: 0xAB,
            timestamp: current_secs(),
            auth_random: [1, 2, 3, 4],
            connection_nonce: [9, 8, 7, 6, 5, 4, 3, 2],
            padding: vec![0x55, 0xAA],
        }
    }

    fn encode(&self) -> Vec<u8> {
        let cmd_key = cmd_key_from_bytes(&self.user_id);
        let auth_id = create_auth_id(&cmd_key, self.timestamp, self.auth_random);
        let header = RequestHeader {
            version: VMESS_VERSION,
            body_iv: self.body_iv,
            body_key: self.body_key,
            response_header: self.response_header,
            option: self.option,
            security: self.security,
            command: self.command,
            destination: self.destination.clone(),
        };
        let mut wire = Vec::new();
        encode_request_header(
            &header,
            &cmd_key,
            &auth_id,
            &self.connection_nonce,
            &self.padding,
            &mut wire,
        )
        .unwrap();
        wire
    }
}

fn seal_custom_plain(user_id: [u8; 16], timestamp: i64, plain: &[u8]) -> Vec<u8> {
    let cmd_key = cmd_key_from_bytes(&user_id);
    let auth_id = create_auth_id(&cmd_key, timestamp, [7, 7, 7, 7]);
    let mut wire = Vec::new();
    seal_aead_request_header(
        &cmd_key,
        &auth_id,
        &[3, 4, 5, 6, 7, 8, 9, 10],
        plain,
        &mut wire,
    )
    .unwrap();
    wire
}

fn valid_plain_request(destination: Destination) -> RequestHeader {
    RequestHeader {
        version: VMESS_VERSION,
        body_iv: [0x44; 16],
        body_key: [0x33; 16],
        response_header: 0xAB,
        option: option(true, true, false),
        security: SecurityType::Aes128Gcm,
        command: RequestCommand::Tcp,
        destination,
    }
}

async fn read_raw_response_body<S>(
    stream: &mut S,
    security: SecurityType,
    option: RequestOption,
    request_key: [u8; 16],
    request_iv: [u8; 16],
    expected_header: u8,
) -> Vec<u8>
where
    S: AsyncRead + Unpin,
{
    let response_key = response_body_key(&request_key);
    let response_iv = response_body_iv(&request_iv);
    let mut header_wire = vec![0u8; 18 + 4 + 16];
    stream.read_exact(&mut header_wire).await.unwrap();
    let (_header, consumed) =
        decode_response_header(&header_wire, &response_key, &response_iv, expected_header).unwrap();
    assert_eq!(consumed, header_wire.len());

    let keys = VmessBodyKeys::response(request_key, request_iv);
    let mut reader = VmessBodyReader::new(security, option, &keys).unwrap();
    let mut output = Vec::new();
    loop {
        let mut size = vec![0u8; reader.size_len()];
        stream.read_exact(&mut size).await.unwrap();
        let info = reader.decode_size(&size).unwrap();
        if info.is_final {
            break;
        }
        let mut payload = vec![0u8; info.wire_payload_len];
        stream.read_exact(&mut payload).await.unwrap();
        let plain = reader
            .open_payload(&payload[..info.ciphertext_len()])
            .unwrap();
        output.extend_from_slice(&plain);
    }
    output
}

async fn run_rejected(
    wire: &[u8],
    config: VmessServerConfig,
) -> (Vec<u8>, Result<(), ProxyError>, usize) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let connector = Arc::new(CountingConnector::new());
    let server = spawn_server(proxy, Arc::clone(&connector), config, 1);
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    let mut results = join(server).await;
    let result = results.remove(0);
    (reply, result, connector.calls())
}

#[tokio::test]
async fn echo_roundtrip_all_securities_authlen_and_no_termination() {
    let cases = [
        (SecurityType::Aes128Gcm, false, false),
        (SecurityType::ChaCha20Poly1305, false, false),
        (SecurityType::Auto, false, false),
        (SecurityType::Aes128Gcm, true, false),
        (SecurityType::ChaCha20Poly1305, true, true),
    ];
    for (security, authenticated_length, no_termination) in cases {
        let target_listener = listener().await;
        let target_addr = target_listener.local_addr().unwrap();
        let echo = spawn_echo_chunked(target_listener, 1);

        let proxy_listener = listener().await;
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let config = server_config(vec![VmessUser::new(uuid1())]);
        let server = spawn_server(
            proxy_listener,
            Arc::new(DirectConnector::default()),
            config,
            1,
        );

        let client_config = client_config(uuid1(), security)
            .with_authenticated_length(authenticated_length)
            .with_no_termination_signal(no_termination);
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let mut vmess = connect_vmess(stream, &client_config, tcp_destination(target_addr))
            .await
            .unwrap();
        let payload = seq(20_000);
        vmess.write_all(&payload).await.unwrap();
        vmess.shutdown().await.unwrap();
        let mut response = Vec::new();
        vmess.read_to_end(&mut response).await.unwrap();
        assert_eq!(
            response, payload,
            "{security:?} auth_len={authenticated_length}"
        );
        let results = join(server).await;
        assert!(results[0].is_ok(), "{security:?}: {:?}", results[0]);
        join(echo).await;
    }
}

#[tokio::test]
async fn half_close_echo_after_eof_large_payload() {
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let echo = spawn_echo_after_eof(target_listener, 1);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let client_config = client_config(uuid1(), SecurityType::ChaCha20Poly1305);
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut vmess = connect_vmess(stream, &client_config, tcp_destination(target_addr))
        .await
        .unwrap();
    let payload = seq(30_000);
    vmess.write_all(&payload).await.unwrap();
    // Half-close: the server must forward EOF to the target while keeping the
    // response direction open until the echo finishes.
    vmess.shutdown().await.unwrap();
    let mut response = Vec::new();
    vmess.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, payload);
    let results = join(server).await;
    assert!(results[0].is_ok(), "{:?}", results[0]);
    let echoed = join(echo).await;
    assert_eq!(echoed, vec![payload]);
}

#[tokio::test]
async fn early_data_and_server_first_banner() {
    // Early data is encrypted into the same write as the request header.
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let echo = spawn_echo_chunked(target_listener, 1);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let client_config = client_config(uuid1(), SecurityType::Aes128Gcm);
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut vmess = connect_vmess_with_early_data(
        stream,
        &client_config,
        tcp_destination(target_addr),
        b"early-data-payload",
    )
    .await
    .unwrap();
    vmess.write_all(b"+later").await.unwrap();
    vmess.shutdown().await.unwrap();
    let mut response = Vec::new();
    vmess.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"early-data-payload+later");
    eprintln!("early: before server join");
    let results = join(server).await;
    eprintln!("early: after server join");
    assert!(results[0].is_ok(), "{:?}", results[0]);
    join(echo).await;

    // Server-first target data is preserved after the response header.
    let banner = b"server-first-banner".to_vec();
    let banner_listener = listener().await;
    let banner_addr = banner_listener.local_addr().unwrap();
    let banner_task = spawn_banner(banner_listener, banner.clone());
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut vmess = connect_vmess(stream, &client_config, tcp_destination(banner_addr))
        .await
        .unwrap();
    // The VMess handler relays both directions; close the client write half
    // so the banner-only target's EOF finishes the relay.
    vmess.shutdown().await.unwrap();
    let mut received = Vec::new();
    vmess.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, banner);
    let results = join(server).await;
    assert!(results[0].is_ok(), "{:?}", results[0]);
    join(banner_task).await;
}

#[tokio::test]
async fn fragmented_request_and_raw_client_response() {
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let echo = spawn_echo_chunked(target_listener, 1);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );

    let option = option(true, true, true);
    let request = RawRequest {
        option,
        security: SecurityType::Aes128Gcm,
        body_key: request_key(),
        body_iv: request_iv(),
        ..RawRequest::new(
            uuid1(),
            tcp_destination(target_addr),
            SecurityType::Aes128Gcm,
            option,
        )
    };
    let mut wire = request.encode();
    let keys = VmessBodyKeys::request(request.body_key, request.body_iv);
    let mut writer = VmessBodyWriter::new(request.security, request.option, &keys).unwrap();
    let payload = seq(5000);
    writer.write_chunk(&payload, &mut wire).unwrap();
    writer.write_final_chunk(&mut wire).unwrap();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let sizes = [1usize, 2, 3, 5, 8, 13];
    let mut offset = 0usize;
    let mut index = 0usize;
    while offset < wire.len() {
        let size = sizes[index % sizes.len()].min(wire.len() - offset);
        client
            .write_all(&wire[offset..offset + size])
            .await
            .unwrap();
        offset += size;
        index += 1;
        tokio::task::yield_now().await;
    }
    client.shutdown().await.unwrap();

    let response = read_raw_response_body(
        &mut client,
        request.security,
        request.option,
        request.body_key,
        request.body_iv,
        request.response_header,
    )
    .await;
    assert_eq!(response, payload);
    let results = join(server).await;
    assert!(results[0].is_ok(), "{:?}", results[0]);
    join(echo).await;
}

#[tokio::test]
async fn multiple_clients_and_users() {
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let echo = spawn_echo_chunked(target_listener, 6);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let config = server_config(vec![
        VmessUser::new(uuid1()).with_email("user1").with_level(1),
        VmessUser::new(uuid2()).with_email("user2").with_level(2),
    ]);
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        config,
        6,
    );
    let mut clients = tokio::task::JoinSet::new();
    for index in 0..6usize {
        let id = if index % 2 == 0 { uuid1() } else { uuid2() };
        let security = match index % 3 {
            0 => SecurityType::Aes128Gcm,
            1 => SecurityType::ChaCha20Poly1305,
            _ => SecurityType::Auto,
        };
        let authenticated_length = index % 2 == 0;
        let destination = tcp_destination(target_addr);
        clients.spawn(async move {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let client_config =
                client_config(id, security).with_authenticated_length(authenticated_length);
            let mut vmess = connect_vmess(stream, &client_config, destination)
                .await
                .unwrap();
            let payload = seq(2000 + index * 4000);
            vmess.write_all(&payload).await.unwrap();
            vmess.shutdown().await.unwrap();
            let mut response = Vec::new();
            vmess.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, payload);
        });
    }
    while let Some(result) = clients.join_next().await {
        result.unwrap();
    }
    let results = join(server).await;
    for result in results {
        assert!(result.is_ok(), "{result:?}");
    }
    join(echo).await;
}

#[tokio::test]
async fn rejects_unknown_users_bad_auth_ids_and_replays() {
    let destination = local_tcp_destination();
    let option = option(false, false, false);

    // Unknown UUID.
    let unknown = RawRequest {
        user_id: uuid2(),
        ..RawRequest::new(
            uuid2(),
            destination.clone(),
            SecurityType::Aes128Gcm,
            option,
        )
    }
    .encode();
    let (reply, result, calls) =
        run_rejected(&unknown, server_config(vec![VmessUser::new(uuid1())])).await;
    assert!(reply.is_empty());
    assert!(matches!(result, Err(ProxyError::Authentication)));
    assert_eq!(calls, 0);

    // Corrupted AuthID CRC.
    let valid = RawRequest::new(
        uuid1(),
        destination.clone(),
        SecurityType::Aes128Gcm,
        option,
    );
    let mut bad_crc = valid.encode();
    bad_crc[3] ^= 0x01;
    let (reply, result, calls) =
        run_rejected(&bad_crc, server_config(vec![VmessUser::new(uuid1())])).await;
    assert!(reply.is_empty());
    assert!(matches!(result, Err(ProxyError::Authentication)));
    assert_eq!(calls, 0);

    // AuthID time outside ±120 s and negative timestamps.
    let stale = RawRequest {
        timestamp: current_secs() - 600,
        ..valid.clone()
    }
    .encode();
    let (_, result, calls) =
        run_rejected(&stale, server_config(vec![VmessUser::new(uuid1())])).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::AuthIdInvalidTime))
    ));
    assert_eq!(calls, 0);

    let future = RawRequest {
        timestamp: current_secs() + 600,
        ..valid.clone()
    }
    .encode();
    let (_, result, calls) =
        run_rejected(&future, server_config(vec![VmessUser::new(uuid1())])).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::AuthIdInvalidTime))
    ));
    assert_eq!(calls, 0);

    let negative = RawRequest {
        timestamp: -1,
        ..valid.clone()
    }
    .encode();
    let (_, result, calls) =
        run_rejected(&negative, server_config(vec![VmessUser::new(uuid1())])).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::AuthIdNegativeTime))
    ));
    assert_eq!(calls, 0);

    // Replaying the exact AuthID/header is rejected across connections.
    let replay_proxy = listener().await;
    let replay_address = replay_proxy.local_addr().unwrap();
    let replay_connector = Arc::new(CountingConnector::new());
    let replay_config = server_config(vec![VmessUser::new(uuid1())]);
    let replay_server_task = spawn_server(
        replay_proxy,
        Arc::clone(&replay_connector),
        replay_config,
        2,
    );
    let replay_wire = valid.encode();
    for _ in 0..2 {
        let mut client = TcpStream::connect(replay_address).await.unwrap();
        client.write_all(&replay_wire).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
        assert!(reply.is_empty());
    }
    let results = join(replay_server_task).await;
    assert!(matches!(
        results[0],
        Err(ProxyError::Unsupported("test connector"))
    ));
    assert!(matches!(
        results[1],
        Err(ProxyError::Vmess(VmessError::AuthIdReplay))
    ));
    assert_eq!(replay_connector.calls(), 1);

    // Same (user, bodyKey, bodyIV) with a fresh AuthID triggers session replay.
    let second_header = RawRequest {
        auth_random: [9, 9, 9, 9],
        ..valid.clone()
    }
    .encode();
    let replay_proxy = listener().await;
    let replay_address = replay_proxy.local_addr().unwrap();
    let replay_connector = Arc::new(CountingConnector::new());
    let replay_config = server_config(vec![VmessUser::new(uuid1())]);
    let replay_task = spawn_server(
        replay_proxy,
        Arc::clone(&replay_connector),
        replay_config,
        2,
    );
    let first_wire = valid.encode();
    for wire in [first_wire, second_header] {
        let mut client = TcpStream::connect(replay_address).await.unwrap();
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
        assert!(reply.is_empty());
    }
    let results = join(replay_task).await;
    assert!(matches!(
        results[0],
        Err(ProxyError::Unsupported("test connector"))
    ));
    assert!(matches!(
        results[1],
        Err(ProxyError::Vmess(VmessError::SessionReplay))
    ));
}

#[tokio::test]
async fn rejects_bad_headers_commands_and_options() {
    let destination = local_tcp_destination();
    let user = || vec![VmessUser::new(uuid1())];
    let base = valid_plain_request(destination.clone());
    let mut plain = Vec::new();
    encode_request_header_plain(&base, &[1, 2, 3], &mut plain).unwrap();

    // Invalid version.
    let mut bad_version = plain.clone();
    bad_version[0] = 2;
    let wire = seal_custom_plain(uuid1(), current_secs(), &bad_version);
    let (reply, result, calls) = run_rejected(&wire, server_config(user())).await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::InvalidVersion(2)))
    ));
    assert_eq!(calls, 0);

    // Unsupported security values on the wire: UNKNOWN (0) and AUTO (2).
    for security_byte in [0u8, 2u8] {
        let mut bad_security = plain.clone();
        bad_security[35] = (bad_security[35] & 0xf0) | security_byte;
        let wire = seal_custom_plain(uuid1(), current_secs(), &bad_security);
        let (_, result, calls) = run_rejected(&wire, server_config(user())).await;
        assert!(
            matches!(
                result,
                Err(ProxyError::Vmess(VmessError::UnsupportedSecurity(_)))
            ),
            "{security_byte}: {result:?}"
        );
        assert_eq!(calls, 0);
    }

    // Non-zero reserved byte.
    let mut bad_reserved = plain.clone();
    bad_reserved[36] = 1;
    let wire = seal_custom_plain(uuid1(), current_secs(), &bad_reserved);
    let (_, result, calls) = run_rejected(&wire, server_config(user())).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::InvalidReserved(1)))
    ));
    assert_eq!(calls, 0);

    // Bad FNV-1a checksum.
    let mut bad_checksum = plain.clone();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] ^= 0x01;
    let wire = seal_custom_plain(uuid1(), current_secs(), &bad_checksum);
    let (_, result, calls) = run_rejected(&wire, server_config(user())).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::ChecksumMismatch { .. }))
    ));
    assert_eq!(calls, 0);

    // Oversized plaintext length claim is rejected before its payload arrives.
    let oversized = vec![0u8; MAX_REQUEST_PLAINTEXT_HEADER_LEN + 1];
    let wire = seal_custom_plain(uuid1(), current_secs(), &oversized);
    let (_, result, calls) = run_rejected(
        &wire[..AUTH_ID_LEN + 18 + CONNECTION_NONCE_LEN],
        server_config(user()),
    )
    .await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::HeaderTooLarge(_)))
    ));
    assert_eq!(calls, 0);

    // Corrupt AEAD length tag and payload tag.
    let cmd_key = cmd_key_from_bytes(&uuid1());
    let auth_id = create_auth_id(&cmd_key, current_secs(), [4, 4, 4, 4]);
    let mut bad_length = auth_id.to_vec();
    bad_length.extend_from_slice(&[0u8; 18]);
    bad_length.extend_from_slice(&[0u8; 8]);
    let (_, result, calls) = run_rejected(&bad_length, server_config(user())).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::Aead("request header length")))
    ));
    assert_eq!(calls, 0);

    let valid_request = RawRequest::new(
        uuid1(),
        destination.clone(),
        SecurityType::Aes128Gcm,
        option(false, false, false),
    );
    let mut bad_payload_tag = valid_request.encode();
    let last = bad_payload_tag.len() - 1;
    bad_payload_tag[last] ^= 0x01;
    let (_, result, calls) = run_rejected(&bad_payload_tag, server_config(user())).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::Aead(
            "request header payload"
        )))
    ));
    assert_eq!(calls, 0);

    // Truncated headers at every stage.
    let full = valid_request.encode();
    for prefix_len in [
        0usize,
        1,
        8,
        15,
        16,
        17,
        25,
        33,
        34,
        41,
        42,
        43,
        60,
        full.len() - 1,
    ] {
        let (reply, result, calls) = run_rejected(&full[..prefix_len], server_config(user())).await;
        assert!(reply.is_empty());
        assert!(result.is_err(), "prefix {prefix_len}");
        assert_eq!(calls, 0, "prefix {prefix_len}");
    }

    // UDP and Mux commands are supported and covered by `vmess_udp.rs` and
    // `vmess_mux.rs`; this test only checks rejected TCP headers/options.

    // Global padding without chunk masking is rejected before dialing.
    let bad_option = RequestOption::from_bits(RequestOption::GLOBAL_PADDING.bits());
    let header =
        RawRequest::new(uuid1(), destination, SecurityType::Aes128Gcm, bad_option).encode();
    let (_, result, calls) = run_rejected(&header, server_config(user())).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::InvalidOption(_)))
    ));
    assert_eq!(calls, 0);

    // Unknown garbage and empty streams never panic and never dial.
    let (reply, result, calls) =
        run_rejected(&[0xde, 0xad, 0xbe, 0xef], server_config(user())).await;
    assert!(reply.is_empty());
    assert!(result.is_err());
    assert_eq!(calls, 0);
    let (reply, result, calls) = run_rejected(&[], server_config(user())).await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::Truncated))
    ));
    assert_eq!(calls, 0);

    // A server configured without users rejects before reading the stream.
    let (reply, result, calls) = run_rejected(&full, server_config(Vec::new())).await;
    assert!(reply.is_empty());
    assert!(matches!(result, Err(ProxyError::Authentication)));
    assert_eq!(calls, 0);

    // Zero-capacity replay cache fails closed before dialing.
    let zero_config = server_config(user()).with_replay_capacity(0);
    let (_, result, calls) = run_rejected(&valid_request.encode(), zero_config).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::AuthIdReplay))
    ));
    assert_eq!(calls, 0);
}

#[tokio::test]
async fn bad_body_frames_fail_relay_without_panicking() {
    let option_auth_len = option(true, true, true);
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let echo = spawn_echo_chunked(target_listener, 1);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let request = RawRequest {
        option: option_auth_len,
        body_key: request_key(),
        body_iv: request_iv(),
        ..RawRequest::new(
            uuid1(),
            tcp_destination(target_addr),
            SecurityType::Aes128Gcm,
            option_auth_len,
        )
    };
    let mut wire = request.encode();
    // Invalid authenticated length tag for the first body chunk.
    wire.extend_from_slice(&[0u8; 18]);
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    let results = join(server).await;
    assert!(
        matches!(results[0], Err(ProxyError::Io(ref error)) if error.kind() == io::ErrorKind::InvalidData),
        "{:?}",
        results[0]
    );
    join(echo).await;

    // Padding underflow in an unauthenticated size field.
    let option_mask_padding = option(true, true, false);
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let echo = spawn_echo_chunked(target_listener, 1);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let request = RawRequest {
        option: option_mask_padding,
        body_key: request_key(),
        body_iv: request_iv(),
        ..RawRequest::new(
            uuid1(),
            tcp_destination(target_addr),
            SecurityType::Aes128Gcm,
            option_mask_padding,
        )
    };
    let mut wire = request.encode();
    let mut encoder = xrustcore_proxy::vmess::ShakeSizeParser::new(&request.body_iv);
    let padding_len = encoder.next_padding_len();
    assert!(padding_len > 0);
    let mut size_wire = Vec::new();
    xrustcore_proxy::vmess::ChunkSizeEncoder::encode(&mut encoder, 0, &mut size_wire);
    wire.extend_from_slice(&size_wire);
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    let results = join(server).await;
    assert!(
        matches!(results[0], Err(ProxyError::Io(ref error)) if error.kind() == io::ErrorKind::InvalidData),
        "{:?}",
        results[0]
    );
    join(echo).await;
}

#[tokio::test]
async fn dial_failures_close_without_response_header() {
    // Closed port through DirectConnector.
    let closed = listener().await;
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let request = RawRequest::new(
        uuid1(),
        tcp_destination(closed_addr),
        SecurityType::Aes128Gcm,
        option(false, false, false),
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&request.encode()).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(
        matches!(results[0], Err(ProxyError::Socket(_))),
        "{:?}",
        results[0]
    );

    // Connector error propagates and the connector is called once.
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let connector = Arc::new(CountingConnector::new());
    let server = spawn_server(
        proxy,
        Arc::clone(&connector),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client
        .write_all(
            &RawRequest::new(
                uuid1(),
                local_tcp_destination(),
                SecurityType::Aes128Gcm,
                option(false, false, false),
            )
            .encode(),
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut reply)).await.unwrap();
    assert!(reply.is_empty());
    let results = join(server).await;
    assert!(matches!(
        results[0],
        Err(ProxyError::Unsupported("test connector"))
    ));
    assert_eq!(connector.calls(), 1);
}

#[tokio::test]
async fn timeouts_and_abort_close_both_sides() {
    // Server handshake timeout after a valid AuthID and partial header.
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let connector = Arc::new(CountingConnector::new());
    let timeout_config = VmessServerConfig {
        handshake_timeout: Duration::from_millis(100),
        ..server_config(vec![VmessUser::new(uuid1())])
    };
    let server = spawn_server(proxy, Arc::clone(&connector), timeout_config, 1);
    let full = RawRequest::new(
        uuid1(),
        local_tcp_destination(),
        SecurityType::Aes128Gcm,
        option(false, false, false),
    )
    .encode();
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&full[..20]).await.unwrap();
    let results = join(server).await;
    assert!(matches!(
        results[0],
        Err(ProxyError::Timeout("VMess handshake"))
    ));
    assert_eq!(connector.calls(), 0);
    let mut buf = [0u8; 4];
    let read = timeout(WAIT, client.read(&mut buf)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));

    // Relay timeout closes the client and the target.
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let sink = spawn_sink_target(target_listener);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let relay_config = server_config(vec![VmessUser::new(uuid1())])
        .with_handshake_timeout(WAIT)
        .with_relay_timeout(Duration::from_millis(200));
    let server = spawn_server(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        relay_config,
        1,
    );
    let client_config = client_config(uuid1(), SecurityType::Aes128Gcm);
    let mut client = connect_vmess(
        TcpStream::connect(proxy_addr).await.unwrap(),
        &client_config,
        tcp_destination(target_addr),
    )
    .await
    .unwrap();
    let results = join(server).await;
    assert!(
        matches!(results[0], Err(ProxyError::Timeout("relay"))),
        "{:?}",
        results[0]
    );
    let mut buffer = [0u8; 8];
    let read = timeout(WAIT, client.read(&mut buffer)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
    join(sink).await;

    // Aborting the handler future closes the client and target streams.
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let sink = spawn_sink_target(target_listener);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let client_stream = TcpStream::connect(proxy_addr).await.unwrap();
    let (server_stream, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
    let handler_config = server_config(vec![VmessUser::new(uuid1())]);
    let handler = tokio::spawn(async move {
        handle_vmess(
            server_stream,
            Arc::new(DirectConnector::default()),
            &handler_config,
        )
        .await
    });
    let mut client = connect_vmess(client_stream, &client_config, tcp_destination(target_addr))
        .await
        .unwrap();
    handler.abort();
    let join_error = handler.await.unwrap_err();
    assert!(join_error.is_cancelled());
    let mut buffer = [0u8; 8];
    let read = timeout(WAIT, client.read(&mut buffer)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
    join(sink).await;
}

fn fixed_inputs(response_header: u8) -> VmessHandshakeInputs {
    VmessHandshakeInputs {
        timestamp: Some(1_700_000_000),
        auth_id_random: Some([1, 2, 3, 4]),
        connection_nonce: Some([5, 6, 7, 8, 9, 10, 11, 12]),
        body_key: Some(request_key()),
        body_iv: Some(request_iv()),
        response_header: Some(response_header),
        header_padding: Some(vec![0xde, 0xad, 0xbe]),
    }
}

fn response_header_wire(inputs: &VmessHandshakeInputs, response_header: u8) -> Vec<u8> {
    let body_key = inputs.body_key.unwrap();
    let body_iv = inputs.body_iv.unwrap();
    let keys = VmessBodyKeys::response(body_key, body_iv);
    let header = ResponseHeader {
        response_header,
        option: xrustcore_proxy::vmess::ResponseOption::NONE,
    };
    let mut wire = Vec::new();
    encode_response_header(&header, keys.payload_key(), keys.payload_iv(), &mut wire).unwrap();
    wire
}

async fn fake_response_exchange(
    inputs: &VmessHandshakeInputs,
    config: &VmessClientConfig,
    response: Vec<u8>,
    delay: Option<Duration>,
) -> Result<VmessStream<DuplexStream>, ProxyError> {
    let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
    let server = tokio::spawn(async move {
        let mut scratch = [0u8; 512];
        let _ = server_io.read(&mut scratch).await;
        if let Some(delay) = delay {
            sleep(delay).await;
        }
        if !response.is_empty() {
            let _ = server_io.write_all(&response).await;
        }
        let _ = server_io.shutdown().await;
    });
    let result =
        connect_vmess_with_inputs(client_io, config, local_tcp_destination(), inputs).await;
    if result.is_err() {
        server.abort();
    } else {
        server.await.unwrap();
    }
    result
}

#[tokio::test]
async fn deterministic_client_header_and_fake_response_stream() {
    let inputs = fixed_inputs(0x5A);
    let config = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::Aes128Gcm)
        .with_timeout(WAIT);
    let target = local_tcp_destination();

    let expected_header = RequestHeader {
        version: VMESS_VERSION,
        body_iv: request_iv(),
        body_key: request_key(),
        response_header: 0x5A,
        option: config.option,
        security: SecurityType::Aes128Gcm,
        command: RequestCommand::Tcp,
        destination: target.clone(),
    };
    let cmd_key = cmd_key_from_bytes(&uuid1());
    let auth_id = create_auth_id(&cmd_key, 1_700_000_000, [1, 2, 3, 4]);
    let expected_nonce = [5u8, 6, 7, 8, 9, 10, 11, 12];
    let mut expected_wire = Vec::new();
    encode_request_header(
        &expected_header,
        &cmd_key,
        &auth_id,
        &expected_nonce,
        &[0xde, 0xad, 0xbe],
        &mut expected_wire,
    )
    .unwrap();

    let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
    let expected_for_server = expected_wire.clone();
    let server = tokio::spawn(async move {
        let mut request = vec![0u8; expected_for_server.len()];
        server_io.read_exact(&mut request).await.unwrap();
        let response_keys = VmessBodyKeys::response(request_key(), request_iv());
        let header = ResponseHeader {
            response_header: 0x5A,
            option: xrustcore_proxy::vmess::ResponseOption::NONE,
        };
        let mut wire = Vec::new();
        encode_response_header(
            &header,
            response_keys.payload_key(),
            response_keys.payload_iv(),
            &mut wire,
        )
        .unwrap();
        let mut writer = VmessBodyWriter::new(
            SecurityType::Aes128Gcm,
            option(true, true, false),
            &response_keys,
        )
        .unwrap();
        writer
            .write_chunk(b"fake response body", &mut wire)
            .unwrap();
        writer.write_final_chunk(&mut wire).unwrap();
        server_io.write_all(&wire).await.unwrap();
        server_io.shutdown().await.unwrap();
        request
    });
    let mut stream = connect_vmess_with_inputs(client_io, &config, target, &inputs)
        .await
        .unwrap();
    let captured: Vec<u8> = server.await.unwrap();
    assert_eq!(captured, expected_wire);
    let decoded_auth =
        decode_auth_id(&cmd_key, &captured[..AUTH_ID_LEN].try_into().unwrap()).unwrap();
    assert_eq!(decoded_auth.time, 1_700_000_000);
    assert_eq!(decoded_auth.random, [1, 2, 3, 4]);
    let (decoded_header, consumed) = decode_request_header(&captured, &cmd_key).unwrap();
    assert_eq!(consumed, captured.len());
    assert_eq!(decoded_header, expected_header);

    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"fake response body");
}

#[tokio::test]
async fn client_rejects_bad_response_headers_and_body_frames() {
    let inputs = fixed_inputs(0x5A);
    let config = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::Aes128Gcm)
        .with_timeout(WAIT);

    // Response header byte mismatch.
    let wrong_header = response_header_wire(&inputs, 0x5B);
    let result = fake_response_exchange(&inputs, &config, wrong_header, None).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::ResponseHeaderMismatch {
            expected: 0x5A,
            actual: 0x5B
        }))
    ));

    // Corrupted AEAD tag in the response header.
    let mut corrupt = response_header_wire(&inputs, 0x5A);
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    let result = fake_response_exchange(&inputs, &config, corrupt, None).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::Aead(_)))
    ));

    // Truncated response header.
    let truncated = response_header_wire(&inputs, 0x5A)[..10].to_vec();
    let result = fake_response_exchange(&inputs, &config, truncated, None).await;
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::Truncated))
    ));

    // Response header timeout.
    let timeout_config = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::Aes128Gcm)
        .with_timeout(Duration::from_millis(100));
    let result = fake_response_exchange(
        &inputs,
        &timeout_config,
        response_header_wire(&inputs, 0x5A),
        Some(Duration::from_millis(400)),
    )
    .await;
    assert!(matches!(result, Err(ProxyError::Timeout("VMess response"))));

    // Corrupted body frame after a valid response header.
    let plain_config = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::Aes128Gcm)
        .with_option(option(false, false, false))
        .with_timeout(WAIT);
    let mut body_wire = response_header_wire(&inputs, 0x5A);
    let header_len = body_wire.len();
    let keys = VmessBodyKeys::response(request_key(), request_iv());
    let mut writer =
        VmessBodyWriter::new(SecurityType::Aes128Gcm, option(false, false, false), &keys).unwrap();
    writer.write_chunk(b"body", &mut body_wire).unwrap();
    body_wire[header_len + 2] ^= 0x01;
    let result = fake_response_exchange(&inputs, &plain_config, body_wire, None).await;
    let mut stream = result.unwrap();
    let mut buffer = [0u8; 16];
    let error = stream.read(&mut buffer).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    // A valid response body stream keeps bytes after the header intact.
    let mut valid_body = response_header_wire(&inputs, 0x5A);
    let mut writer =
        VmessBodyWriter::new(SecurityType::Aes128Gcm, plain_config.option, &keys).unwrap();
    writer.write_chunk(b"hello", &mut valid_body).unwrap();
    writer.write_final_chunk(&mut valid_body).unwrap();
    let mut stream = fake_response_exchange(&inputs, &plain_config, valid_body, None)
        .await
        .unwrap();
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"hello");
}

async fn expect_client_reject(config: &VmessClientConfig, target: Destination) -> ProxyError {
    let (client_io, mut server_io) = tokio::io::duplex(1024);
    let result = connect_vmess(client_io, config, target).await;
    let error = match result {
        Ok(_) => panic!("handshake unexpectedly succeeded"),
        Err(error) => error,
    };
    let mut bytes = Vec::new();
    server_io.read_to_end(&mut bytes).await.unwrap();
    assert!(bytes.is_empty());
    error
}

#[tokio::test]
async fn client_rejects_unsupported_targets_and_options_before_writing() {
    let config = client_config(uuid1(), SecurityType::Aes128Gcm);
    let error =
        expect_client_reject(&config, udp_destination("127.0.0.1:53".parse().unwrap())).await;
    assert!(matches!(error, ProxyError::Unsupported("VMess UDP")));
    let error = expect_client_reject(&config, unix_destination()).await;
    assert!(matches!(
        error,
        ProxyError::Unsupported("VMess Unix destination")
    ));

    let unknown_security = client_config(uuid1(), SecurityType::Unknown);
    let error = expect_client_reject(&unknown_security, local_tcp_destination()).await;
    assert!(matches!(
        error,
        ProxyError::Vmess(VmessError::UnsupportedSecurity(0))
    ));

    let bad_option = VmessClientConfig::new(uuid1())
        .with_security(SecurityType::Aes128Gcm)
        .with_option(RequestOption::from_bits(
            RequestOption::GLOBAL_PADDING.bits(),
        ));
    let error = expect_client_reject(&bad_option, local_tcp_destination()).await;
    assert!(matches!(
        error,
        ProxyError::Vmess(VmessError::InvalidOption(_))
    ));
}

fn proto_user(
    id: &str,
    security: Option<ProtoSecurityType>,
    experiments: &str,
    email: &str,
    level: u32,
) -> ProtoUser {
    ProtoUser {
        level,
        email: email.to_owned(),
        account: Some(TypedMessage::pack(&ProtoAccount {
            id: id.to_owned(),
            security_settings: security.map(|security| SecurityConfig {
                r#type: security.into(),
            }),
            tests_enabled: experiments.to_owned(),
        })),
    }
}

fn proto_ip(bytes: Vec<u8>) -> IpOrDomain {
    IpOrDomain {
        address: Some(ip_or_domain::Address::Ip(bytes)),
    }
}

fn proto_domain(domain: &str) -> IpOrDomain {
    IpOrDomain {
        address: Some(ip_or_domain::Address::Domain(domain.to_owned())),
    }
}

#[test]
fn proto_config_conversions_and_user_builders() {
    let inbound = proto_inbound::Config {
        user: vec![
            proto_user(
                UUID1,
                Some(ProtoSecurityType::Aes128Gcm),
                "",
                "one@example.test",
                5,
            ),
            proto_user("corpus-vmess", None, "", "", 0),
        ],
        default: Some(proto_inbound::DefaultConfig { level: 1 }),
    };
    let server = VmessServerConfig::try_from(&inbound).unwrap();
    assert_eq!(server.users.len(), 2);
    assert_eq!(server.users[0].id, uuid1());
    assert_eq!(server.users[0].email.as_deref(), Some("one@example.test"));
    assert_eq!(server.users[0].level, 5);
    assert_eq!(
        server.users[1].id,
        *xrustcore_util::Uuid::parse_xray("corpus-vmess")
            .unwrap()
            .as_bytes()
    );
    assert_eq!(server.users[1].email, None);
    assert_eq!(server.users[0].cmd_key(), cmd_key_from_bytes(&uuid1()));

    // Inbound error cases.
    let missing_account = proto_inbound::Config {
        user: vec![ProtoUser {
            level: 0,
            email: String::new(),
            account: None,
        }],
        default: None,
    };
    assert!(matches!(
        VmessServerConfig::try_from(&missing_account),
        Err(VmessConfigError::MissingAccount)
    ));
    let wrong_type = proto_inbound::Config {
        user: vec![ProtoUser {
            level: 0,
            email: String::new(),
            account: Some(TypedMessage {
                r#type: "xray.proxy.trojan.Account".to_owned(),
                value: Vec::new(),
            }),
        }],
        default: None,
    };
    assert!(matches!(
        VmessServerConfig::try_from(&wrong_type),
        Err(VmessConfigError::Account(_))
    ));
    let invalid_id = proto_inbound::Config {
        user: vec![proto_user(
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            None,
            "",
            "",
            0,
        )],
        default: None,
    };
    assert!(matches!(
        VmessServerConfig::try_from(&invalid_id),
        Err(VmessConfigError::InvalidId(_))
    ));

    // Outbound conversion with experiments and explicit security.
    let outbound = proto_outbound::Config {
        receiver: Some(ServerEndpoint {
            address: Some(proto_ip(vec![127, 0, 0, 1])),
            port: 8443,
            user: Some(proto_user(
                UUID2,
                Some(ProtoSecurityType::Chacha20Poly1305),
                "AuthenticatedLength|NoTerminationSignal",
                "out@example.test",
                7,
            )),
        }),
        multiplex: None,
    };
    let client = VmessClientConfig::try_from(&outbound).unwrap();
    assert_eq!(client.id(), &uuid2());
    assert_eq!(client.user.email.as_deref(), Some("out@example.test"));
    assert_eq!(client.user.level, 7);
    assert_eq!(client.security, SecurityType::ChaCha20Poly1305);
    assert_eq!(
        client.server,
        Some(tcp_destination("127.0.0.1:8443".parse().unwrap()))
    );
    assert!(client.option.contains(RequestOption::AUTHENTICATED_LENGTH));
    assert!(client.option.contains(RequestOption::CHUNK_MASKING));
    assert!(client.option.contains(RequestOption::GLOBAL_PADDING));
    assert!(client.option.contains(RequestOption::CHUNK_STREAM));
    assert!(client.no_termination_signal);

    // Defaults: missing security settings -> AUTO, no experiments.
    let auto_outbound = proto_outbound::Config {
        receiver: Some(ServerEndpoint {
            address: Some(proto_domain("entry.example.test")),
            port: 443,
            user: Some(proto_user(UUID1, None, "", "", 0)),
        }),
        multiplex: None,
    };
    let auto_client = VmessClientConfig::try_from(&auto_outbound).unwrap();
    assert_eq!(auto_client.security, SecurityType::Auto);
    assert!(
        !auto_client
            .option
            .contains(RequestOption::AUTHENTICATED_LENGTH)
    );
    assert!(!auto_client.no_termination_signal);
    assert_eq!(
        auto_client.server,
        Some(
            Destination::new(
                Network::Tcp,
                Address::Domain("entry.example.test".to_owned()),
                Port::new(443),
            )
            .unwrap()
        )
    );
    assert_eq!(
        auto_client.resolved_security().unwrap(),
        SecurityType::Auto.resolve().unwrap()
    );

    // Explicit UNKNOWN and undefined enum values.
    let unknown_outbound = proto_outbound::Config {
        receiver: Some(ServerEndpoint {
            address: Some(proto_ip(vec![127, 0, 0, 1])),
            port: 1,
            user: Some(proto_user(
                UUID1,
                Some(ProtoSecurityType::Unknown),
                "",
                "",
                0,
            )),
        }),
        multiplex: None,
    };
    assert_eq!(
        VmessClientConfig::try_from(&unknown_outbound)
            .unwrap()
            .security,
        SecurityType::Unknown
    );
    let mut bad_enum = proto_user(UUID1, None, "", "", 0);
    bad_enum.account = Some(TypedMessage::pack(&ProtoAccount {
        id: UUID1.to_owned(),
        security_settings: Some(SecurityConfig { r#type: 99 }),
        tests_enabled: String::new(),
    }));
    let bad_enum_config = proto_outbound::Config {
        receiver: Some(ServerEndpoint {
            address: Some(proto_ip(vec![127, 0, 0, 1])),
            port: 1,
            user: Some(bad_enum),
        }),
        multiplex: None,
    };
    assert!(matches!(
        VmessClientConfig::try_from(&bad_enum_config),
        Err(VmessConfigError::UnsupportedSecurity(99))
    ));

    // Outbound error cases.
    assert!(matches!(
        VmessClientConfig::try_from(proto_outbound::Config::default()),
        Err(VmessConfigError::MissingServer)
    ));
    let missing_user = proto_outbound::Config {
        receiver: Some(ServerEndpoint {
            address: Some(proto_ip(vec![127, 0, 0, 1])),
            port: 443,
            user: None,
        }),
        multiplex: None,
    };
    assert!(matches!(
        VmessClientConfig::try_from(&missing_user),
        Err(VmessConfigError::MissingUser)
    ));
    let missing_address = proto_outbound::Config {
        receiver: Some(ServerEndpoint {
            address: None,
            port: 443,
            user: Some(proto_user(UUID1, None, "", "", 0)),
        }),
        multiplex: None,
    };
    assert!(matches!(
        VmessClientConfig::try_from(&missing_address),
        Err(VmessConfigError::MissingAddress)
    ));
    for port in [0u32, 70_000] {
        let config = proto_outbound::Config {
            receiver: Some(ServerEndpoint {
                address: Some(proto_ip(vec![127, 0, 0, 1])),
                port,
                user: Some(proto_user(UUID1, None, "", "", 0)),
            }),
            multiplex: None,
        };
        assert!(matches!(
            VmessClientConfig::try_from(&config),
            Err(VmessConfigError::InvalidPort(_))
        ));
    }
    let bad_ip = proto_outbound::Config {
        receiver: Some(ServerEndpoint {
            address: Some(proto_ip(vec![1, 2, 3])),
            port: 443,
            user: Some(proto_user(UUID1, None, "", "", 0)),
        }),
        multiplex: None,
    };
    assert!(matches!(
        VmessClientConfig::try_from(&bad_ip),
        Err(VmessConfigError::InvalidIpLength(3))
    ));

    // User/client builder helpers.
    let user = VmessUser::parse(UUID1)
        .unwrap()
        .with_email("builder@example.test")
        .with_level(9);
    assert_eq!(user.id, uuid1());
    assert_eq!(user.email.as_deref(), Some("builder@example.test"));
    assert_eq!(user.level, 9);
    assert!(VmessUser::parse("not a valid uuid because it is far too long").is_err());
    let client = VmessClientConfig::from_uuid(xrustcore_proxy::vmess::Uuid::parse(UUID1).unwrap())
        .with_security(SecurityType::Aes128Gcm)
        .with_server(local_tcp_destination())
        .with_timeout(Duration::from_secs(1))
        .with_authenticated_length(true);
    assert_eq!(client.id(), &uuid1());
    assert!(client.option.contains(RequestOption::AUTHENTICATED_LENGTH));
    assert_eq!(client.handshake_timeout, Duration::from_secs(1));
    assert!(client.server.is_some());
}

#[tokio::test]
async fn serve_vmess_accepts_multiple_clients_and_aborts() {
    let target_listener = listener().await;
    let target_addr = target_listener.local_addr().unwrap();
    let echo = spawn_echo_chunked(target_listener, 3);
    let proxy_listener = listener().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let config = Arc::new(server_config(vec![VmessUser::new(uuid1())]));
    let serve = tokio::spawn(serve_vmess(
        proxy_listener,
        Arc::new(DirectConnector::default()),
        config,
    ));
    let mut clients = tokio::task::JoinSet::new();
    for index in 0..3usize {
        let destination = tcp_destination(target_addr);
        clients.spawn(async move {
            let stream = TcpStream::connect(proxy_addr).await.unwrap();
            let config = client_config(uuid1(), SecurityType::Aes128Gcm);
            let mut vmess = connect_vmess(stream, &config, destination).await.unwrap();
            let payload = seq(1024 + index);
            vmess.write_all(&payload).await.unwrap();
            vmess.shutdown().await.unwrap();
            let mut response = Vec::new();
            vmess.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, payload);
        });
    }
    while let Some(result) = clients.join_next().await {
        result.unwrap();
    }
    join(echo).await;
    serve.abort();
    let error = serve.await.unwrap_err();
    assert!(error.is_cancelled());
}

#[tokio::test]
async fn raw_tcp_request_header_drainer_matches_go_behavior() {
    // An invalid user after the 16-byte AuthID triggers Go's behavior-seed
    // drainer on raw TCP: the server keeps reading its deterministic remainder
    // before closing, and preserves the original authentication error.
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let connector = Arc::new(CountingConnector::new());
    let server = spawn_server(
        proxy,
        Arc::clone(&connector),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[0x42; 16]).await.unwrap();
    let mut byte = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(40), client.read(&mut byte))
            .await
            .is_err(),
        "server closed before draining the deterministic remainder"
    );
    let _ = client.write_all(&vec![0u8; 4096]).await;
    // Excess bytes beyond the drained remainder may make the kernel close
    // with RST; both EOF and reset mean the server finished draining.
    match timeout(WAIT, client.read(&mut byte)).await.unwrap() {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("unexpected read after drain: {other:?}"),
    }
    let mut results = join(server).await;
    assert!(matches!(results.remove(0), Err(ProxyError::Authentication)));
    assert_eq!(connector.calls(), 0);

    // Disabling the drainer (used by runtime TLS/transport-wrapped streams)
    // closes immediately after the header failure.
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let connector = Arc::new(CountingConnector::new());
    let config = server_config(vec![VmessUser::new(uuid1())]).with_drain_headers(false);
    let server = spawn_server(proxy, Arc::clone(&connector), config, 1);
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[0x42; 16]).await.unwrap();
    match timeout(WAIT, client.read(&mut byte)).await.unwrap() {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("unexpected immediate close: {other:?}"),
    }
    let mut results = join(server).await;
    assert!(matches!(results.remove(0), Err(ProxyError::Authentication)));
}
