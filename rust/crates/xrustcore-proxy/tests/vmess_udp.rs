//! Loopback tests for the VMess UDP (`0x02`) handler and client helpers.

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
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, AddressCodec, Destination, Network, Port, SocketError};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, ProxyError,
    vmess::{
        AUTH_ID_LEN, MAX_REQUEST_PLAINTEXT_HEADER_LEN, RequestCommand, RequestHeader,
        RequestOption, ResponseHeader, ResponseOption, SecurityType, VMESS_VERSION, VmessBodyKeys,
        VmessBodyReader, VmessBodyWriter, VmessClientConfig, VmessError, VmessPacketReader,
        VmessServerConfig, VmessUser, authenticate, cmd_key_from_bytes, connect_vmess_udp,
        connect_vmess_udp_optimistic, connect_vmess_udp_with_early_data,
        connect_vmess_udp_with_early_packets, create_auth_id, decode_request_header,
        decode_response_header, encode_request_header, encode_response_header,
        seal_aead_request_header,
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

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn udp_destination_parts(address: Address, port: u16) -> Destination {
    Destination::new(Network::Udp, address, Port::new(port)).unwrap()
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

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

async fn stop_task(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

async fn start_udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
            if socket.send_to(&buffer[..read], source).await.is_err() {
                break;
            }
        }
    });
    (address, task)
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
                xrustcore_proxy::handle_vmess(stream, connector, &config).await
            }));
        }
        let mut results = Vec::with_capacity(connections);
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        results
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

fn raw_udp_header(
    user_id: [u8; 16],
    destination: Destination,
    security: SecurityType,
    option: RequestOption,
    body_key: [u8; 16],
    body_iv: [u8; 16],
    response_header: u8,
) -> Vec<u8> {
    let cmd_key = cmd_key_from_bytes(&user_id);
    let auth_id = create_auth_id(&cmd_key, current_secs(), [1, 2, 3, 4]);
    let header = RequestHeader {
        version: VMESS_VERSION,
        body_iv,
        body_key,
        response_header,
        option,
        security,
        command: RequestCommand::Udp,
        destination,
    };
    let mut wire = Vec::new();
    encode_request_header(
        &header,
        &cmd_key,
        &auth_id,
        &[9, 8, 7, 6, 5, 4, 3, 2],
        &[0x55, 0xaa],
        &mut wire,
    )
    .unwrap();
    wire
}

fn custom_plain_udp(destination: &Destination, security_byte: u8) -> Vec<u8> {
    let mut plain = Vec::new();
    plain.push(VMESS_VERSION);
    plain.extend_from_slice(&[0x44; 16]);
    plain.extend_from_slice(&[0x33; 16]);
    plain.push(0xab);
    plain.push(RequestOption::NONE.bits());
    plain.push(security_byte);
    plain.push(0);
    plain.push(RequestCommand::Udp.as_u8());
    AddressCodec::Xray
        .encode(&destination.address, destination.port, &mut plain)
        .unwrap();
    let checksum = authenticate(&plain);
    plain.extend_from_slice(&checksum.to_be_bytes());
    plain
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

async fn run_raw_udp(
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

async fn read_response_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    security: SecurityType,
    option: RequestOption,
    body_key: [u8; 16],
    body_iv: [u8; 16],
    expected_response_header: u8,
) -> VmessBodyReader {
    let response_keys = VmessBodyKeys::response(body_key, body_iv);
    let mut header_wire = vec![0u8; 18 + 4 + 16];
    timeout(WAIT, stream.read_exact(&mut header_wire))
        .await
        .unwrap()
        .unwrap();
    let (_header, consumed) = decode_response_header(
        &header_wire,
        response_keys.payload_key(),
        response_keys.payload_iv(),
        expected_response_header,
    )
    .unwrap();
    assert_eq!(consumed, header_wire.len());
    VmessBodyReader::new(security, option, &response_keys).unwrap()
}

async fn read_next_chunk<S: AsyncRead + Unpin>(
    stream: &mut S,
    reader: &mut VmessBodyReader,
) -> Option<Vec<u8>> {
    let mut size = vec![0u8; reader.size_len()];
    timeout(WAIT, stream.read_exact(&mut size))
        .await
        .unwrap()
        .unwrap();
    let info = reader.decode_size(&size).unwrap();
    if info.is_final {
        return None;
    }
    let mut payload = vec![0u8; info.wire_payload_len];
    timeout(WAIT, stream.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    Some(
        reader
            .open_payload(&payload[..info.ciphertext_len()])
            .unwrap(),
    )
}

#[tokio::test]
async fn vmess_udp_echo_all_securities_options_and_sizes() {
    let cases = [
        (SecurityType::Aes128Gcm, false, false, false),
        (SecurityType::ChaCha20Poly1305, false, false, false),
        (SecurityType::Auto, false, false, false),
        (SecurityType::Aes128Gcm, true, false, false),
        (SecurityType::ChaCha20Poly1305, true, true, false),
        (SecurityType::Aes128Gcm, true, true, true),
        (SecurityType::ChaCha20Poly1305, false, false, true),
    ];
    for (security, mask, pad, auth_len) in cases {
        let (echo_address, echo) = start_udp_echo().await;
        let proxy = listener().await;
        let proxy_address = proxy.local_addr().unwrap();
        let server = spawn_server(
            proxy,
            Arc::new(DirectConnector::default()),
            server_config(vec![VmessUser::new(uuid1())]),
            1,
        );

        let stream = TcpStream::connect(proxy_address).await.unwrap();
        let config = client_config(uuid1(), security)
            .with_chunk_masking(mask)
            .with_global_padding(pad)
            .with_authenticated_length(auth_len);
        let mut client = timeout(
            WAIT,
            connect_vmess_udp(stream, &config, udp_destination(echo_address)),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(matches!(
            client.send_packet(&[]).await,
            Err(ProxyError::Vmess(VmessError::EmptyUdpPacket))
        ));
        let oversized = vec![0x5a; 8192];
        assert!(matches!(
            client.send_packet(&oversized).await,
            Err(ProxyError::Vmess(VmessError::UdpPacketTooLarge(8192)))
        ));

        let payloads = vec![
            b"x".to_vec(),
            vec![0x11; 1200],
            vec![0x22; 8000],
            vec![0x33; 5],
        ];
        for payload in &payloads {
            timeout(WAIT, client.send_packet(payload))
                .await
                .unwrap()
                .unwrap();
        }
        for expected in &payloads {
            let reply = timeout(WAIT, client.recv_packet())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(&reply, expected);
        }

        timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
        drop(client);
        let results = join(server).await;
        assert!(matches!(results.as_slice(), [Ok(())]));
        stop_task(echo).await;
    }
}

#[tokio::test]
async fn vmess_udp_early_packets_multiple_clients_and_domain_ipv6() {
    // Early packets written together with the request header.
    let (echo_address, echo) = start_udp_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let config = client_config(uuid1(), SecurityType::Aes128Gcm);
    let early = [b"early-one".as_slice(), b"early-two".as_slice()];
    let mut client = timeout(
        WAIT,
        connect_vmess_udp_with_early_packets(
            stream,
            &config,
            udp_destination(echo_address),
            &early,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    for expected in early {
        let reply = timeout(WAIT, client.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&reply, expected);
    }
    timeout(WAIT, client.send_packet(b"after-early"))
        .await
        .unwrap()
        .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"after-early");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    drop(client);
    assert!(matches!(join(server).await.as_slice(), [Ok(())]));
    stop_task(echo).await;

    // Single early datagram helper and multiple concurrent clients.
    let (echo_address, echo) = start_udp_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        4,
    );
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vmess_udp_with_early_data(
            stream,
            &client_config(uuid1(), SecurityType::ChaCha20Poly1305),
            udp_destination(echo_address),
            b"single-early",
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
    assert_eq!(&reply, b"single-early");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    drop(client);

    let mut workers = Vec::new();
    for index in 0..3u8 {
        let stream = TcpStream::connect(proxy_address).await.unwrap();
        let config = client_config(uuid1(), SecurityType::Aes128Gcm);
        workers.push(tokio::spawn(async move {
            let mut client = timeout(
                WAIT,
                connect_vmess_udp(stream, &config, udp_destination(echo_address)),
            )
            .await
            .unwrap()
            .unwrap();
            let payload = vec![index.wrapping_add(1); 700 + usize::from(index) * 300];
            timeout(WAIT, client.send_packet(&payload))
                .await
                .unwrap()
                .unwrap();
            let reply = timeout(WAIT, client.recv_packet())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(reply, payload);
            timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
        }));
    }
    for worker in workers {
        join(worker).await;
    }
    assert!(matches!(
        join(server).await.as_slice(),
        [Ok(()), Ok(()), Ok(()), Ok(())]
    ));
    stop_task(echo).await;

    // Domain destination resolved by the server.
    let resolved = timeout(WAIT, xrustcore_net::system_lookup("localhost", 0))
        .await
        .unwrap()
        .unwrap();
    let first = resolved.into_iter().next().unwrap();
    let socket = UdpSocket::bind(SocketAddr::new(first.ip(), 0))
        .await
        .unwrap();
    let domain_port = socket.local_addr().unwrap().port();
    let domain_echo = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
            if socket.send_to(&buffer[..read], source).await.is_err() {
                break;
            }
        }
    });
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let destination = udp_destination_parts(Address::Domain("localhost".into()), domain_port);
    let mut client = timeout(
        WAIT,
        connect_vmess_udp(
            stream,
            &client_config(uuid1(), SecurityType::Aes128Gcm),
            destination,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, client.send_packet(b"via-domain"))
        .await
        .unwrap()
        .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"via-domain");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    drop(client);
    assert!(matches!(join(server).await.as_slice(), [Ok(())]));
    stop_task(domain_echo).await;

    // IPv6 loopback when available.
    let Ok(socket) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let v6_address = socket.local_addr().unwrap();
    let v6_echo = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
            if socket.send_to(&buffer[..read], source).await.is_err() {
                break;
            }
        }
    });
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vmess_udp(
            stream,
            &client_config(uuid1(), SecurityType::Aes128Gcm),
            udp_destination(v6_address),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, client.send_packet(b"via-ipv6"))
        .await
        .unwrap()
        .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"via-ipv6");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    drop(client);
    assert!(matches!(join(server).await.as_slice(), [Ok(())]));
    stop_task(v6_echo).await;
}

#[tokio::test]
async fn vmess_udp_raw_peer_golden_chunks_and_early_data() {
    let (echo_address, echo) = start_udp_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );

    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    let security = SecurityType::Aes128Gcm;
    let option = option(true, true, false);
    let body_key = [0x33; 16];
    let body_iv = [0x44; 16];
    let response_header = 0xab;
    let destination = udp_destination(echo_address);
    let header = raw_udp_header(
        uuid1(),
        destination.clone(),
        security,
        option,
        body_key,
        body_iv,
        response_header,
    );
    let request_keys = VmessBodyKeys::request(body_key, body_iv);
    let mut body_writer = VmessBodyWriter::new(security, option, &request_keys).unwrap();
    let mut wire = header;
    // Early datagram chunk written together with the request header.
    body_writer.write_chunk(b"first-packet", &mut wire).unwrap();
    timeout(WAIT, client.write_all(&wire))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, client.flush()).await.unwrap().unwrap();

    let mut body_reader = read_response_header(
        &mut client,
        security,
        option,
        body_key,
        body_iv,
        response_header,
    )
    .await;
    let first = read_next_chunk(&mut client, &mut body_reader)
        .await
        .unwrap();
    assert_eq!(first, b"first-packet");

    // Each datagram is an independent VMess body chunk, not a byte stream or
    // VLESS-style two-byte length prefix.
    let mut next_wire = Vec::new();
    body_writer
        .write_chunk(b"second-packet", &mut next_wire)
        .unwrap();
    timeout(WAIT, client.write_all(&next_wire))
        .await
        .unwrap()
        .unwrap();
    let second = read_next_chunk(&mut client, &mut body_reader)
        .await
        .unwrap();
    assert_eq!(second, b"second-packet");

    // A clean transport EOF at a chunk boundary ends the session just like
    // the final empty chunk (Go NoTerminationSignal / server clean FIN).
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, client.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());

    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vmess_udp_optimistic_client_tolerates_lazy_response_header() {
    let (client_stream, mut server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        // Read the request header incrementally so no early body byte is taken.
        let cmd_key = cmd_key_from_bytes(&uuid1());
        let mut header_buffer = Vec::new();
        let header = loop {
            let mut byte = [0u8; 1];
            timeout(WAIT, server_stream.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            header_buffer.push(byte[0]);
            if let Ok((header, consumed)) = decode_request_header(&header_buffer, &cmd_key) {
                assert_eq!(consumed, header_buffer.len());
                break header;
            }
            assert!(header_buffer.len() < MAX_REQUEST_PLAINTEXT_HEADER_LEN + 80);
        };
        assert_eq!(header.command, RequestCommand::Udp);
        assert_eq!(header.destination.network, Network::Udp);

        let request_keys = VmessBodyKeys::request(header.body_key, header.body_iv);
        let decoder = VmessBodyReader::new(header.security, header.option, &request_keys).unwrap();
        let packet = {
            let mut reader = VmessPacketReader::new(&mut server_stream, decoder);
            timeout(WAIT, reader.recv_packet())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
        };
        assert_eq!(packet, b"early-udp");

        // Flush the response header only after receiving the request packet,
        // matching Go's lazy response header flush.
        let response_keys = VmessBodyKeys::response(header.body_key, header.body_iv);
        let response = ResponseHeader {
            response_header: header.response_header,
            option: ResponseOption::NONE,
        };
        let mut response_wire = Vec::new();
        encode_response_header(
            &response,
            response_keys.payload_key(),
            response_keys.payload_iv(),
            &mut response_wire,
        )
        .unwrap();
        let mut writer =
            VmessBodyWriter::new(header.security, header.option, &response_keys).unwrap();
        writer.write_chunk(b"pong", &mut response_wire).unwrap();
        timeout(WAIT, server_stream.write_all(&response_wire))
            .await
            .unwrap()
            .unwrap();
        timeout(WAIT, server_stream.flush()).await.unwrap().unwrap();
        let mut drain = [0u8; 256];
        loop {
            match timeout(WAIT, server_stream.read(&mut drain)).await.unwrap() {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let config = client_config(uuid1(), SecurityType::Aes128Gcm);
    let mut client = timeout(
        WAIT,
        connect_vmess_udp_optimistic(
            client_stream,
            &config,
            udp_destination("127.0.0.1:9".parse().unwrap()),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, client.send_packet(b"early-udp"))
        .await
        .unwrap()
        .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"pong");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    join(server_task).await;
}

#[tokio::test]
async fn vmess_udp_rejects_wrong_user_bad_tags_and_malformed_headers() {
    let destination = "udp:127.0.0.1:9".parse::<Destination>().unwrap();
    let config = || server_config(vec![VmessUser::new(uuid1())]);

    // Wrong UUID (valid header sealed with another user's cmdKey).
    let wire = raw_udp_header(
        uuid2(),
        destination.clone(),
        SecurityType::Aes128Gcm,
        option(true, true, false),
        [0x33; 16],
        [0x44; 16],
        0xab,
    );
    let (reply, result, calls) = run_raw_udp(&wire, config()).await;
    assert!(reply.is_empty());
    assert!(matches!(result, Err(ProxyError::Authentication)));
    assert_eq!(calls, 0);

    // Unknown/auto security tags 0 and 2 in a validly sealed header.
    for security_byte in [0u8, 2u8] {
        let plain = custom_plain_udp(&destination, security_byte);
        let wire = seal_custom_plain(uuid1(), current_secs(), &plain);
        let (reply, result, calls) = run_raw_udp(&wire, config()).await;
        assert!(reply.is_empty());
        assert!(
            matches!(
                result,
                Err(ProxyError::Vmess(VmessError::UnsupportedSecurity(_)))
            ),
            "{security_byte}: {result:?}"
        );
        assert_eq!(calls, 0);
    }

    // Reserved byte, checksum corruption, bad version.
    for (index, value, expected) in [(36usize, 1u8, "reserved"), (0usize, 2u8, "version")] {
        let mut plain = custom_plain_udp(&destination, SecurityType::Aes128Gcm.as_u8());
        plain[index] = value;
        let checksum = authenticate(&plain[..plain.len() - 4]);
        let len = plain.len();
        plain[len - 4..].copy_from_slice(&checksum.to_be_bytes());
        let wire = seal_custom_plain(uuid1(), current_secs(), &plain);
        let (reply, result, calls) = run_raw_udp(&wire, config()).await;
        assert!(reply.is_empty(), "{expected}");
        assert!(result.is_err(), "{expected}");
        assert_eq!(calls, 0);
    }
    let mut plain = custom_plain_udp(&destination, SecurityType::Aes128Gcm.as_u8());
    let len = plain.len();
    plain[len - 1] ^= 0x01;
    let wire = seal_custom_plain(uuid1(), current_secs(), &plain);
    let (reply, result, _) = run_raw_udp(&wire, config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::ChecksumMismatch { .. }))
    ));

    // Empty stream and truncated headers close without a response or panic.
    let empty = run_raw_udp(&[], config()).await;
    assert!(empty.0.is_empty());
    assert!(empty.1.is_err());
    let valid = raw_udp_header(
        uuid1(),
        destination.clone(),
        SecurityType::Aes128Gcm,
        option(true, true, false),
        [0x33; 16],
        [0x44; 16],
        0xab,
    );
    for length in [1usize, 8, AUTH_ID_LEN, AUTH_ID_LEN + 5, valid.len() - 1] {
        let (reply, result, calls) = run_raw_udp(&valid[..length], config()).await;
        assert!(reply.is_empty(), "length {length}");
        assert!(result.is_err(), "length {length}");
        assert_eq!(calls, 0);
    }

    // Unknown destination address type in a valid sealed UDP header.
    let mut plain = custom_plain_udp(&destination, SecurityType::Aes128Gcm.as_u8());
    // version(1)+iv(16)+key(16)+response(1)+option(1)+security(1)+reserved(1)
    // +command(1)+port(2) precedes the address type byte.
    let type_index = 1 + 16 + 16 + 1 + 1 + 1 + 1 + 1 + 2;
    plain[type_index] = 9;
    let checksum = authenticate(&plain[..plain.len() - 4]);
    let len = plain.len();
    plain[len - 4..].copy_from_slice(&checksum.to_be_bytes());
    let wire = seal_custom_plain(uuid1(), current_secs(), &plain);
    let (reply, result, calls) = run_raw_udp(&wire, config()).await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Vmess(VmessError::Address(_)))
    ));
    assert_eq!(calls, 0);
}

#[tokio::test]
async fn vmess_udp_bad_body_frames_dns_and_relay_timeout() {
    // Malformed body chunk after a valid header: response header may be sent,
    // then relay fails without panicking.
    let (echo_address, echo) = start_udp_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let security = SecurityType::Aes128Gcm;
    let opt = option(false, false, false);
    let header = raw_udp_header(
        uuid1(),
        udp_destination(echo_address),
        security,
        opt,
        [0x33; 16],
        [0x44; 16],
        0xab,
    );
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    // Oversized plain chunk size (0xffff > 8192): valid header, bad body.
    let mut wire = header;
    wire.extend_from_slice(&[0xff, 0xff]);
    timeout(WAIT, client.write_all(&wire))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Vmess(VmessError::ChunkTooLarge(_)))]
            | [Err(ProxyError::Vmess(VmessError::Aead(_)))]
            | [Err(ProxyError::Vmess(VmessError::InvalidChunkSize(_)))]
    ));
    stop_task(echo).await;

    // Unresolvable destination fails before any response header and without
    // panicking.
    let unresolved = udp_destination_parts(Address::Domain("nonexistent.invalid".into()), 53);
    let wire = raw_udp_header(
        uuid1(),
        unresolved,
        security,
        option(false, false, false),
        [0x33; 16],
        [0x44; 16],
        0xab,
    );
    let (reply, result, _) = run_raw_udp(
        &wire,
        server_config(vec![VmessUser::new(uuid1())]).with_handshake_timeout(WAIT),
    )
    .await;
    assert!(reply.is_empty());
    assert!(matches!(
        result,
        Err(ProxyError::Socket(SocketError::Resolve { .. }))
    ));

    // Relay timeout closes the session after an otherwise successful packet.
    let (echo_address, echo) = start_udp_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]).with_relay_timeout(Duration::from_millis(150)),
        1,
    );
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vmess_udp(
            stream,
            &client_config(uuid1(), SecurityType::Aes128Gcm),
            udp_destination(echo_address),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, client.send_packet(b"before-timeout"))
        .await
        .unwrap()
        .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"before-timeout");
    let results = join(server).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Timeout("relay"))]
    ));
    let closed = timeout(WAIT, client.recv_packet()).await.unwrap();
    assert!(matches!(closed, Ok(None) | Err(_)));
    stop_task(echo).await;
}

#[tokio::test]
async fn vmess_udp_oversized_reply_is_skipped_without_closing_session() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_address = socket.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
            if &buffer[..read] == b"big" {
                let _ = socket.send_to(&vec![0x44; 9000], source).await;
            } else if socket.send_to(&buffer[..read], source).await.is_err() {
                break;
            }
        }
    });
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(vec![VmessUser::new(uuid1())]),
        1,
    );
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let mut client = timeout(
        WAIT,
        connect_vmess_udp(
            stream,
            &client_config(uuid1(), SecurityType::Aes128Gcm),
            udp_destination(echo_address),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, client.send_packet(b"big"))
        .await
        .unwrap()
        .unwrap();
    sleep(Duration::from_millis(100)).await;
    timeout(WAIT, client.send_packet(b"normal"))
        .await
        .unwrap()
        .unwrap();
    let reply = timeout(WAIT, client.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"normal");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    drop(client);
    assert!(matches!(join(server).await.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vmess_udp_client_rejects_unsupported_targets_security_and_timeouts() {
    // Unsupported destinations and security are rejected before writing.
    for (target, security, expect_unsupported) in [
        (
            Destination::new(
                Network::Tcp,
                Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                Port::new(9),
            )
            .unwrap(),
            SecurityType::Aes128Gcm,
            true,
        ),
        (
            Destination::new(
                Network::Udp,
                Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                Port::new(9),
            )
            .unwrap(),
            SecurityType::Unknown,
            false,
        ),
    ] {
        let (mut client_io, mut server_io) = tokio::io::duplex(4096);
        let config = client_config(uuid1(), security);
        let error = connect_vmess_udp(&mut client_io, &config, target)
            .await
            .err()
            .unwrap();
        if expect_unsupported {
            assert!(matches!(error, ProxyError::Unsupported(_)), "{error:?}");
        } else {
            assert!(matches!(
                error,
                ProxyError::Vmess(VmessError::UnsupportedSecurity(0))
            ));
        }
        let mut probe = [0u8; 1];
        assert!(
            timeout(Duration::from_millis(100), server_io.read(&mut probe))
                .await
                .is_err(),
            "client wrote bytes for rejected handshake"
        );
    }

    // Response header timeout.
    let listener = listener().await;
    let address = listener.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 1024];
        let _ = stream.read(&mut buffer).await;
        sleep(Duration::from_secs(2)).await;
    });
    let stream = TcpStream::connect(address).await.unwrap();
    let config =
        client_config(uuid1(), SecurityType::Aes128Gcm).with_timeout(Duration::from_millis(100));
    let error = timeout(
        WAIT,
        connect_vmess_udp(
            stream,
            &config,
            udp_destination("127.0.0.1:9".parse().unwrap()),
        ),
    )
    .await
    .unwrap()
    .err()
    .unwrap();
    assert!(matches!(error, ProxyError::Timeout("VMess response")));
    hold.abort();
    let _ = hold.await;
}

#[tokio::test]
async fn vmess_udp_rejects_empty_or_oversized_early_packets_before_writing() {
    let (mut client_io, mut server_io) = tokio::io::duplex(4096);
    let config = client_config(uuid1(), SecurityType::Aes128Gcm);
    let target = udp_destination("127.0.0.1:9".parse().unwrap());

    let empty = [b"".as_slice()];
    let error =
        connect_vmess_udp_with_early_packets(&mut client_io, &config, target.clone(), &empty)
            .await
            .err()
            .unwrap();
    assert!(matches!(
        error,
        ProxyError::Vmess(VmessError::EmptyUdpPacket)
    ));

    let oversized = vec![0x11; 8192];
    let early = [oversized.as_slice()];
    let error = connect_vmess_udp_with_early_packets(&mut client_io, &config, target, &early)
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        ProxyError::Vmess(VmessError::UdpPacketTooLarge(8192))
    ));

    let mut probe = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(100), server_io.read(&mut probe))
            .await
            .is_err(),
        "rejected early packets wrote to the transport"
    );
}
