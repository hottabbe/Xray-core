//! Loopback tests for the VMess Mux (`0x03`) handler and client helpers.

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_mux::{
    FrameMetadata, FrameOption, MuxOptions, MuxSessionError, SessionStatus, UdpConnector,
    decode_frame, encode_frame,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    AsyncStream, BoxStream, Connector, DirectConnector, DirectUdpConnector, ProxyError,
    vmess::{
        MAX_REQUEST_HEADER_LEN, MUX_DOMAIN, RequestCommand, RequestHeader, RequestOption,
        ResponseHeader, ResponseOption, SecurityType, VMESS_VERSION, VmessBodyKeys,
        VmessBodyReader, VmessBodyWriter, VmessClientConfig, VmessError, VmessServerConfig,
        VmessUser, cmd_key_from_bytes, connect_vmess_mux, connect_vmess_mux_with_options,
        create_auth_id, decode_request_header, decode_response_header, encode_request_header,
        encode_response_header,
    },
};
use xrustcore_transport::StreamAddr;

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

fn server_config() -> VmessServerConfig {
    VmessServerConfig::new(vec![VmessUser::new(uuid1())])
        .with_handshake_timeout(WAIT)
        .with_relay_timeout(WAIT)
        .with_mux_options(MuxOptions {
            idle_timeout: Some(Duration::from_secs(10)),
            ..MuxOptions::server_default()
        })
}

fn client_config(security: SecurityType) -> VmessClientConfig {
    VmessClientConfig::new(uuid1())
        .with_security(security)
        .with_timeout(WAIT)
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn tcp_dest(host: &str, port: u16) -> Destination {
    Destination::new(
        Network::Tcp,
        Address::parse_host(host).unwrap(),
        Port::new(port),
    )
    .unwrap()
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn mux_destination() -> Destination {
    Destination {
        network: Network::Tcp,
        address: Address::Domain(MUX_DOMAIN.to_owned()),
        port: Port::default(),
    }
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

fn assert_mux_server_closed(result: Result<(), ProxyError>) {
    match result {
        Ok(()) => {}
        Err(ProxyError::Mux(MuxSessionError::Io(_))) => {}
        other => panic!("unexpected server result: {other:?}"),
    }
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
                let mut buffer = vec![0u8; 8192];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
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
        let mut buffer = vec![0u8; 65535];
        while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
            if socket.send_to(&buffer[..read], source).await.is_err() {
                break;
            }
        }
    });
    (address, task)
}

async fn start_mux_server(
    config: VmessServerConfig,
) -> (SocketAddr, JoinHandle<Result<(), ProxyError>>) {
    let listener = listener().await;
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        xrustcore_proxy::handle_vmess(stream, Arc::new(DirectConnector::default()), &config).await
    });
    (address, task)
}

/// Wraps a duplex stream as a transport `AsyncStream` for mock connectors.
struct MockStream(DuplexStream);

impl AsyncRead for MockStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for MockStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl AsyncStream for MockStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}

struct MockConnector {
    seen: Mutex<Vec<Destination>>,
    connects: AtomicUsize,
}

impl MockConnector {
    fn new() -> Self {
        Self {
            seen: Mutex::new(Vec::new()),
            connects: AtomicUsize::new(0),
        }
    }

    fn destinations(&self) -> Vec<Destination> {
        self.seen.lock().unwrap().clone()
    }

    fn connect_count(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Connector for MockConnector {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        self.seen.lock().unwrap().push(dest.clone());
        self.connects.fetch_add(1, Ordering::SeqCst);
        if dest.address == Address::Domain("fail.invalid".into()) {
            return Err(ProxyError::Io(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "mock target refused",
            )));
        }
        let (target, mut remote) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match remote.read(&mut buf).await {
                    Ok(0) => {
                        let _ = remote.shutdown().await;
                        break;
                    }
                    Ok(read) => {
                        if remote.write_all(&buf[..read]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Box::new(MockStream(target)))
    }
}

struct HeldConnector {
    remote: Mutex<Option<DuplexStream>>,
}

impl HeldConnector {
    fn new() -> Self {
        Self {
            remote: Mutex::new(None),
        }
    }

    async fn take_remote(&self) -> DuplexStream {
        timeout(WAIT, async {
            loop {
                if let Some(remote) = self.remote.lock().unwrap().take() {
                    break remote;
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap()
    }
}

#[async_trait]
impl Connector for HeldConnector {
    async fn connect(&self, _dest: Destination) -> Result<BoxStream, ProxyError> {
        let (target, remote) = tokio::io::duplex(4096);
        *self.remote.lock().unwrap() = Some(remote);
        Ok(Box::new(MockStream(target)))
    }
}

async fn spawn_duplex_server<C>(
    connector: Arc<C>,
    config: VmessServerConfig,
    capacity: usize,
) -> (DuplexStream, JoinHandle<Result<(), ProxyError>>)
where
    C: Connector + 'static,
{
    let (client, server) = tokio::io::duplex(capacity);
    let handle =
        tokio::spawn(
            async move { xrustcore_proxy::handle_vmess(server, connector, &config).await },
        );
    (client, handle)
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

fn new_frame(session_id: u16, target: Destination, payload: Option<&[u8]>) -> Vec<u8> {
    let option = if payload.is_some() {
        FrameOption::DATA
    } else {
        FrameOption::NONE
    };
    let metadata = FrameMetadata {
        session_id,
        status: SessionStatus::New,
        option,
        target: Some(target),
        global_id: None,
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, payload, &mut output).unwrap();
    output
}

fn data_frame(session_id: u16, payload: &[u8]) -> Vec<u8> {
    let metadata = FrameMetadata {
        session_id,
        status: SessionStatus::Keep,
        option: FrameOption::DATA,
        target: None,
        global_id: None,
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, Some(payload), &mut output).unwrap();
    output
}

fn end_frame(session_id: u16, failed: bool) -> Vec<u8> {
    let metadata = FrameMetadata {
        session_id,
        status: SessionStatus::End,
        option: if failed {
            FrameOption::ERROR
        } else {
            FrameOption::NONE
        },
        target: None,
        global_id: None,
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, None, &mut output).unwrap();
    output
}

fn raw_mux_header(
    user_id: [u8; 16],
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
        command: RequestCommand::Mux,
        destination: mux_destination(),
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

async fn read_response_header_wire<S: AsyncRead + Unpin>(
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
    let (header, consumed) = decode_response_header(
        &header_wire,
        response_keys.payload_key(),
        response_keys.payload_iv(),
        expected_response_header,
    )
    .unwrap();
    assert_eq!(consumed, header_wire.len());
    assert_eq!(header.option, ResponseOption::NONE);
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

async fn read_vmess_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    user_id: [u8; 16],
) -> RequestHeader {
    let cmd_key = cmd_key_from_bytes(&user_id);
    let mut buffer = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        timeout(WAIT, stream.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        buffer.push(byte[0]);
        if let Ok((header, consumed)) = decode_request_header(&buffer, &cmd_key) {
            assert_eq!(consumed, buffer.len());
            return header;
        }
        assert!(buffer.len() < MAX_REQUEST_HEADER_LEN);
    }
}

async fn read_raw_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    reader: &mut VmessBodyReader,
    pending: &mut Vec<u8>,
) -> (FrameMetadata, Vec<u8>) {
    loop {
        if !pending.is_empty() {
            let parsed = decode_frame(pending, false).map(|frame| {
                (
                    frame.metadata.clone(),
                    frame.payload.unwrap_or_default().to_vec(),
                    frame.consumed,
                )
            });
            if let Ok((metadata, payload, consumed)) = parsed {
                pending.drain(..consumed);
                return (metadata, payload);
            }
        }
        match read_next_chunk(stream, reader).await {
            Some(chunk) => pending.extend_from_slice(&chunk),
            None => panic!("stream ended before a complete mux frame"),
        }
    }
}

#[tokio::test]
async fn vmess_mux_tcp_echo_multiple_streams_reopen_half_close_and_big_data() {
    let (echo_address, echo) = start_tcp_echo().await;
    let (proxy_address, server) = start_mux_server(server_config()).await;
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(
        WAIT,
        connect_vmess_mux(stream, &client_config(SecurityType::Aes128Gcm)),
    )
    .await
    .unwrap()
    .unwrap();

    let mut streams = Vec::new();
    for index in 0..4u8 {
        let target = tcp_destination(echo_address);
        let mut logical = timeout(WAIT, client.open_stream(target))
            .await
            .unwrap()
            .unwrap();
        let payload = vec![index.wrapping_add(1); 1024 + usize::from(index) * 111];
        logical.write_all(&payload).await.unwrap();
        logical.flush().await.unwrap();
        let mut reply = vec![0u8; payload.len()];
        timeout(WAIT, logical.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, payload);
        streams.push((logical, payload));
    }
    // Dropping one logical stream must not disturb the others.
    drop(streams.remove(1));
    for (logical, payload) in &mut streams {
        let marker = b"still-alive";
        logical.write_all(marker).await.unwrap();
        logical.flush().await.unwrap();
        let mut reply = vec![0u8; marker.len()];
        timeout(WAIT, logical.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, marker);
        assert!(!payload.is_empty());
    }

    // Reopen after closing one stream.
    let mut reopened = timeout(WAIT, client.open_stream(tcp_destination(echo_address)))
        .await
        .unwrap()
        .unwrap();
    reopened.write_all(b"reopened").await.unwrap();
    let mut reply = [0u8; 8];
    timeout(WAIT, reopened.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reopened");

    // Half-close: target echoes after EOF, response arrives after shutdown.
    let mut half = timeout(WAIT, client.open_stream(tcp_destination(echo_address)))
        .await
        .unwrap()
        .unwrap();
    half.write_all(b"half-close-request").await.unwrap();
    half.flush().await.unwrap();
    timeout(WAIT, half.shutdown()).await.unwrap().unwrap();
    assert!(matches!(
        half.write_all(b"after-shutdown").await,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe
    ));
    let mut half_reply = Vec::new();
    timeout(WAIT, half.read_to_end(&mut half_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&half_reply, b"half-close-request");

    // Big payload echoed in bounded chunks.
    let mut big = timeout(WAIT, client.open_stream(tcp_destination(echo_address)))
        .await
        .unwrap()
        .unwrap();
    let chunk = vec![0x5a; 32 * 1024];
    for _ in 0..4 {
        big.write_all(&chunk).await.unwrap();
        big.flush().await.unwrap();
        let mut reply = vec![0u8; chunk.len()];
        timeout(WAIT, big.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, chunk);
    }

    drop(streams);
    drop(reopened);
    drop(half);
    drop(big);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    assert_mux_server_closed(join(server).await);
    stop_task(echo).await;
}

#[tokio::test]
async fn vmess_mux_all_securities_authlen_no_termination_and_target_error() {
    let cases = [
        (SecurityType::Aes128Gcm, false, true),
        (SecurityType::ChaCha20Poly1305, false, true),
        (SecurityType::Auto, false, true),
        (SecurityType::Aes128Gcm, true, false),
        (SecurityType::ChaCha20Poly1305, true, true),
    ];
    for (security, auth_len, no_termination) in cases {
        let (echo_address, echo) = start_tcp_echo().await;
        let (proxy_address, server) = start_mux_server(server_config()).await;
        let stream = TcpStream::connect(proxy_address).await.unwrap();
        let config = client_config(security)
            .with_authenticated_length(auth_len)
            .with_no_termination_signal(no_termination);
        let client = timeout(WAIT, connect_vmess_mux(stream, &config))
            .await
            .unwrap()
            .unwrap();
        let mut logical = timeout(WAIT, client.open_stream(tcp_destination(echo_address)))
            .await
            .unwrap()
            .unwrap();
        logical.write_all(b"mux-security").await.unwrap();
        logical.flush().await.unwrap();
        let mut reply = [0u8; 12];
        timeout(WAIT, logical.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"mux-security");
        drop(logical);
        timeout(WAIT, client.shutdown()).await.unwrap();
        drop(client);
        assert_mux_server_closed(join(server).await);
        stop_task(echo).await;
    }

    // Target dial failure sends End(Error) for one stream only.
    let (echo_address, echo) = start_tcp_echo().await;
    let refused = listener().await;
    let refused_address = refused.local_addr().unwrap();
    drop(refused);
    let (proxy_address, server) = start_mux_server(server_config()).await;
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(
        WAIT,
        connect_vmess_mux(stream, &client_config(SecurityType::Aes128Gcm)),
    )
    .await
    .unwrap()
    .unwrap();
    let mut good = timeout(WAIT, client.open_stream(tcp_destination(echo_address)))
        .await
        .unwrap()
        .unwrap();
    good.write_all(b"before").await.unwrap();
    let mut reply = [0u8; 6];
    timeout(WAIT, good.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"before");

    let mut failed = timeout(WAIT, client.open_stream(tcp_destination(refused_address)))
        .await
        .unwrap()
        .unwrap();
    let mut byte = [0u8; 1];
    let error = timeout(WAIT, failed.read(&mut byte))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert!(!client.is_closed());

    good.write_all(b"after").await.unwrap();
    let mut reply = [0u8; 5];
    timeout(WAIT, good.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"after");
    drop(failed);
    drop(good);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    assert_mux_server_closed(join(server).await);
    stop_task(echo).await;
}

#[tokio::test]
async fn vmess_mux_raw_peer_retains_early_frames_and_matches_wire_format() {
    let connector = Arc::new(MockConnector::new());
    let (mut peer, server) =
        spawn_duplex_server(Arc::clone(&connector), server_config(), 64 * 1024).await;

    let security = SecurityType::Aes128Gcm;
    let opt = option(true, true, false);
    let body_key = [0x33; 16];
    let body_iv = [0x44; 16];
    let response_header = 0xab;
    let request_keys = VmessBodyKeys::request(body_key, body_iv);
    let mut body_writer = VmessBodyWriter::new(security, opt, &request_keys).unwrap();
    let target = tcp_dest("entry.test", 8443);
    let frame = new_frame(1, target.clone(), Some(b"early"));
    let mut wire = raw_mux_header(uuid1(), security, opt, body_key, body_iv, response_header);
    body_writer.write_chunk(&frame, &mut wire).unwrap();
    timeout(WAIT, peer.write_all(&wire)).await.unwrap().unwrap();
    timeout(WAIT, peer.flush()).await.unwrap().unwrap();

    let mut body_reader =
        read_response_header_wire(&mut peer, security, opt, body_key, body_iv, response_header)
            .await;
    let mut pending = Vec::new();
    let (metadata, payload) = read_raw_frame(&mut peer, &mut body_reader, &mut pending).await;
    assert_eq!(metadata.session_id, 1);
    assert_eq!(metadata.status, SessionStatus::Keep);
    assert!(metadata.option.contains(FrameOption::DATA));
    assert_eq!(payload, b"early");
    assert_eq!(connector.destinations(), vec![target.clone()]);
    assert_eq!(connector.connect_count(), 1);

    // Graceful End from the peer closes the target and produces End back.
    let end = end_frame(1, false);
    let mut end_wire = Vec::new();
    body_writer.write_chunk(&end, &mut end_wire).unwrap();
    timeout(WAIT, peer.write_all(&end_wire))
        .await
        .unwrap()
        .unwrap();
    let (metadata, payload) = read_raw_frame(&mut peer, &mut body_reader, &mut pending).await;
    assert_eq!(metadata.session_id, 1);
    assert_eq!(metadata.status, SessionStatus::End);
    assert!(!metadata.option.contains(FrameOption::ERROR));
    assert!(payload.is_empty());

    timeout(WAIT, peer.shutdown()).await.unwrap().unwrap();
    let mut rest = Vec::new();
    let _ = timeout(WAIT, peer.read_to_end(&mut rest)).await;
    assert_mux_server_closed(join(server).await);
}

#[tokio::test]
async fn vmess_mux_accepts_single_xudp_session_zero_frames() {
    let (udp_address, udp_echo) = start_udp_echo().await;
    let udp_connector: Arc<dyn UdpConnector> = Arc::new(DirectUdpConnector::new());
    let config = server_config().with_udp_connector(udp_connector);
    let (mut peer, server) =
        spawn_duplex_server(Arc::new(DirectConnector::default()), config, 64 * 1024).await;

    let security = SecurityType::Aes128Gcm;
    let opt = option(true, true, false);
    let body_key = [0x55; 16];
    let body_iv = [0x66; 16];
    let response_header = 0xcd;
    let request_keys = VmessBodyKeys::request(body_key, body_iv);
    let mut body_writer = VmessBodyWriter::new(security, opt, &request_keys).unwrap();
    let target = udp_destination(udp_address);
    // Go singleXUDP writes mux.cool frames with session ID 0, New + Data, a
    // UDP target and an always-present 8-byte GlobalID.
    let metadata = FrameMetadata {
        session_id: 0,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        target: Some(target.clone()),
        global_id: Some([0; 8]),
        endpoints: None,
    };
    let mut frame = Vec::new();
    encode_frame(&metadata, Some(b"single-zero"), &mut frame).unwrap();
    let mut wire = raw_mux_header(uuid1(), security, opt, body_key, body_iv, response_header);
    body_writer.write_chunk(&frame, &mut wire).unwrap();
    timeout(WAIT, peer.write_all(&wire)).await.unwrap().unwrap();

    let mut body_reader =
        read_response_header_wire(&mut peer, security, opt, body_key, body_iv, response_header)
            .await;
    let mut pending = Vec::new();
    let (reply_meta, payload) = read_raw_frame(&mut peer, &mut body_reader, &mut pending).await;
    assert_eq!(reply_meta.session_id, 0);
    assert_eq!(reply_meta.status, SessionStatus::Keep);
    assert!(reply_meta.option.contains(FrameOption::DATA));
    assert_eq!(reply_meta.target, Some(target));
    assert_eq!(payload, b"single-zero");

    timeout(WAIT, peer.shutdown()).await.unwrap().unwrap();
    let mut rest = Vec::new();
    let _ = timeout(WAIT, peer.read_to_end(&mut rest)).await;
    assert_mux_server_closed(join(server).await);
    stop_task(udp_echo).await;
}

#[tokio::test]
async fn vmess_mux_client_preserves_early_bytes_after_response_header() {
    let (client_stream, mut peer) = tokio::io::duplex(64 * 1024);
    let frame = data_frame(1, b"early-data");
    let fake_server = tokio::spawn(async move {
        let header = read_vmess_header(&mut peer, uuid1()).await;
        assert_eq!(header.command, RequestCommand::Mux);
        assert_eq!(header.destination, mux_destination());

        let response_keys = VmessBodyKeys::response(header.body_key, header.body_iv);
        let response_header = ResponseHeader {
            response_header: header.response_header,
            option: ResponseOption::NONE,
        };
        let mut response_wire = Vec::new();
        encode_response_header(
            &response_header,
            response_keys.payload_key(),
            response_keys.payload_iv(),
            &mut response_wire,
        )
        .unwrap();
        let mut writer =
            VmessBodyWriter::new(header.security, header.option, &response_keys).unwrap();
        let mut body_wire = Vec::new();
        writer.write_chunk(&frame, &mut body_wire).unwrap();
        let split_at = 1.min(body_wire.len());
        let first = body_wire[..split_at].to_vec();
        let rest = body_wire[split_at..].to_vec();
        response_wire.extend_from_slice(&first);
        timeout(WAIT, peer.write_all(&response_wire))
            .await
            .unwrap()
            .unwrap();
        timeout(WAIT, peer.flush()).await.unwrap().unwrap();

        // Wait for the client's New frame bytes, then deliver the rest of the
        // partially buffered encrypted response chunk.
        let mut probe = [0u8; 64];
        let read = timeout(WAIT, peer.read(&mut probe)).await.unwrap().unwrap();
        assert!(read > 0);
        timeout(WAIT, peer.write_all(&rest)).await.unwrap().unwrap();
        timeout(WAIT, peer.flush()).await.unwrap().unwrap();

        let mut drain = [0u8; 256];
        loop {
            match timeout(WAIT, peer.read(&mut drain)).await.unwrap() {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let client = timeout(
        WAIT,
        connect_vmess_mux_with_options(
            client_stream,
            &client_config(SecurityType::Aes128Gcm),
            MuxOptions {
                idle_timeout: None,
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("127.0.0.1", 80)))
        .await
        .unwrap()
        .unwrap();
    let mut payload = vec![0u8; b"early-data".len()];
    timeout(WAIT, stream.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload, b"early-data");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(stream);
    drop(client);
    join(fake_server).await;
}

#[tokio::test]
async fn vmess_mux_udp_xudp_mixed_and_server_policy() {
    let (tcp_address, tcp_echo) = start_tcp_echo().await;
    let (udp_address, udp_echo) = start_udp_echo().await;
    let udp_connector: Arc<dyn UdpConnector> = Arc::new(DirectUdpConnector::new());
    let config = server_config().with_udp_connector(udp_connector);
    let (proxy_address, server) = start_mux_server(config).await;
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(
        WAIT,
        connect_vmess_mux(stream, &client_config(SecurityType::Aes128Gcm)),
    )
    .await
    .unwrap()
    .unwrap();

    let udp_target = udp_destination(udp_address);
    let tcp_target = tcp_destination(tcp_address);
    let udp_sock = timeout(WAIT, client.open_udp_session(udp_target.clone()))
        .await
        .unwrap()
        .unwrap();
    let mut tcp_stream = timeout(WAIT, client.open_stream(tcp_target))
        .await
        .unwrap()
        .unwrap();
    let payloads = [b"hello".to_vec(), vec![0x41; 1400], vec![0x42; 7000]];
    for (index, payload) in payloads.iter().enumerate() {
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
    let second = timeout(WAIT, client.open_udp_session(udp_target.clone()))
        .await
        .unwrap()
        .unwrap();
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
    assert_eq!(&reply, b"second-session");

    drop(udp_sock);
    drop(second);
    drop(tcp_stream);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    assert_mux_server_closed(join(server).await);
    stop_task(tcp_echo).await;
    stop_task(udp_echo).await;

    // Without a UDP connector UDP New receives End(Error), TCP keeps working.
    let (tcp_address, tcp_echo) = start_tcp_echo().await;
    let (udp_address, udp_echo) = start_udp_echo().await;
    let (proxy_address, server) = start_mux_server(server_config()).await;
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(
        WAIT,
        connect_vmess_mux(stream, &client_config(SecurityType::Aes128Gcm)),
    )
    .await
    .unwrap()
    .unwrap();
    let udp_sock = timeout(WAIT, client.open_udp_session(udp_destination(udp_address)))
        .await
        .unwrap()
        .unwrap();
    timeout(
        WAIT,
        udp_sock.send_to(udp_destination(udp_address), b"rejected"),
    )
    .await
    .unwrap()
    .unwrap();
    let error = timeout(WAIT, udp_sock.recv_packet())
        .await
        .unwrap()
        .err()
        .unwrap();
    assert!(matches!(error, MuxSessionError::Io(_)));
    let mut tcp_stream = timeout(WAIT, client.open_stream(tcp_destination(tcp_address)))
        .await
        .unwrap()
        .unwrap();
    tcp_stream.write_all(b"tcp-alive").await.unwrap();
    let mut reply = [0u8; 9];
    timeout(WAIT, tcp_stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"tcp-alive");
    drop(udp_sock);
    drop(tcp_stream);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    assert_mux_server_closed(join(server).await);
    stop_task(tcp_echo).await;
    stop_task(udp_echo).await;

    // Server-side hrayNoUdpMux rejects UDP while TCP remains available.
    let (tcp_address, tcp_echo) = start_tcp_echo().await;
    let (udp_address, udp_echo) = start_udp_echo().await;
    let config = server_config()
        .with_mux_options(MuxOptions {
            hray_no_udp_mux: true,
            idle_timeout: Some(Duration::from_secs(10)),
            ..MuxOptions::server_default()
        })
        .with_udp_connector(Arc::new(DirectUdpConnector::new()) as Arc<dyn UdpConnector>);
    let (proxy_address, server) = start_mux_server(config).await;
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(
        WAIT,
        connect_vmess_mux(stream, &client_config(SecurityType::Aes128Gcm)),
    )
    .await
    .unwrap()
    .unwrap();
    let udp_target = udp_destination(udp_address);
    let udp_sock = timeout(WAIT, client.open_udp_session(udp_target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, udp_sock.send_to(udp_target, b"no-udp-mux"))
        .await
        .unwrap()
        .unwrap();
    assert!(
        timeout(WAIT, udp_sock.recv_packet())
            .await
            .unwrap()
            .is_err()
    );
    let mut tcp_stream = timeout(WAIT, client.open_stream(tcp_destination(tcp_address)))
        .await
        .unwrap()
        .unwrap();
    tcp_stream.write_all(b"tcp-alive").await.unwrap();
    let mut reply = [0u8; 9];
    timeout(WAIT, tcp_stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"tcp-alive");
    drop(udp_sock);
    drop(tcp_stream);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    assert_mux_server_closed(join(server).await);
    stop_task(tcp_echo).await;
    stop_task(udp_echo).await;
}

#[tokio::test]
async fn vmess_mux_rejects_invalid_auth_truncated_and_malformed_frames() {
    let valid = raw_mux_header(
        uuid1(),
        SecurityType::Aes128Gcm,
        option(true, true, false),
        [0x33; 16],
        [0x44; 16],
        0xab,
    );

    // Wrong UUID.
    let wrong = raw_mux_header(
        uuid2(),
        SecurityType::Aes128Gcm,
        option(true, true, false),
        [0x33; 16],
        [0x44; 16],
        0xab,
    );
    for (wire, expected_auth) in [(wrong, true), (valid[..valid.len() - 1].to_vec(), false)] {
        let proxy = listener().await;
        let address = proxy.local_addr().unwrap();
        let connector = Arc::new(CountingConnector::new());
        let server = tokio::spawn({
            let connector = Arc::clone(&connector);
            let config = server_config();
            async move {
                let (stream, _) = proxy.accept().await.unwrap();
                xrustcore_proxy::handle_vmess(stream, connector, &config).await
            }
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let _ = timeout(WAIT, client.read_to_end(&mut reply)).await;
        assert!(reply.is_empty());
        let result = join(server).await;
        if expected_auth {
            assert!(matches!(result, Err(ProxyError::Authentication)));
        } else {
            assert!(matches!(
                result,
                Err(ProxyError::Vmess(VmessError::Truncated))
            ));
        }
        assert_eq!(connector.calls(), 0);
    }

    // Malformed mux frames after a valid VMess Mux header.
    for bad_frame in [vec![0x02, 0x01, 0, 0, 1, 1], vec![0x00, 0x03, 0x00, 0x01]] {
        let connector = Arc::new(CountingConnector::new());
        let (mut peer, server) =
            spawn_duplex_server(Arc::clone(&connector), server_config(), 64 * 1024).await;
        let security = SecurityType::Aes128Gcm;
        let opt = option(true, true, false);
        let body_key = [0x33; 16];
        let body_iv = [0x44; 16];
        let response_header = 0xab;
        let request_keys = VmessBodyKeys::request(body_key, body_iv);
        let mut body_writer = VmessBodyWriter::new(security, opt, &request_keys).unwrap();
        let header = raw_mux_header(uuid1(), security, opt, body_key, body_iv, response_header);
        timeout(WAIT, peer.write_all(&header))
            .await
            .unwrap()
            .unwrap();
        let _body_reader =
            read_response_header_wire(&mut peer, security, opt, body_key, body_iv, response_header)
                .await;
        let mut wire = Vec::new();
        body_writer.write_chunk(&bad_frame, &mut wire).unwrap();
        timeout(WAIT, peer.write_all(&wire)).await.unwrap().unwrap();
        timeout(WAIT, peer.shutdown()).await.unwrap().unwrap();
        let result = join(server).await;
        assert!(
            matches!(result, Err(ProxyError::Mux(MuxSessionError::Codec(_)))),
            "unexpected result: {result:?}"
        );
        assert_eq!(connector.calls(), 0);
    }
}

#[tokio::test]
async fn vmess_mux_client_rejects_bad_response_headers_and_timeouts() {
    // Response header byte mismatch.
    let (client_stream, mut peer) = tokio::io::duplex(64 * 1024);
    let fake_server = tokio::spawn(async move {
        let header = read_vmess_header(&mut peer, uuid1()).await;
        let response_keys = VmessBodyKeys::response(header.body_key, header.body_iv);
        let response = ResponseHeader {
            response_header: header.response_header ^ 0xff,
            option: ResponseOption::NONE,
        };
        let mut wire = Vec::new();
        encode_response_header(
            &response,
            response_keys.payload_key(),
            response_keys.payload_iv(),
            &mut wire,
        )
        .unwrap();
        timeout(WAIT, peer.write_all(&wire)).await.unwrap().unwrap();
        let _ = timeout(WAIT, peer.shutdown()).await;
    });
    let error = connect_vmess_mux(client_stream, &client_config(SecurityType::Aes128Gcm))
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        ProxyError::Vmess(VmessError::ResponseHeaderMismatch { .. })
    ));
    join(fake_server).await;

    // Truncated response header.
    let (client_stream, mut peer) = tokio::io::duplex(64 * 1024);
    let fake_server = tokio::spawn(async move {
        let header = read_vmess_header(&mut peer, uuid1()).await;
        let response_keys = VmessBodyKeys::response(header.body_key, header.body_iv);
        let response = ResponseHeader {
            response_header: header.response_header,
            option: ResponseOption::NONE,
        };
        let mut wire = Vec::new();
        encode_response_header(
            &response,
            response_keys.payload_key(),
            response_keys.payload_iv(),
            &mut wire,
        )
        .unwrap();
        wire.truncate(5);
        timeout(WAIT, peer.write_all(&wire)).await.unwrap().unwrap();
        timeout(WAIT, peer.shutdown()).await.unwrap().unwrap();
    });
    let error = connect_vmess_mux(client_stream, &client_config(SecurityType::Aes128Gcm))
        .await
        .err()
        .unwrap();
    assert!(matches!(error, ProxyError::Vmess(VmessError::Truncated)));
    join(fake_server).await;

    // Response header timeout.
    let (client_stream, mut peer) = tokio::io::duplex(64 * 1024);
    let fake_server = tokio::spawn(async move {
        let _header = read_vmess_header(&mut peer, uuid1()).await;
        sleep(Duration::from_secs(2)).await;
    });
    let config = client_config(SecurityType::Aes128Gcm).with_timeout(Duration::from_millis(100));
    let error = connect_vmess_mux(client_stream, &config)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, ProxyError::Timeout("VMess response")));
    fake_server.abort();
    let _ = fake_server.await;
}

#[tokio::test]
async fn vmess_mux_idle_timeout_keepalive_and_abort() {
    // Idle timeout closes an unused carrier.
    let config = server_config().with_mux_options(MuxOptions {
        idle_timeout: Some(Duration::from_millis(120)),
        ..MuxOptions::server_default()
    });
    let (proxy_address, server) = start_mux_server(config).await;
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let started = std::time::Instant::now();
    let client = timeout(
        WAIT,
        connect_vmess_mux_with_options(
            stream,
            &client_config(SecurityType::Aes128Gcm),
            MuxOptions {
                idle_timeout: None,
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let result = join(server).await;
    assert!(result.is_ok(), "unexpected server result: {result:?}");
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(
        client.is_closed()
            || timeout(WAIT, async {
                while !client.is_closed() {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok()
    );
    drop(client);

    // Client keepalive keeps the carrier alive past the server idle timeout.
    let connector = Arc::new(MockConnector::new());
    let config = server_config().with_mux_options(MuxOptions {
        idle_timeout: Some(Duration::from_millis(150)),
        ..MuxOptions::server_default()
    });
    let (client_stream, server) =
        spawn_duplex_server(Arc::clone(&connector), config, 64 * 1024).await;
    let client = timeout(
        WAIT,
        connect_vmess_mux_with_options(
            client_stream,
            &client_config(SecurityType::Aes128Gcm),
            MuxOptions {
                idle_timeout: None,
                keepalive_interval: Some(Duration::from_millis(40)),
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    sleep(Duration::from_millis(350)).await;
    assert!(!client.is_closed());
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"alive").await.unwrap();
    let mut reply = [0u8; 5];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"alive");
    drop(stream);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    assert_mux_server_closed(join(server).await);

    // Aborting the handler closes logical streams and target streams.
    let connector = Arc::new(HeldConnector::new());
    let (client_stream, server) =
        spawn_duplex_server(Arc::clone(&connector), server_config(), 64 * 1024).await;
    let client = timeout(
        WAIT,
        connect_vmess_mux(client_stream, &client_config(SecurityType::Aes128Gcm)),
    )
    .await
    .unwrap()
    .unwrap();
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("held.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"held").await.unwrap();
    let mut remote = connector.take_remote().await;
    server.abort();
    let join_error = timeout(WAIT, server).await.unwrap().unwrap_err();
    assert!(join_error.is_cancelled());
    let mut buf = [0u8; 16];
    let target_finished = timeout(WAIT, async {
        loop {
            match remote.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(
        target_finished.is_ok(),
        "target stream was not closed after handler abort"
    );
    let stream_result = timeout(WAIT, stream.read(&mut buf)).await.unwrap();
    assert!(matches!(stream_result, Ok(0) | Err(_)));
    drop(stream);
    drop(client);
}
