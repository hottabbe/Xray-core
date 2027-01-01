use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_mux::{
    CancellationToken, FrameMetadata, FrameOption, MuxError, MuxOptions, MuxSessionError,
    SessionStatus, decode_frame, decode_metadata, encode_frame,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    AsyncStream, BoxStream, Connector, DirectConnector, ProxyError,
    vless::{
        Addons, RequestCommand, RequestHeader, Uuid, VLESS_VERSION, VlessError, XRV_FLOW,
        client::VlessClientConfig,
        connect_vless_mux, connect_vless_mux_with_options, encode_request_header,
        server::{VlessServerConfig, VlessUser, handle_vless},
    },
};
use xrustcore_transport::StreamAddr;

const WAIT: Duration = Duration::from_secs(5);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";
const GOLDEN_MUX_REQUEST: &str = "007ac4c931134f4380930de3b003600b290003";
const GOLDEN_NEW_DOMAIN_FRAME: &str = "0013123401000120fb020a656e7472792e74657374";

fn hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn server_config() -> VlessServerConfig {
    VlessServerConfig::new(vec![VlessUser::new(user_id())]).with_mux_options(MuxOptions {
        idle_timeout: Some(Duration::from_secs(10)),
        ..MuxOptions::server_default()
    })
}

fn client_config() -> VlessClientConfig {
    VlessClientConfig::new(user_id()).with_timeout(WAIT)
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

fn udp_dest(host: &str, port: u16) -> Destination {
    Destination::new(
        Network::Udp,
        Address::parse_host(host).unwrap(),
        Port::new(port),
    )
    .unwrap()
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

fn tcp_header(command: RequestCommand, destination: Destination) -> RequestHeader {
    RequestHeader {
        version: VLESS_VERSION,
        uuid: user_id(),
        addons: Addons::default(),
        command,
        destination,
    }
}

fn encode_header(header: &RequestHeader) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_request_header(header, &mut wire).unwrap();
    wire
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

/// Mock connector that echoes every byte of each accepted stream through a
/// duplex pair and records requested destinations. `fail.invalid` fails.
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

/// Connector that returns a duplex target and exposes the remote half so a
/// test can observe target EOF when the mux session/carrier is torn down.
struct HeldTargetConnector {
    remote: Mutex<Option<DuplexStream>>,
}

impl HeldTargetConnector {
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
impl Connector for HeldTargetConnector {
    async fn connect(&self, _dest: Destination) -> Result<BoxStream, ProxyError> {
        let (target, remote) = tokio::io::duplex(4096);
        *self.remote.lock().unwrap() = Some(remote);
        Ok(Box::new(MockStream(target)))
    }
}

async fn spawn_duplex_server<C>(
    connector: Arc<C>,
    config: VlessServerConfig,
    capacity: usize,
) -> (DuplexStream, JoinHandle<Result<(), ProxyError>>)
where
    C: Connector + 'static,
{
    let (client, server) = tokio::io::duplex(capacity);
    let handle = tokio::spawn(async move { handle_vless(server, connector, &config).await });
    (client, handle)
}

fn spawn_tcp_server<C>(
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

async fn start_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = listener().await;
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        Ok(read) => {
                            if stream.write_all(&buf[..read]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (address, handle)
}

async fn stop_task(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

fn wire_meta(
    session_id: u16,
    status: SessionStatus,
    option: FrameOption,
    target: Option<Destination>,
) -> FrameMetadata {
    FrameMetadata {
        session_id,
        status,
        option,
        target,
        global_id: None,
        endpoints: None,
    }
}

fn data_frame(session_id: u16, payload: &[u8]) -> Vec<u8> {
    let metadata = wire_meta(session_id, SessionStatus::Keep, FrameOption::DATA, None);
    let mut wire = Vec::new();
    encode_frame(&metadata, Some(payload), &mut wire).unwrap();
    wire
}

fn new_frame(session_id: u16, target: Destination, payload: Option<&[u8]>) -> Vec<u8> {
    let metadata = wire_meta(
        session_id,
        SessionStatus::New,
        if payload.is_some() {
            FrameOption::DATA
        } else {
            FrameOption::NONE
        },
        Some(target),
    );
    let mut wire = Vec::new();
    encode_frame(&metadata, payload, &mut wire).unwrap();
    wire
}

fn end_frame(session_id: u16, failed: bool) -> Vec<u8> {
    let metadata = wire_meta(
        session_id,
        SessionStatus::End,
        if failed {
            FrameOption::ERROR
        } else {
            FrameOption::NONE
        },
        None,
    );
    let mut wire = Vec::new();
    encode_frame(&metadata, None, &mut wire).unwrap();
    wire
}

async fn read_wire_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<(FrameMetadata, Vec<u8>)>> {
    let mut prefix = [0u8; 2];
    if reader.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut prefix[1..]).await?;
    let metadata_len = usize::from(u16::from_be_bytes(prefix));
    if metadata_len > 512 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wire metadata too large",
        ));
    }
    let mut body = vec![0u8; metadata_len];
    reader.read_exact(&mut body).await?;
    let mut full = Vec::with_capacity(2 + metadata_len);
    full.extend_from_slice(&prefix);
    full.extend_from_slice(&body);
    let (metadata, consumed) =
        decode_metadata(&full, false).map_err(|error| io::Error::other(error.to_string()))?;
    assert_eq!(consumed, full.len());
    let payload = if metadata.option.has_data() {
        let mut length = [0u8; 2];
        reader.read_exact(&mut length).await?;
        let payload_len = usize::from(u16::from_be_bytes(length));
        let mut data = vec![0u8; payload_len];
        reader.read_exact(&mut data).await?;
        let mut frame = full.clone();
        frame.extend_from_slice(&length);
        frame.extend_from_slice(&data);
        let decoded =
            decode_frame(&frame, false).map_err(|error| io::Error::other(error.to_string()))?;
        assert_eq!(decoded.metadata, metadata);
        assert_eq!(decoded.payload, Some(data.as_slice()));
        data
    } else {
        Vec::new()
    };
    Ok(Some((metadata, payload)))
}

async fn read_response_header<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<[u8; 2]> {
    let mut header = [0u8; 2];
    reader.read_exact(&mut header).await?;
    Ok(header)
}

#[tokio::test]
async fn vless_mux_tcp_echo_multiple_streams_and_reopen() {
    let (target_address, echo) = start_tcp_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_tcp_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        1,
    );

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(
            stream,
            &client_config(),
            MuxOptions {
                idle_timeout: None,
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();

    let mut streams = Vec::new();
    for index in 0..4u16 {
        let stream = timeout(WAIT, client.open_stream(tcp_destination(target_address)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stream.session_id(), index + 1);
        streams.push(stream);
    }

    for (index, stream) in streams.iter_mut().enumerate() {
        let request = format!("stream-{index}-payload");
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = vec![0u8; request.len()];
        timeout(WAIT, stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, request.as_bytes());
    }

    // Closing one stream does not disturb the others, and a new stream reuses
    // the freed slot with a fresh session ID.
    streams.pop();
    let mut stream = timeout(WAIT, client.open_stream(tcp_destination(target_address)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"reopened").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0u8; 8];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reopened");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(streams);
    drop(stream);
    drop(client);
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    stop_task(echo).await;
}

#[tokio::test]
async fn vless_mux_half_close_preserves_response_after_eof() {
    let target = listener().await;
    let target_address = target.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        stream.write_all(&request).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = spawn_tcp_server(
        proxy,
        Arc::new(DirectConnector::default()),
        server_config(),
        1,
    );

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let client = timeout(WAIT, connect_vless_mux(stream, &client_config()))
        .await
        .unwrap()
        .unwrap();
    let mut logical = timeout(WAIT, client.open_stream(tcp_destination(target_address)))
        .await
        .unwrap()
        .unwrap();
    logical.write_all(b"half-close-request").await.unwrap();
    logical.flush().await.unwrap();
    timeout(WAIT, logical.shutdown()).await.unwrap().unwrap();
    assert!(matches!(
        logical.write_all(b"after-shutdown").await,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe
    ));
    let mut reply = Vec::new();
    timeout(WAIT, logical.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"half-close-request");

    drop(logical);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    let results = join(server).await;
    assert!(matches!(results.as_slice(), [Ok(())]));
    join(target_task).await;
}

#[tokio::test]
async fn vless_mux_raw_peer_uses_golden_header_and_early_frames() {
    let connector = Arc::new(MockConnector::new());
    let config = server_config();
    let (mut peer, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        config,
        64 * 1024,
    )
    .await;

    let header = hex(GOLDEN_MUX_REQUEST);
    assert_eq!(
        encode_header(&tcp_header(RequestCommand::Mux, tcp_dest("v1.mux.cool", 0))),
        header
    );
    let golden_new = hex(GOLDEN_NEW_DOMAIN_FRAME);
    let parsed_new = decode_frame(&golden_new, false).unwrap();
    assert_eq!(parsed_new.metadata.session_id, 4660);
    assert_eq!(parsed_new.metadata.status, SessionStatus::New);
    assert_eq!(
        parsed_new.metadata.target,
        Some(tcp_dest("entry.test", 8443))
    );

    // Send the VLESS Mux header, a golden New frame, and a Keep+Data frame in
    // one write so the server must retain the bytes that followed the header.
    let mut early = header;
    early.extend_from_slice(&golden_new);
    early.extend_from_slice(&data_frame(4660, b"early"));
    peer.write_all(&early).await.unwrap();
    peer.flush().await.unwrap();

    let response = timeout(WAIT, read_response_header(&mut peer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, [0, 0]);

    let (metadata, payload) = timeout(WAIT, read_wire_frame(&mut peer))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(metadata.session_id, 4660);
    assert_eq!(metadata.status, SessionStatus::Keep);
    assert!(metadata.option.has_data());
    assert_eq!(payload, b"early");

    peer.write_all(&data_frame(4660, b"next")).await.unwrap();
    let (metadata, payload) = timeout(WAIT, read_wire_frame(&mut peer))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(metadata.session_id, 4660);
    assert_eq!(payload, b"next");

    let seen = connector.destinations();
    assert_eq!(seen, vec![tcp_dest("entry.test", 8443)]);
    assert_eq!(connector.connect_count(), 1);

    // Graceful End half-closes the target write side; the echoing mock target
    // then reaches EOF and the server sends its own graceful End back.
    peer.write_all(&end_frame(4660, false)).await.unwrap();
    let (metadata, payload) = timeout(WAIT, read_wire_frame(&mut peer))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(metadata.session_id, 4660);
    assert_eq!(metadata.status, SessionStatus::End);
    assert!(!metadata.option.contains(FrameOption::ERROR));
    assert!(payload.is_empty());

    peer.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected server result: {result:?}");
}

#[tokio::test]
async fn vless_mux_raw_peer_rejects_udp_new_and_keeps_tcp_streams() {
    let connector = Arc::new(MockConnector::new());
    let config = server_config();
    let (mut peer, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        config,
        64 * 1024,
    )
    .await;

    let mut request = hex(GOLDEN_MUX_REQUEST);
    request.extend_from_slice(&new_frame(1, udp_dest("8.8.8.8", 53), None));
    peer.write_all(&request).await.unwrap();
    peer.flush().await.unwrap();

    assert_eq!(
        timeout(WAIT, read_response_header(&mut peer))
            .await
            .unwrap()
            .unwrap(),
        [0, 0]
    );
    let (metadata, payload) = timeout(WAIT, read_wire_frame(&mut peer))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(metadata.session_id, 1);
    assert_eq!(metadata.status, SessionStatus::End);
    assert!(metadata.option.contains(FrameOption::ERROR));
    assert!(payload.is_empty());

    // The carrier still accepts and serves TCP logical streams afterwards.
    let target = tcp_dest("echo.test", 80);
    peer.write_all(&new_frame(2, target.clone(), Some(b"tcp-after-udp")))
        .await
        .unwrap();
    let (metadata, payload) = timeout(WAIT, read_wire_frame(&mut peer))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(metadata.session_id, 2);
    assert_eq!(metadata.status, SessionStatus::Keep);
    assert_eq!(payload, b"tcp-after-udp");

    assert_eq!(connector.destinations(), vec![target]);
    peer.shutdown().await.unwrap();
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected server result: {result:?}");
}

#[tokio::test]
async fn vless_mux_client_preserves_early_bytes_after_response_header() {
    let (client_stream, mut peer) = tokio::io::duplex(64 * 1024);
    let frame = data_frame(1, b"early-data");
    let split_at = 3.min(frame.len());
    let first = frame[..split_at].to_vec();
    let rest = frame[split_at..].to_vec();

    let fake_server = tokio::spawn(async move {
        let mut request_header = vec![0u8; hex(GOLDEN_MUX_REQUEST).len()];
        peer.read_exact(&mut request_header).await.unwrap();
        assert_eq!(request_header, hex(GOLDEN_MUX_REQUEST));

        let mut response = vec![0, 0];
        response.extend_from_slice(&first);
        peer.write_all(&response).await.unwrap();
        peer.flush().await.unwrap();

        let (metadata, payload) = timeout(WAIT, read_wire_frame(&mut peer))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(metadata.session_id, 1);
        assert_eq!(metadata.status, SessionStatus::New);
        assert_eq!(metadata.target, Some(tcp_dest("127.0.0.1", 80)));
        assert!(payload.is_empty());

        peer.write_all(&rest).await.unwrap();
        peer.flush().await.unwrap();

        // Drain until the client shuts down its carrier.
        let mut drain = [0u8; 256];
        loop {
            match peer.read(&mut drain).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(
            client_stream,
            &client_config(),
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
async fn vless_mux_target_error_keeps_carrier_and_other_streams_alive() {
    let connector = Arc::new(MockConnector::new());
    let (client_stream, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        server_config(),
        64 * 1024,
    )
    .await;
    let client = timeout(WAIT, connect_vless_mux(client_stream, &client_config()))
        .await
        .unwrap()
        .unwrap();

    let mut good = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    good.write_all(b"before").await.unwrap();
    good.flush().await.unwrap();
    let mut reply = [0u8; 6];
    timeout(WAIT, good.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"before");

    let mut failed = timeout(WAIT, client.open_stream(tcp_dest("fail.invalid", 443)))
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

    // The failed target is isolated; the original and new streams work.
    good.write_all(b"after").await.unwrap();
    good.flush().await.unwrap();
    let mut reply = [0u8; 5];
    timeout(WAIT, good.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"after");

    let mut second = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 81)))
        .await
        .unwrap()
        .unwrap();
    second.write_all(b"second").await.unwrap();
    second.flush().await.unwrap();
    let mut reply = [0u8; 6];
    timeout(WAIT, second.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"second");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(good);
    drop(failed);
    drop(second);
    drop(client);
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected server result: {result:?}");
}

#[tokio::test]
async fn vless_mux_malformed_frame_closes_with_error_and_no_panic() {
    let connector = Arc::new(MockConnector::new());
    let config = server_config();
    let (mut peer, server) =
        spawn_duplex_server(Arc::clone(&connector) as Arc<MockConnector>, config, 4096).await;

    let mut request = hex(GOLDEN_MUX_REQUEST);
    // Metadata length 513 exceeds the 512-byte limit.
    request.extend_from_slice(&[0x02, 0x01]);
    peer.write_all(&request).await.unwrap();
    peer.flush().await.unwrap();

    assert_eq!(
        timeout(WAIT, read_response_header(&mut peer))
            .await
            .unwrap()
            .unwrap(),
        [0, 0]
    );
    let mut rest = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(
        matches!(
            result,
            Err(ProxyError::Mux(MuxSessionError::Codec(
                MuxError::MetadataTooLarge(513)
            )))
        ),
        "unexpected result: {result:?}"
    );
    assert!(connector.destinations().is_empty());
}

#[tokio::test]
async fn vless_mux_truncated_frame_closes_with_error() {
    let connector = Arc::new(MockConnector::new());
    let (mut peer, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        server_config(),
        4096,
    )
    .await;

    let mut request = hex(GOLDEN_MUX_REQUEST);
    // Declared metadata length 8 with only two bytes present before EOF.
    request.extend_from_slice(&[0x00, 0x08, 0x00, 0x01]);
    peer.write_all(&request).await.unwrap();
    peer.flush().await.unwrap();
    assert_eq!(
        timeout(WAIT, read_response_header(&mut peer))
            .await
            .unwrap()
            .unwrap(),
        [0, 0]
    );
    peer.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(
        matches!(
            result,
            Err(ProxyError::Mux(MuxSessionError::Codec(MuxError::Truncated)))
        ),
        "unexpected result: {result:?}"
    );
}

#[tokio::test]
async fn vless_mux_rejects_invalid_uuid_truncated_header_and_unknown_command() {
    let connector = Arc::new(MockConnector::new());

    // Wrong UUID: rejected as soon as version + UUID (17 bytes) arrive.
    let (mut peer, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        server_config(),
        1024,
    )
    .await;
    let mut bad_uuid = vec![0u8];
    bad_uuid.extend_from_slice(&[0x11; 16]);
    peer.write_all(&bad_uuid).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(result, Err(ProxyError::Authentication)));

    // Truncated Mux header: missing command byte.
    let header = hex(GOLDEN_MUX_REQUEST);
    let (mut peer, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        server_config(),
        1024,
    )
    .await;
    peer.write_all(&header[..header.len() - 1]).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(
        result,
        Err(ProxyError::Vless(VlessError::Truncated))
    ));

    // Unknown command byte 0x09 after a valid user UUID.
    let mut unknown = header[..header.len() - 1].to_vec();
    unknown.push(0x09);
    let (mut peer, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        server_config(),
        1024,
    )
    .await;
    peer.write_all(&unknown).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(
        result,
        Err(ProxyError::Vless(VlessError::UnknownCommand(0x09)))
    ));

    // A Vision Mux request to a plain account is rejected before responding.
    let (mut peer, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        server_config(),
        1024,
    )
    .await;
    let vision_mux = encode_header(&RequestHeader {
        version: VLESS_VERSION,
        uuid: user_id(),
        addons: Addons {
            flow: XRV_FLOW.to_owned(),
            seed: Vec::new(),
        },
        command: RequestCommand::Mux,
        destination: tcp_dest("v1.mux.cool", 0),
    });
    peer.write_all(&vision_mux).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS flow"))));
    assert!(connector.destinations().is_empty());
}

#[tokio::test]
async fn vless_mux_client_rejects_unknown_flow_and_tcp_api_rejects_udp() {
    let (client_stream, mut peer) = tokio::io::duplex(1024);
    let config = VlessClientConfig {
        user: VlessUser::new(user_id()).with_flow("unknown-flow"),
        handshake_timeout: WAIT,
        xrc_v1: false,
    };
    let result = connect_vless_mux(client_stream, &config).await;
    assert!(matches!(result, Err(ProxyError::Unsupported("VLESS flow"))));
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(WAIT, peer.read(&mut byte)).await.unwrap().unwrap(),
        0
    );

    // UDP targets are rejected locally before any frame is written.
    let connector = Arc::new(MockConnector::new());
    let (client_stream, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        server_config(),
        16 * 1024,
    )
    .await;
    let client = timeout(WAIT, connect_vless_mux(client_stream, &client_config()))
        .await
        .unwrap()
        .unwrap();
    let error = match client.open_stream(udp_dest("127.0.0.1", 53)).await {
        Err(error) => error,
        Ok(_) => panic!("UDP mux target should be rejected locally"),
    };
    assert!(matches!(
        error,
        MuxSessionError::UnsupportedNetwork(Network::Udp)
    ));
    assert_eq!(connector.connect_count(), 0);

    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"ok").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0u8; 2];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"ok");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(stream);
    drop(client);
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok());
}

#[tokio::test]
async fn vless_mux_client_rejects_bad_response_headers_and_timeout() {
    let cases = [
        (Vec::new(), VlessError::Truncated),
        (vec![0], VlessError::Truncated),
        (
            vec![1, 0],
            VlessError::VersionMismatch {
                expected: 0,
                actual: 1,
            },
        ),
    ];
    for (response, expected) in cases {
        let (client_stream, mut peer) = tokio::io::duplex(1024);
        let fake = tokio::spawn(async move {
            let mut request_header = vec![0u8; hex(GOLDEN_MUX_REQUEST).len()];
            peer.read_exact(&mut request_header).await.unwrap();
            assert_eq!(request_header, hex(GOLDEN_MUX_REQUEST));
            peer.write_all(&response).await.unwrap();
            peer.shutdown().await.unwrap();
        });
        let config = VlessClientConfig::new(user_id()).with_timeout(Duration::from_millis(500));
        let result = connect_vless_mux(client_stream, &config).await;
        join(fake).await;
        match result {
            Err(ProxyError::Vless(error)) => assert_eq!(error, expected),
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("unexpected successful mux connection"),
        }
    }

    let (client_stream, mut peer) = tokio::io::duplex(1024);
    let fake = tokio::spawn(async move {
        let mut request_header = vec![0u8; hex(GOLDEN_MUX_REQUEST).len()];
        peer.read_exact(&mut request_header).await.unwrap();
        let mut drain = [0u8; 1];
        let _ = peer.read(&mut drain).await;
    });
    let config = VlessClientConfig::new(user_id()).with_timeout(Duration::from_millis(100));
    let result = connect_vless_mux(client_stream, &config).await;
    assert!(matches!(result, Err(ProxyError::Timeout("VLESS response"))));
    join(fake).await;
}

#[tokio::test]
async fn vless_mux_server_idle_timeout_and_client_keepalive_options() {
    // Server idle timeout closes the carrier cleanly without active streams.
    let connector = Arc::new(MockConnector::new());
    let config = server_config().with_mux_options(MuxOptions {
        idle_timeout: Some(Duration::from_millis(80)),
        ..MuxOptions::server_default()
    });
    let (client_stream, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        config,
        16 * 1024,
    )
    .await;
    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(
            client_stream,
            &client_config(),
            MuxOptions {
                idle_timeout: None,
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected server result: {result:?}");
    let closed = timeout(WAIT, async {
        while !client.is_closed() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(closed.is_ok(), "client did not observe server idle close");
    timeout(WAIT, client.shutdown()).await.unwrap();

    // Client keepalive option emits KeepAlive frames over the VLESS carrier.
    let (client_stream, mut peer) = tokio::io::duplex(16 * 1024);
    let fake_server = tokio::spawn(async move {
        let mut request_header = vec![0u8; hex(GOLDEN_MUX_REQUEST).len()];
        peer.read_exact(&mut request_header).await.unwrap();
        assert_eq!(request_header, hex(GOLDEN_MUX_REQUEST));
        peer.write_all(&[0, 0]).await.unwrap();
        let (metadata, _) = timeout(WAIT, read_wire_frame(&mut peer))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(metadata.session_id, 0);
        assert_eq!(metadata.status, SessionStatus::KeepAlive);
        peer.shutdown().await.unwrap();
    });
    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(
            client_stream,
            &client_config(),
            MuxOptions {
                idle_timeout: None,
                keepalive_interval: Some(Duration::from_millis(20)),
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    join(fake_server).await;
    let closed = timeout(WAIT, async {
        while !client.is_closed() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(closed.is_ok());
    timeout(WAIT, client.shutdown()).await.unwrap();
}

#[tokio::test]
async fn vless_mux_server_keepalive_option_emits_keepalive_frames() {
    let connector = Arc::new(MockConnector::new());
    let config = server_config().with_mux_options(MuxOptions {
        keepalive_interval: Some(Duration::from_millis(20)),
        ..MuxOptions::server_default()
    });
    let (mut peer, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        config,
        16 * 1024,
    )
    .await;
    peer.write_all(&hex(GOLDEN_MUX_REQUEST)).await.unwrap();
    peer.flush().await.unwrap();
    assert_eq!(
        timeout(WAIT, read_response_header(&mut peer))
            .await
            .unwrap()
            .unwrap(),
        [0, 0]
    );
    let (metadata, payload) = timeout(WAIT, read_wire_frame(&mut peer))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(metadata.session_id, 0);
    assert_eq!(metadata.status, SessionStatus::KeepAlive);
    assert!(payload.is_empty());
    peer.shutdown().await.unwrap();
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected server result: {result:?}");
}

#[tokio::test]
async fn vless_mux_server_and_client_max_streams_options() {
    // Server-side limit rejects only the excess logical stream.
    let connector = Arc::new(MockConnector::new());
    let limited_server_config = server_config().with_mux_options(MuxOptions {
        max_streams: 1,
        idle_timeout: None,
        ..MuxOptions::server_default()
    });
    let (client_stream, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        limited_server_config,
        16 * 1024,
    )
    .await;
    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(
            client_stream,
            &client_config(),
            MuxOptions {
                idle_timeout: None,
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let mut first = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 1)))
        .await
        .unwrap()
        .unwrap();
    first.write_all(b"one").await.unwrap();
    first.flush().await.unwrap();
    let mut reply = [0u8; 3];
    timeout(WAIT, first.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"one");

    let mut second = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 2)))
        .await
        .unwrap()
        .unwrap();
    let mut byte = [0u8; 1];
    let error = timeout(WAIT, second.read(&mut byte))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    first.write_all(b"still").await.unwrap();
    first.flush().await.unwrap();
    let mut reply = [0u8; 5];
    timeout(WAIT, first.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"still");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(first);
    drop(second);
    drop(client);
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok());

    // Client-side limit rejects before writing and releases on stream drop.
    let connector = Arc::new(MockConnector::new());
    let (client_stream, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<MockConnector>,
        server_config(),
        16 * 1024,
    )
    .await;
    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(
            client_stream,
            &client_config(),
            MuxOptions {
                max_streams: 1,
                idle_timeout: None,
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let first = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 1)))
        .await
        .unwrap()
        .unwrap();
    let error = match client.open_stream(tcp_dest("echo.test", 2)).await {
        Err(error) => error,
        Ok(_) => panic!("second client stream should exceed max_streams"),
    };
    assert!(matches!(error, MuxSessionError::StreamLimit(1)));
    drop(first);
    let mut second = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 2)))
        .await
        .unwrap()
        .unwrap();
    second.write_all(b"reused").await.unwrap();
    second.flush().await.unwrap();
    let mut reply = [0u8; 6];
    timeout(WAIT, second.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reused");
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(second);
    drop(client);
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok());
}

#[tokio::test]
async fn vless_mux_cancel_token_and_task_abort_close_logical_streams() {
    // External CancellationToken through MuxOptions closes streams and server.
    let connector = Arc::new(HeldTargetConnector::new());
    let cancel = CancellationToken::new();
    let config = server_config().with_mux_options(MuxOptions {
        idle_timeout: None,
        cancel: Some(cancel.clone()),
        ..MuxOptions::server_default()
    });
    let (client_stream, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<HeldTargetConnector>,
        config,
        16 * 1024,
    )
    .await;
    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(
            client_stream,
            &client_config(),
            MuxOptions {
                idle_timeout: None,
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("held.test", 9)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"data").await.unwrap();
    stream.flush().await.unwrap();
    let mut remote = connector.take_remote().await;
    let mut received = [0u8; 4];
    timeout(WAIT, remote.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"data");

    cancel.cancel();
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected server result: {result:?}");
    let mut eof = [0u8; 1];
    let read = timeout(WAIT, remote.read(&mut eof)).await.unwrap().unwrap();
    assert_eq!(read, 0, "target stream was not closed on cancellation");
    let error = timeout(WAIT, stream.read(&mut eof)).await.unwrap();
    assert!(error.is_err() || matches!(error, Ok(0)));
    timeout(WAIT, client.shutdown()).await.unwrap();

    // Dropping/aborting the connection task also tears down its streams.
    let connector = Arc::new(HeldTargetConnector::new());
    let (client_stream, server) = spawn_duplex_server(
        Arc::clone(&connector) as Arc<HeldTargetConnector>,
        server_config(),
        16 * 1024,
    )
    .await;
    let client = timeout(
        WAIT,
        connect_vless_mux_with_options(
            client_stream,
            &client_config(),
            MuxOptions {
                idle_timeout: None,
                ..MuxOptions::client_default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("held.test", 10)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"abort").await.unwrap();
    stream.flush().await.unwrap();
    let mut remote = connector.take_remote().await;
    let mut received = [0u8; 5];
    timeout(WAIT, remote.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"abort");

    server.abort();
    let _ = server.await;
    let mut eof = [0u8; 1];
    let read = timeout(WAIT, remote.read(&mut eof)).await.unwrap().unwrap();
    assert_eq!(read, 0, "target stream was not closed on task abort");
    let closed = timeout(WAIT, async {
        while !client.is_closed() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(closed.is_ok());
    drop(stream);
    timeout(WAIT, client.shutdown()).await.unwrap();
}

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn socks5_echo(socks: SocketAddr, target: SocketAddr, payload: &[u8]) {
    timeout(WAIT, async {
        let mut stream = TcpStream::connect(socks).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);

        let SocketAddr::V4(target) = target else {
            panic!("interop target must be IPv4");
        };
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&target.ip().octets());
        request.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(&head[..2], &[5, 0]);
        match head[3] {
            1 => {
                let mut addr = [0u8; 6];
                stream.read_exact(&mut addr).await.unwrap();
            }
            4 => {
                let mut addr = [0u8; 18];
                stream.read_exact(&mut addr).await.unwrap();
            }
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.unwrap();
                let mut addr = vec![0u8; usize::from(len[0]) + 2];
                stream.read_exact(&mut addr).await.unwrap();
            }
            other => panic!("unexpected SOCKS address type {other}"),
        }

        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = vec![0u8; payload.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, payload);
        stream.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray binary"]
async fn vless_mux_go_client_interop_smoke() {
    let Ok(xray) = std::env::var("XRUSTCORE_GO_XRAY") else {
        eprintln!("skipping: XRUSTCORE_GO_XRAY is not set");
        return;
    };

    let (target_address, echo) = start_tcp_echo().await;
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let socks_reserved = listener().await;
    let socks_address = socks_reserved.local_addr().unwrap();
    drop(socks_reserved);

    let seen_mux = Arc::new(AtomicUsize::new(0));
    let server_seen = Arc::clone(&seen_mux);
    let proxy_task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = proxy.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let seen = Arc::clone(&server_seen);
                    tasks.spawn(async move {
                        let mut peek = [0u8; 64];
                        loop {
                            match stream.peek(&mut peek).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) if n >= 19 => {
                                    if peek[18] == RequestCommand::Mux.as_u8() {
                                        seen.fetch_add(1, Ordering::SeqCst);
                                    }
                                    break;
                                }
                                Ok(_) => sleep(Duration::from_millis(5)).await,
                            }
                        }
                        let config = server_config();
                        let _ = handle_vless(
                            stream,
                            Arc::new(DirectConnector::default()),
                            &config,
                        )
                        .await;
                    });
                }
            }
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "xrustcore-vless-mux-go-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.json");
    let config = format!(
        r#"{{
  "log": {{"loglevel": "warning"}},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {},
    "protocol": "socks",
    "settings": {{"auth": "noauth", "udp": false}}
  }}],
  "outbounds": [{{
    "protocol": "vless",
    "settings": {{
      "address": "127.0.0.1",
      "port": {},
      "id": "{}",
      "encryption": "none",
      "multiplex": {{"maxInnerConns": 4}}
    }},
    "streamSettings": {{"network": "tcp", "security": "none"}}
  }}]
}}"#,
        socks_address.port(),
        proxy_address.port(),
        USER_UUID,
    );
    std::fs::write(&config_path, config).unwrap();
    let child = std::process::Command::new(&xray)
        .arg("run")
        .arg("-c")
        .arg(&config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut child = ChildGuard(child);

    timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(stream) = TcpStream::connect(socks_address).await {
                drop(stream);
                break;
            }
            if let Ok(Some(status)) = child.0.try_wait() {
                panic!("Go Xray exited early: {status}");
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();

    let first = tokio::spawn(socks5_echo(
        socks_address,
        target_address,
        b"go-mux-stream-one",
    ));
    let second = tokio::spawn(socks5_echo(
        socks_address,
        target_address,
        b"go-mux-stream-two",
    ));
    join(first).await;
    join(second).await;
    socks5_echo(socks_address, target_address, b"go-mux-stream-three").await;

    assert!(
        seen_mux.load(Ordering::SeqCst) >= 1,
        "Go client did not use the VLESS Mux command"
    );

    drop(child);
    proxy_task.abort();
    let _ = proxy_task.await;
    stop_task(echo).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn xrc_mux_limit_is_negotiated_and_lowers_carrier_limit() {
    timeout(WAIT, async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = server_config()
            .with_mux_options(MuxOptions {
                max_streams: 4,
                ..MuxOptions::server_default()
            })
            .with_xrc_v1(true);
        let task = tokio::spawn(async move {
            let _ = handle_vless(server_io, Arc::new(MockConnector::new()), &server).await;
        });
        let options = MuxOptions {
            max_streams: 64,
            ..MuxOptions::client_default()
        };
        let client =
            connect_vless_mux_with_options(client_io, &client_config().with_xrc_v1(true), options)
                .await
                .unwrap();
        assert_eq!(client.max_streams(), 4);
        let target = tcp_dest("example.com", 80);
        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(client.open_stream(target.clone()).await.unwrap());
        }
        assert!(matches!(
            client.open_stream(target).await,
            Err(MuxSessionError::StreamLimit(4))
        ));
        drop(streams);
        client.shutdown().await;
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xrc_optimistic_mux_applies_negotiated_limit_before_first_frame() {
    use xrustcore_proxy::vless::mux::connect_vless_mux_optimistic;

    timeout(WAIT, async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = server_config()
            .with_mux_options(MuxOptions {
                max_streams: 3,
                ..MuxOptions::server_default()
            })
            .with_xrc_v1(true);
        let task = tokio::spawn(async move {
            let _ = handle_vless(server_io, Arc::new(MockConnector::new()), &server).await;
        });
        let options = MuxOptions {
            max_streams: 64,
            ..MuxOptions::client_default()
        };
        let client =
            connect_vless_mux_optimistic(client_io, &client_config().with_xrc_v1(true), options)
                .await
                .unwrap();
        timeout(WAIT, async {
            while client.max_streams() != 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        client.shutdown().await;
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xrc_absent_on_legacy_server_keeps_local_mux_limit() {
    timeout(WAIT, async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = server_config().with_mux_options(MuxOptions {
            max_streams: 4,
            ..MuxOptions::server_default()
        });
        let task = tokio::spawn(async move {
            let _ = handle_vless(server_io, Arc::new(MockConnector::new()), &server).await;
        });
        let options = MuxOptions {
            max_streams: 64,
            ..MuxOptions::client_default()
        };
        let client =
            connect_vless_mux_with_options(client_io, &client_config().with_xrc_v1(true), options)
                .await
                .unwrap();
        assert_eq!(client.max_streams(), 64);
        client.shutdown().await;
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xrc_disabled_client_sends_legacy_header_to_capable_server() {
    timeout(WAIT, async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = server_config()
            .with_mux_options(MuxOptions {
                max_streams: 4,
                ..MuxOptions::server_default()
            })
            .with_xrc_v1(true);
        let task = tokio::spawn(async move {
            let _ = handle_vless(server_io, Arc::new(MockConnector::new()), &server).await;
        });
        let options = MuxOptions {
            max_streams: 64,
            ..MuxOptions::client_default()
        };
        let client = connect_vless_mux_with_options(client_io, &client_config(), options)
            .await
            .unwrap();
        assert_eq!(client.max_streams(), 64);
        client.shutdown().await;
        task.abort();
    })
    .await
    .unwrap();
}
