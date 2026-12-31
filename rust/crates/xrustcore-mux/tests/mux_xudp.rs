use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_mux::{
    BoxStream, BoxUdpSession, FrameMetadata, FrameOption, MAX_XUDP_PAYLOAD, MuxClient,
    MuxCloseReason, MuxConnector, MuxError, MuxOptions, MuxServer, MuxSessionError, SessionStatus,
    UdpConnector, UdpSession, XudpProxyUdp443, decode_frame, decode_metadata, encode_frame,
    encode_metadata, serve_mux, serve_mux_with_udp,
};
use xrustcore_net::{Address, Destination, Network, Port};

const WAIT: Duration = Duration::from_secs(5);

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

fn no_idle() -> MuxOptions {
    MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    }
}

struct EchoTcpConnector;

#[async_trait]
impl MuxConnector for EchoTcpConnector {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, MuxSessionError> {
        if dest.address == Address::Domain("fail.invalid".into()) {
            return Err(MuxSessionError::Connect("mock target refused".into()));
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
                    Ok(n) => {
                        if remote.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Box::new(target))
    }
}

enum MockReply {
    Data(Destination, Vec<u8>),
    Error,
}

struct MockUdpShared {
    connects: AtomicUsize,
    initial_targets: Mutex<Vec<Destination>>,
    sent: Mutex<Vec<(usize, Destination, Vec<u8>)>>,
}

struct MockUdpConnector {
    shared: Arc<MockUdpShared>,
    fail_connect: bool,
    connect_delay: Option<Duration>,
    queue_capacity: usize,
}

impl MockUdpConnector {
    fn new() -> Self {
        Self {
            shared: Arc::new(MockUdpShared {
                connects: AtomicUsize::new(0),
                initial_targets: Mutex::new(Vec::new()),
                sent: Mutex::new(Vec::new()),
            }),
            fail_connect: false,
            connect_delay: None,
            queue_capacity: 32,
        }
    }

    fn with_fail_connect() -> Self {
        Self {
            fail_connect: true,
            ..Self::new()
        }
    }

    fn with_connect_delay(delay: Duration) -> Self {
        Self {
            connect_delay: Some(delay),
            ..Self::new()
        }
    }

    fn with_queue_capacity(queue_capacity: usize) -> Self {
        Self {
            queue_capacity,
            ..Self::new()
        }
    }

    fn connect_count(&self) -> usize {
        self.shared.connects.load(Ordering::SeqCst)
    }

    fn sent(&self) -> Vec<(Destination, Vec<u8>)> {
        self.shared
            .sent
            .lock()
            .unwrap()
            .iter()
            .map(|(_, target, payload)| (target.clone(), payload.clone()))
            .collect()
    }

    fn initial_targets(&self) -> Vec<Destination> {
        self.shared.initial_targets.lock().unwrap().clone()
    }
}

struct MockUdpSession {
    session_index: usize,
    shared: Arc<MockUdpShared>,
    tx: mpsc::Sender<MockReply>,
    rx: tokio::sync::Mutex<mpsc::Receiver<MockReply>>,
}

#[async_trait]
impl UdpConnector for MockUdpConnector {
    async fn connect_udp(
        &self,
        initial_target: Destination,
    ) -> Result<BoxUdpSession, MuxSessionError> {
        if self.fail_connect {
            return Err(MuxSessionError::Connect("mock UDP connect refused".into()));
        }
        if let Some(delay) = self.connect_delay {
            sleep(delay).await;
        }
        self.shared
            .initial_targets
            .lock()
            .unwrap()
            .push(initial_target);
        let session_index = self.shared.connects.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(self.queue_capacity.max(1));
        Ok(Box::new(MockUdpSession {
            session_index,
            shared: Arc::clone(&self.shared),
            tx,
            rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

#[async_trait]
impl UdpSession for MockUdpSession {
    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), MuxSessionError> {
        self.shared.sent.lock().unwrap().push((
            self.session_index,
            target.clone(),
            payload.to_vec(),
        ));
        if payload == b"__fail_send__" {
            return Err(MuxSessionError::Connect("mock UDP send failed".into()));
        }
        let reply = if payload == b"__error_reply__" {
            MockReply::Error
        } else if payload == b"__big_reply__" {
            MockReply::Data(target.clone(), vec![0xee; MAX_XUDP_PAYLOAD + 1])
        } else {
            MockReply::Data(target.clone(), payload.to_vec())
        };
        self.tx
            .send(reply)
            .await
            .map_err(|_| MuxSessionError::Closed("mock UDP reply queue closed".into()))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), MuxSessionError> {
        let reply = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| MuxSessionError::Closed("mock UDP session closed".into()))?;
        match reply {
            MockReply::Error => Err(MuxSessionError::Connect("mock UDP receive failed".into())),
            MockReply::Data(source, data) => {
                let count = data.len().min(buf.len());
                buf[..count].copy_from_slice(&data[..count]);
                Ok((count, source))
            }
        }
    }
}

async fn start_udp_pair(
    connector: Arc<dyn MuxConnector>,
    udp: Arc<dyn UdpConnector>,
    client_options: MuxOptions,
    server_options: MuxOptions,
) -> (
    MuxClient<DuplexStream>,
    JoinHandle<Result<(), MuxSessionError>>,
) {
    start_udp_pair_with_capacity(connector, udp, client_options, server_options, 64 * 1024).await
}

async fn start_udp_pair_with_capacity(
    connector: Arc<dyn MuxConnector>,
    udp: Arc<dyn UdpConnector>,
    client_options: MuxOptions,
    server_options: MuxOptions,
    capacity: usize,
) -> (
    MuxClient<DuplexStream>,
    JoinHandle<Result<(), MuxSessionError>>,
) {
    let (client_stream, server_stream) = tokio::io::duplex(capacity);
    let server = tokio::spawn(serve_mux_with_udp(
        server_stream,
        connector,
        udp,
        server_options,
    ));
    let client = MuxClient::new(client_stream, client_options);
    (client, server)
}

async fn read_wire_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<(FrameMetadata, Vec<u8>)>> {
    let mut prefix = [0u8; 2];
    match reader.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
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
        full.extend_from_slice(&length);
        full.extend_from_slice(&data);
        let decoded =
            decode_frame(&full, false).map_err(|error| io::Error::other(error.to_string()))?;
        assert_eq!(decoded.metadata, metadata);
        assert_eq!(decoded.payload, Some(data.as_slice()));
        data
    } else {
        Vec::new()
    };
    Ok(Some((metadata, payload)))
}

async fn join_server(handle: JoinHandle<Result<(), MuxSessionError>>) {
    match timeout(WAIT, handle).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => panic!("server returned error: {error:?}"),
        Ok(Err(error)) => panic!("server task panicked: {error}"),
        Err(_) => panic!("server task timed out"),
    }
}

#[tokio::test]
async fn udp_echo_roundtrip_multiple_session_ids_and_targets() {
    let udp = Arc::new(MockUdpConnector::new());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;

    let target_v4 = udp_dest("192.0.2.10", 5353);
    let target_v6 = udp_dest("2001:db8::1", 5353);
    let target_domain = udp_dest("dns.test", 53);
    let sock = timeout(WAIT, client.open_udp_session(target_v4.clone()))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(sock.session_id(), 0);
    assert_eq!(sock.global_id(), [0; 8]);
    assert_eq!(client.active_streams(), 1);

    // One socket, several destinations (target switch on Keep frames).
    for (index, target) in [
        target_v4.clone(),
        target_v6.clone(),
        target_domain.clone(),
        target_v4.clone(),
    ]
    .into_iter()
    .enumerate()
    {
        let payload = format!("datagram-{index}").into_bytes();
        timeout(WAIT, sock.send_to(target.clone(), &payload))
            .await
            .unwrap()
            .unwrap();
        let (source, reply) = timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(source, target);
        assert_eq!(reply, payload);
    }
    assert_eq!(udp.connect_count(), 1);
    assert_eq!(udp.initial_targets(), vec![target_v4.clone()]);
    let sent = udp.sent();
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[0].0, target_v4);
    assert_eq!(sent[1].0, target_v6);
    assert_eq!(sent[2].0, target_domain);

    // A second session uses a distinct mux session ID and UDP flow.
    let other_target = udp_dest("198.51.100.7", 9000);
    let other = timeout(
        WAIT,
        client.open_udp_session_with_global_id(other_target.clone(), [0x42; 8]),
    )
    .await
    .unwrap()
    .unwrap();
    assert_ne!(other.session_id(), sock.session_id());
    assert_eq!(other.global_id(), [0x42; 8]);
    assert_eq!(client.active_streams(), 2);
    timeout(WAIT, other.send_to(other_target.clone(), b"second"))
        .await
        .unwrap()
        .unwrap();
    let (source, reply) = timeout(WAIT, other.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, other_target);
    assert_eq!(reply, b"second");
    assert_eq!(udp.connect_count(), 2);

    timeout(WAIT, sock.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, other.shutdown()).await.unwrap().unwrap();
    assert_eq!(client.active_streams(), 0);
    assert!(
        timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    drop(sock);
    drop(other);
    drop(client);
    join_server(server).await;
    assert_eq!(udp.sent().len(), 5);
}

#[tokio::test]
async fn udp_client_wire_frames_match_go_xudp_metadata() {
    let (client_stream, peer_stream) = tokio::io::duplex(64 * 1024);
    let client = MuxClient::new(client_stream, no_idle());
    let target_one = udp_dest("192.0.2.20", 5353);
    let target_two = udp_dest("example.test", 5353);
    let source_one = udp_dest("192.0.2.99", 5353);
    let sock = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target_one.clone(), [0xaa; 8]),
    )
    .await
    .unwrap()
    .unwrap();
    let id = sock.session_id();

    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    // The New frame is lazy: nothing is written until the first datagram.
    assert!(
        timeout(Duration::from_millis(40), peer_reader.read(&mut [0u8; 1]))
            .await
            .is_err()
    );

    timeout(WAIT, sock.send_to(target_one.clone(), b"one"))
        .await
        .unwrap()
        .unwrap();
    let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, id);
    assert_eq!(meta.status, SessionStatus::New);
    assert_eq!(meta.option, FrameOption::DATA);
    assert_eq!(meta.target, Some(target_one.clone()));
    assert_eq!(meta.global_id, Some([0xaa; 8]));
    assert_eq!(payload, b"one");

    timeout(WAIT, sock.send_to(target_one.clone(), b"two"))
        .await
        .unwrap()
        .unwrap();
    let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, id);
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(meta.option, FrameOption::DATA);
    assert_eq!(meta.target, None);
    assert_eq!(meta.global_id, None);
    assert_eq!(payload, b"two");

    timeout(WAIT, sock.send_to(target_two.clone(), b"three"))
        .await
        .unwrap()
        .unwrap();
    let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(meta.target, Some(target_two.clone()));
    assert_eq!(meta.global_id, None);
    assert_eq!(payload, b"three");

    // Server reply with source target in Keep metadata.
    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: id,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: Some(source_one.clone()),
            global_id: None,
            endpoints: None,
        },
        Some(b"reply-one"),
        &mut raw,
    )
    .unwrap();
    // Reply without target falls back to the last received source.
    encode_frame(
        &FrameMetadata {
            session_id: id,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: None,
            global_id: None,
            endpoints: None,
        },
        Some(b"reply-two"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();

    let (source, reply) = timeout(WAIT, sock.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, source_one);
    assert_eq!(reply, b"reply-one");
    let (source, reply) = timeout(WAIT, sock.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, source_one);
    assert_eq!(reply, b"reply-two");

    // Graceful peer End drains the socket cleanly.
    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: id,
            status: SessionStatus::End,
            option: FrameOption::NONE,
            target: None,
            global_id: None,
            endpoints: None,
        },
        None,
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    assert!(
        timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );

    drop(client);
    let _ = peer_reader;
}

#[tokio::test]
async fn udp_raw_peer_server_wire_and_target_switch() {
    let udp = Arc::new(MockUdpConnector::new());
    let (peer, server_stream) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(serve_mux_with_udp(
        server_stream,
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
    ));
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer);

    let target_one = udp_dest("192.0.2.30", 5353);
    let target_two = udp_dest("2001:db8::2", 5353);
    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 7,
            status: SessionStatus::New,
            option: FrameOption::DATA,
            target: Some(target_one.clone()),
            global_id: Some([0; 8]),
            endpoints: None,
        },
        Some(b"first"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();

    let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 7);
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(meta.target, Some(target_one.clone()));
    assert_eq!(payload, b"first");

    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 7,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: Some(target_two.clone()),
            global_id: None,
            endpoints: None,
        },
        Some(b"second"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 7);
    assert_eq!(meta.target, Some(target_two.clone()));
    assert_eq!(payload, b"second");
    assert_eq!(udp.connect_count(), 1);
    assert_eq!(udp.initial_targets(), vec![target_one.clone()]);
    assert_eq!(
        udp.sent(),
        vec![
            (target_one.clone(), b"first".to_vec()),
            (target_two.clone(), b"second".to_vec())
        ]
    );

    // End closes the UDP session; a later TCP stream on the same carrier works.
    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 7,
            status: SessionStatus::End,
            option: FrameOption::NONE,
            target: None,
            global_id: None,
            endpoints: None,
        },
        None,
        &mut raw,
    )
    .unwrap();
    encode_frame(
        &FrameMetadata {
            session_id: 8,
            status: SessionStatus::New,
            option: FrameOption::DATA,
            target: Some(tcp_dest("echo.test", 80)),
            global_id: None,
            endpoints: None,
        },
        Some(b"tcp"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 8);
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(payload, b"tcp");

    peer_writer.shutdown().await.unwrap();
    join_server(server).await;
}

#[tokio::test]
async fn udp_global_id_reuses_association_and_expires_with_lazy_sweep() {
    let udp = Arc::new(MockUdpConnector::new());
    let server_options = MuxOptions {
        xudp_expire: Duration::from_millis(120),
        xudp_sweep_interval: Duration::from_millis(30),
        ..no_idle()
    };
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        server_options,
    )
    .await;
    let target = udp_dest("192.0.2.40", 5353);
    let global_id = [0x77; 8];

    let first = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, first.send_to(target.clone(), b"one"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, first.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"one"
    );
    assert_eq!(udp.connect_count(), 1);
    timeout(WAIT, first.shutdown()).await.unwrap().unwrap();
    drop(first);

    // Detach the binding, then rebind before expiry: same UDP flow is reused.
    sleep(Duration::from_millis(30)).await;
    let second = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, second.send_to(target.clone(), b"two"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, second.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"two"
    );
    assert_eq!(udp.connect_count(), 1);
    timeout(WAIT, second.shutdown()).await.unwrap().unwrap();
    drop(second);

    // After the detach TTL and lazy sweep, the association is recreated.
    sleep(Duration::from_millis(300)).await;
    let third = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, third.send_to(target.clone(), b"three"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, third.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"three"
    );
    assert_eq!(udp.connect_count(), 2);
    timeout(WAIT, third.shutdown()).await.unwrap().unwrap();
    drop(third);

    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_rebinding_same_global_id_aborts_previous_session() {
    let udp = Arc::new(MockUdpConnector::new());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;
    let target = udp_dest("192.0.2.50", 5353);
    let global_id = [0x55; 8];

    let old = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, old.send_to(target.clone(), b"old"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, old.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"old"
    );

    let new = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, new.send_to(target.clone(), b"new"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, new.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"new"
    );
    assert_eq!(udp.connect_count(), 1);

    // The previous session receives an error End from the server rebind.
    let old_result = timeout(WAIT, old.recv_packet()).await.unwrap();
    assert!(
        matches!(old_result, Err(MuxSessionError::Io(_))),
        "unexpected old session result: {old_result:?}"
    );

    timeout(WAIT, new.shutdown()).await.unwrap().unwrap();
    drop(old);
    drop(new);
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_empty_oversized_and_network_validation() {
    let udp = Arc::new(MockUdpConnector::new());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;
    let target = udp_dest("192.0.2.60", 5353);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();

    let error = sock.send_to(target.clone(), &[]).await.unwrap_err();
    assert!(matches!(error, MuxSessionError::InvalidDatagram(_)));
    let oversized = vec![0x5a; MAX_XUDP_PAYLOAD + 1];
    let error = sock.send_to(target.clone(), &oversized).await.unwrap_err();
    assert!(matches!(
        error,
        MuxSessionError::InvalidDatagram(ref message) if message.contains("7526")
    ));
    let error = sock
        .send_to(tcp_dest("192.0.2.60", 5353), b"wrong")
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MuxSessionError::UnsupportedNetwork(Network::Tcp)
    ));
    // Rejected sends never reach the wire/connector.
    sleep(Duration::from_millis(30)).await;
    assert_eq!(udp.connect_count(), 0);
    assert!(udp.sent().is_empty());

    let boundary = vec![0x3c; MAX_XUDP_PAYLOAD];
    timeout(WAIT, sock.send_to(target.clone(), &boundary))
        .await
        .unwrap()
        .unwrap();
    let (source, reply) = timeout(WAIT, sock.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, target);
    assert_eq!(reply, boundary);
    assert_eq!(udp.sent().len(), 1);

    timeout(WAIT, sock.shutdown()).await.unwrap().unwrap();
    drop(sock);
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_443_policy_and_hray_no_udp_mux() {
    let target_443 = udp_dest("192.0.2.61", 443);
    let target_53 = udp_dest("192.0.2.62", 53);

    // Default policy rejects UDP/443 before allocating a session.
    let udp = Arc::new(MockUdpConnector::new());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;
    let error = client
        .open_udp_session(target_443.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(error, MuxSessionError::Udp443Rejected));
    assert_eq!(client.active_streams(), 0);
    drop(client);
    join_server(server).await;
    drop(udp);

    // hrayNoUdpMux rejects UDP sessions but leaves TCP streams working.
    let udp = Arc::new(MockUdpConnector::new());
    let client_options = MuxOptions {
        hray_no_udp_mux: true,
        ..no_idle()
    };
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        client_options,
        no_idle(),
    )
    .await;
    let error = client
        .open_udp_session(target_53.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(error, MuxSessionError::UdpMuxDisabled));
    // Go/Hray checks UDP/443 reject before hrayNoUdpMux's fallback.
    let error = client
        .open_udp_session(target_443.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(error, MuxSessionError::Udp443Rejected));

    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"tcp-still-works").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = vec![0u8; b"tcp-still-works".len()];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"tcp-still-works");
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(stream);
    drop(client);
    join_server(server).await;
    drop(udp);

    // Policy Allow lets UDP/443 through; Skip signals bypass.
    let udp = Arc::new(MockUdpConnector::new());
    let client_options = MuxOptions {
        xudp_proxy_udp_443: XudpProxyUdp443::Allow,
        ..no_idle()
    };
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        client_options,
        no_idle(),
    )
    .await;
    let sock = timeout(WAIT, client.open_udp_session(target_443.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, sock.send_to(target_443.clone(), b"allowed"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"allowed"
    );
    timeout(WAIT, sock.shutdown()).await.unwrap().unwrap();
    drop(sock);
    drop(client);
    join_server(server).await;

    let udp = Arc::new(MockUdpConnector::new());
    let client_options = MuxOptions {
        xudp_proxy_udp_443: XudpProxyUdp443::Skip,
        ..no_idle()
    };
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        client_options,
        no_idle(),
    )
    .await;
    let error = client
        .open_udp_session(target_443.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(error, MuxSessionError::Udp443Skipped));
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_server_hray_no_udp_mux_rejects_udp_new_but_keeps_tcp() {
    let udp = Arc::new(MockUdpConnector::new());
    let (peer, server_stream) = tokio::io::duplex(64 * 1024);
    let server_options = MuxOptions {
        hray_no_udp_mux: true,
        ..no_idle()
    };
    let server = tokio::spawn(serve_mux_with_udp(
        server_stream,
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        server_options,
    ));
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer);

    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 1,
            status: SessionStatus::New,
            option: FrameOption::DATA,
            target: Some(udp_dest("192.0.2.70", 53)),
            global_id: Some([1; 8]),
            endpoints: None,
        },
        Some(b"udp"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    let (meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 1);
    assert_eq!(meta.status, SessionStatus::End);
    assert!(meta.option.contains(FrameOption::ERROR));
    assert_eq!(udp.connect_count(), 0);

    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 2,
            status: SessionStatus::New,
            option: FrameOption::DATA,
            target: Some(tcp_dest("echo.test", 80)),
            global_id: None,
            endpoints: None,
        },
        Some(b"tcp"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 2);
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(payload, b"tcp");

    peer_writer.shutdown().await.unwrap();
    join_server(server).await;
}

#[tokio::test]
async fn udp_interleaves_with_tcp_streams_on_one_carrier() {
    let udp = Arc::new(MockUdpConnector::new());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;

    let mut tcp_one = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let target = udp_dest("192.0.2.80", 5353);
    let udp_sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(tcp_one.session_id(), udp_sock.session_id());

    tcp_one.write_all(b"tcp-before").await.unwrap();
    tcp_one.flush().await.unwrap();
    timeout(WAIT, udp_sock.send_to(target.clone(), b"udp-middle"))
        .await
        .unwrap()
        .unwrap();
    let mut tcp_reply = vec![0u8; b"tcp-before".len()];
    timeout(WAIT, tcp_one.read_exact(&mut tcp_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tcp_reply, b"tcp-before");
    let (_, udp_reply) = timeout(WAIT, udp_sock.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(udp_reply, b"udp-middle");

    let mut tcp_two = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 81)))
        .await
        .unwrap()
        .unwrap();
    tcp_two.write_all(b"second").await.unwrap();
    tcp_two.flush().await.unwrap();
    timeout(WAIT, udp_sock.send_to(target.clone(), b"udp-again"))
        .await
        .unwrap()
        .unwrap();
    let mut reply = vec![0u8; 6];
    timeout(WAIT, tcp_two.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"second");
    let (_, udp_reply) = timeout(WAIT, udp_sock.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(udp_reply, b"udp-again");

    timeout(WAIT, udp_sock.shutdown()).await.unwrap().unwrap();
    tcp_one.write_all(b"after-udp-close").await.unwrap();
    tcp_one.flush().await.unwrap();
    let mut reply = vec![0u8; b"after-udp-close".len()];
    timeout(WAIT, tcp_one.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"after-udp-close");

    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(tcp_one);
    drop(tcp_two);
    drop(udp_sock);
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_connect_failure_and_recv_send_errors_are_isolated() {
    // Connect failure: End(Error), carrier still serving TCP.
    let udp = Arc::new(MockUdpConnector::with_fail_connect());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;
    let target = udp_dest("192.0.2.90", 5353);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, sock.send_to(target.clone(), b"will-fail"))
        .await
        .unwrap()
        .unwrap();
    let result = timeout(WAIT, sock.recv_packet()).await.unwrap();
    assert!(matches!(result, Err(MuxSessionError::Io(_))));

    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"alive").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = vec![0u8; 5];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"alive");
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(sock);
    drop(stream);
    drop(client);
    join_server(server).await;

    // Connect timeout behaves like a connect error.
    let udp = Arc::new(MockUdpConnector::with_connect_delay(Duration::from_millis(
        300,
    )));
    let server_options = MuxOptions {
        connect_timeout: Some(Duration::from_millis(30)),
        ..no_idle()
    };
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        server_options,
    )
    .await;
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, sock.send_to(target.clone(), b"slow"))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        timeout(WAIT, sock.recv_packet()).await.unwrap(),
        Err(MuxSessionError::Io(_))
    ));
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"ok").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = vec![0u8; 2];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"ok");
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(sock);
    drop(client);
    join_server(server).await;

    // UDP send and receive errors end only the UDP session.
    let udp = Arc::new(MockUdpConnector::new());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;
    let send_fail = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, send_fail.send_to(target.clone(), b"__fail_send__"))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        timeout(WAIT, send_fail.recv_packet()).await.unwrap(),
        Err(MuxSessionError::Io(_))
    ));

    let recv_fail = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, recv_fail.send_to(target.clone(), b"__error_reply__"))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        timeout(WAIT, recv_fail.recv_packet()).await.unwrap(),
        Err(MuxSessionError::Io(_))
    ));

    // A fresh session still works on the same carrier.
    let good = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, good.send_to(target.clone(), b"still-good"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, good.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"still-good"
    );
    timeout(WAIT, good.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(send_fail);
    drop(recv_fail);
    drop(good);
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_oversized_server_reply_is_dropped_without_harming_session() {
    let udp = Arc::new(MockUdpConnector::new());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;
    let target = udp_dest("192.0.2.91", 5353);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, sock.send_to(target.clone(), b"__big_reply__"))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, sock.send_to(target.clone(), b"after-big"))
        .await
        .unwrap()
        .unwrap();
    let (_, reply) = timeout(WAIT, sock.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"after-big");
    timeout(WAIT, sock.shutdown()).await.unwrap().unwrap();
    drop(sock);
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_backpressure_slow_reader_delivers_all_datagrams() {
    let udp = Arc::new(MockUdpConnector::with_queue_capacity(4));
    let options = MuxOptions {
        stream_queue_capacity: 2,
        global_queue_bytes: 8192,
        write_queue_capacity: 4,
        ..no_idle()
    };
    let server_options = options.clone();
    let (client, server) = start_udp_pair_with_capacity(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        options,
        server_options,
        4096,
    )
    .await;
    let target = udp_dest("192.0.2.100", 5353);
    let sock = Arc::new(
        timeout(WAIT, client.open_udp_session(target.clone()))
            .await
            .unwrap()
            .unwrap(),
    );
    let payloads: Vec<Vec<u8>> = (0..24)
        .map(|index| vec![u8::try_from(index).unwrap(); 512])
        .collect();
    let sender = {
        let sock = Arc::clone(&sock);
        let target = target.clone();
        let payloads = payloads.clone();
        tokio::spawn(async move {
            for payload in &payloads {
                sock.send_to(target.clone(), payload).await?;
            }
            Ok::<(), MuxSessionError>(())
        })
    };
    // Let the bounded queues and the slow reader fill before draining.
    sleep(Duration::from_millis(120)).await;
    for expected in &payloads {
        let (source, reply) = timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(source, target);
        assert_eq!(&reply, expected);
    }
    timeout(WAIT, sender).await.unwrap().unwrap().unwrap();
    timeout(WAIT, sock.shutdown()).await.unwrap().unwrap();
    drop(sock);
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_send_backpressure_blocks_when_peer_stops_draining() {
    let (client_stream, mut peer_stream) = tokio::io::duplex(64);
    let options = MuxOptions {
        write_queue_capacity: 1,
        max_streams: 8,
        ..no_idle()
    };
    let client = Arc::new(MuxClient::new(client_stream, options));
    let target = udp_dest("192.0.2.110", 5353);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    let sender = {
        let sock = Arc::new(sock);
        let target = target.clone();
        tokio::spawn(async move {
            for index in 0u8..4 {
                let payload = vec![index; 900];
                sock.send_to(target.clone(), &payload).await?;
            }
            Ok::<(), MuxSessionError>(())
        })
    };
    sleep(Duration::from_millis(80)).await;
    // The little duplex buffer is full and the writer queue is bounded, so
    // the sender task must still be pending (backpressure).
    let mut sender = sender;
    assert!(
        timeout(Duration::from_millis(40), &mut sender)
            .await
            .is_err()
    );

    let mut frames = Vec::new();
    for _ in 0..4 {
        let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        frames.push((meta, payload));
    }
    timeout(WAIT, sender).await.unwrap().unwrap().unwrap();
    assert_eq!(frames.len(), 4);
    assert_eq!(frames[0].0.status, SessionStatus::New);
    assert_eq!(frames[0].0.target, Some(target.clone()));
    for (index, (meta, payload)) in frames.iter().enumerate() {
        assert_eq!(meta.session_id, frames[0].0.session_id);
        assert_eq!(payload.len(), 900);
        assert_eq!(payload[0], u8::try_from(index).unwrap());
        if index > 0 {
            assert_eq!(meta.status, SessionStatus::Keep);
            assert_eq!(meta.target, None);
        }
    }
    drop(client);
    drop(peer_stream);
}

#[tokio::test]
async fn udp_keepalive_keeps_idle_carrier_alive() {
    let udp = Arc::new(MockUdpConnector::new());
    let client_options = MuxOptions {
        keepalive_interval: Some(Duration::from_millis(30)),
        idle_timeout: Some(Duration::from_millis(90)),
        ..MuxOptions::default()
    };
    let server_options = MuxOptions {
        keepalive_interval: Some(Duration::from_millis(35)),
        idle_timeout: Some(Duration::from_millis(90)),
        ..MuxOptions::default()
    };
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        client_options,
        server_options,
    )
    .await;
    let target = udp_dest("192.0.2.120", 5353);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    sleep(Duration::from_millis(150)).await;
    assert!(!client.is_closed(), "keepalive must keep the carrier alive");
    timeout(WAIT, sock.send_to(target.clone(), b"still-alive"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"still-alive"
    );
    timeout(WAIT, sock.shutdown()).await.unwrap().unwrap();
    drop(sock);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_idle_timeout_closes_carrier_after_socket_close() {
    let udp = Arc::new(MockUdpConnector::new());
    let client_options = MuxOptions {
        idle_timeout: Some(Duration::from_millis(80)),
        ..MuxOptions::default()
    };
    let server_options = MuxOptions {
        idle_timeout: Some(Duration::from_millis(80)),
        ..MuxOptions::default()
    };
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        client_options,
        server_options,
    )
    .await;
    let target = udp_dest("192.0.2.121", 5353);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, sock.send_to(target.clone(), b"first"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"first"
    );
    sleep(Duration::from_millis(140)).await;
    assert!(
        !client.is_closed(),
        "active UDP session keeps carrier alive"
    );
    timeout(WAIT, sock.send_to(target.clone(), b"still-alive"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"still-alive"
    );
    timeout(WAIT, sock.shutdown()).await.unwrap().unwrap();
    drop(sock);
    let deadline = tokio::time::Instant::now() + WAIT;
    while !client.is_closed() && tokio::time::Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_closed());
    assert_eq!(client.close_reason(), Some(MuxCloseReason::IdleTimeout));
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_peer_end_error_and_recv_from_truncation() {
    let (client_stream, peer_stream) = tokio::io::duplex(64 * 1024);
    let client = MuxClient::new(client_stream, no_idle());
    let target = udp_dest("192.0.2.130", 5353);
    let sock = timeout(WAIT, client.open_udp_session(target.clone()))
        .await
        .unwrap()
        .unwrap();
    let id = sock.session_id();
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);

    timeout(WAIT, sock.send_to(target.clone(), b"hello"))
        .await
        .unwrap()
        .unwrap();
    let _ = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: id,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: Some(target.clone()),
            global_id: None,
            endpoints: None,
        },
        Some(b"truncate-me"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let mut small = [0u8; 4];
    let (count, source) = timeout(WAIT, sock.recv_from(&mut small))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(count, 4);
    assert_eq!(source, target);
    assert_eq!(&small, b"trun");

    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: id,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: None,
            global_id: None,
            endpoints: None,
        },
        Some(b"full"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let mut full = [0u8; 16];
    let (count, _) = timeout(WAIT, sock.recv_from(&mut full))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(count, 4);
    assert_eq!(&full[..count], b"full");

    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: id,
            status: SessionStatus::End,
            option: FrameOption::ERROR,
            target: None,
            global_id: None,
            endpoints: None,
        },
        None,
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let result = timeout(WAIT, sock.recv_packet()).await.unwrap();
    assert!(matches!(result, Err(MuxSessionError::Io(_))));

    drop(client);
}

#[tokio::test]
async fn udp_malformed_frames_and_unknown_sessions_do_not_panic() {
    // Unknown session Keep/End frames are ignored, then serving resumes.
    let udp = Arc::new(MockUdpConnector::new());
    let (peer, server_stream) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(serve_mux_with_udp(
        server_stream,
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
    ));
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer);
    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 999,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: Some(udp_dest("192.0.2.140", 53)),
            global_id: None,
            endpoints: None,
        },
        Some(b"unknown"),
        &mut raw,
    )
    .unwrap();
    encode_frame(
        &FrameMetadata {
            session_id: 999,
            status: SessionStatus::End,
            option: FrameOption::NONE,
            target: None,
            global_id: None,
            endpoints: None,
        },
        None,
        &mut raw,
    )
    .unwrap();
    // Oversized UDP payload (valid mux frame <=8192, above XUDP 7526 limit)
    // gets End(Error) for its session without closing the carrier.
    encode_frame(
        &FrameMetadata {
            session_id: 3,
            status: SessionStatus::New,
            option: FrameOption::DATA,
            target: Some(udp_dest("192.0.2.141", 53)),
            global_id: None,
            endpoints: None,
        },
        Some(&vec![0x11; MAX_XUDP_PAYLOAD + 1]),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    // Go `unknownEnd`: the unknown Keep session 999 receives a graceful End
    // before the oversized New session 3 receives End(Error).
    let (meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 999);
    assert_eq!(meta.status, SessionStatus::End);
    assert!(!meta.option.contains(FrameOption::ERROR));
    let (meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 3);
    assert_eq!(meta.status, SessionStatus::End);
    assert!(meta.option.contains(FrameOption::ERROR));
    assert!(udp.sent().is_empty());

    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 4,
            status: SessionStatus::New,
            option: FrameOption::DATA,
            target: Some(udp_dest("192.0.2.142", 53)),
            global_id: Some([9; 8]),
            endpoints: None,
        },
        Some(b"valid"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 4);
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(payload, b"valid");
    peer_writer.shutdown().await.unwrap();
    join_server(server).await;

    // Malformed metadata length >512 and truncated payload error out cleanly.
    for bytes in [
        vec![0x02, 0x01],
        vec![0x00, 0x03, 0x00, 0x01, 0x7f],
        vec![0x00, 0x04, 0x00, 0x01, 0x02, 0x01],
    ] {
        let (mut peer, server_stream) = tokio::io::duplex(1024);
        let server = tokio::spawn(serve_mux(
            server_stream,
            Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
            no_idle(),
        ));
        peer.write_all(&bytes).await.unwrap();
        peer.shutdown().await.unwrap();
        let result = timeout(WAIT, server).await.unwrap().unwrap();
        assert!(
            result.is_err(),
            "expected malformed frame error for {bytes:?}"
        );
    }

    // Unsupported UDP target network byte inside New metadata.
    let (mut peer, server_stream) = tokio::io::duplex(1024);
    let server = tokio::spawn(serve_mux(
        server_stream,
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        no_idle(),
    ));
    let mut raw = Vec::new();
    encode_metadata(
        &FrameMetadata {
            session_id: 5,
            status: SessionStatus::New,
            option: FrameOption::NONE,
            target: Some(udp_dest("192.0.2.143", 53)),
            global_id: None,
            endpoints: None,
        },
        &mut raw,
    )
    .unwrap();
    // Corrupt the target network byte (after 2-byte length + 4-byte header).
    raw[6] = 0x7f;
    peer.write_all(&raw).await.unwrap();
    peer.shutdown().await.unwrap();
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(matches!(
        result,
        Err(MuxSessionError::Codec(MuxError::UnsupportedNetwork(0x7f)))
    ));
}

#[tokio::test]
async fn udp_mux_server_shares_global_id_association_across_carriers() {
    let udp = Arc::new(MockUdpConnector::new());
    let server_options = MuxOptions {
        xudp_expire: Duration::from_secs(5),
        xudp_sweep_interval: Duration::from_millis(50),
        ..no_idle()
    };
    let mux_server = Arc::new(MuxServer::new_with_udp(
        Arc::new(EchoTcpConnector),
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        server_options,
    ));
    let target = udp_dest("192.0.2.150", 5353);
    let global_id = [0x33; 8];

    // First carrier establishes the GlobalID association.
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = {
        let mux_server = Arc::clone(&mux_server);
        tokio::spawn(async move { mux_server.serve(server_stream).await })
    };
    let client = MuxClient::new(client_stream, no_idle());
    let first = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, first.send_to(target.clone(), b"carrier-one"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, first.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"carrier-one"
    );
    assert_eq!(udp.connect_count(), 1);
    timeout(WAIT, first.shutdown()).await.unwrap().unwrap();
    drop(first);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    join_server(server_task).await;

    // A second carrier with the same GlobalID reuses the UDP association.
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = {
        let mux_server = Arc::clone(&mux_server);
        tokio::spawn(async move { mux_server.serve(server_stream).await })
    };
    let client = MuxClient::new(client_stream, no_idle());
    let second = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, second.send_to(target.clone(), b"carrier-two"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(WAIT, second.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .1,
        b"carrier-two"
    );
    assert_eq!(udp.connect_count(), 1);
    timeout(WAIT, second.shutdown()).await.unwrap().unwrap();
    drop(second);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    join_server(server_task).await;

    drop(mux_server);
    drop(udp);
}

#[tokio::test]
async fn udp_stress_many_sessions_and_targets_on_one_carrier() {
    let udp = Arc::new(MockUdpConnector::new());
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;
    let client = Arc::new(client);
    let mut tasks = Vec::new();
    for session_index in 0u16..12 {
        let client = Arc::clone(&client);
        tasks.push(tokio::spawn(async move {
            let target = if session_index % 3 == 0 {
                udp_dest("2001:db8::10", 5300 + session_index)
            } else if session_index % 3 == 1 {
                udp_dest("multi.test", 5300 + session_index)
            } else {
                udp_dest("192.0.2.160", 5300 + session_index)
            };
            let global_id = if session_index % 2 == 0 {
                [u8::try_from(session_index).unwrap() + 1; 8]
            } else {
                [0; 8]
            };
            let sock = Arc::new(
                client
                    .open_udp_session_with_global_id(target.clone(), global_id)
                    .await
                    .unwrap(),
            );
            let mut expected = VecDeque::new();
            for round in 0u8..6 {
                let mut payload = vec![session_index as u8; 64 + usize::from(round)];
                payload[0] = round;
                expected.push_back((target.clone(), payload.clone()));
                sock.send_to(target.clone(), &payload).await.unwrap();
            }
            while let Some((source, payload)) = expected.pop_front() {
                let (got_source, reply) = sock.recv_packet().await.unwrap().unwrap();
                assert_eq!(got_source, source);
                assert_eq!(reply, payload);
            }
            sock.shutdown().await.unwrap();
        }));
    }
    for task in tasks {
        timeout(WAIT, task).await.unwrap().unwrap();
    }
    assert_eq!(udp.connect_count(), 12);
    drop(client);
    join_server(server).await;
}

#[tokio::test]
async fn udp_real_loopback_socket_echo() {
    struct LoopbackConnector;
    struct LoopbackSession {
        socket: UdpSocket,
    }
    #[async_trait]
    impl UdpConnector for LoopbackConnector {
        async fn connect_udp(
            &self,
            initial_target: Destination,
        ) -> Result<BoxUdpSession, MuxSessionError> {
            if initial_target.network != Network::Udp {
                return Err(MuxSessionError::UnsupportedNetwork(initial_target.network));
            }
            let socket = UdpSocket::bind("127.0.0.1:0")
                .await
                .map_err(MuxSessionError::Io)?;
            Ok(Box::new(LoopbackSession { socket }))
        }
    }
    #[async_trait]
    impl UdpSession for LoopbackSession {
        async fn send_to(
            &self,
            target: &Destination,
            payload: &[u8],
        ) -> Result<(), MuxSessionError> {
            let address = match &target.address {
                Address::Ipv4(ip) => SocketAddr::new((*ip).into(), target.port.get()),
                _ => {
                    return Err(MuxSessionError::Connect(
                        "loopback test supports IPv4 only".into(),
                    ));
                }
            };
            self.socket
                .send_to(payload, address)
                .await
                .map(|_| ())
                .map_err(MuxSessionError::Io)
        }
        async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), MuxSessionError> {
            let (length, source) = self
                .socket
                .recv_from(buf)
                .await
                .map_err(MuxSessionError::Io)?;
            let destination = Destination::new(
                Network::Udp,
                Address::from(source.ip()),
                Port::new(source.port()),
            )
            .map_err(|error| MuxSessionError::Protocol(error.to_string()))?;
            Ok((length, destination))
        }
    }

    let echo_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo_socket.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((read, source)) = echo_socket.recv_from(&mut buf).await {
            if echo_socket.send_to(&buf[..read], source).await.is_err() {
                break;
            }
        }
    });
    let echo_target = Destination::new(
        Network::Udp,
        Address::from(echo_address.ip()),
        Port::new(echo_address.port()),
    )
    .unwrap();
    let (client, server) = start_udp_pair(
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::new(LoopbackConnector) as Arc<dyn UdpConnector>,
        no_idle(),
        no_idle(),
    )
    .await;
    let sock = timeout(WAIT, client.open_udp_session(echo_target.clone()))
        .await
        .unwrap()
        .unwrap();
    for payload in [b"loop".as_slice(), &vec![0x5a; 1400], &vec![0x33; 7000]] {
        timeout(WAIT, sock.send_to(echo_target.clone(), payload))
            .await
            .unwrap()
            .unwrap();
        let (source, reply) = timeout(WAIT, sock.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(source, echo_target);
        assert_eq!(&reply, payload);
    }
    timeout(WAIT, sock.shutdown()).await.unwrap().unwrap();
    drop(sock);
    drop(client);
    join_server(server).await;
    echo.abort();
    let _ = echo.await;
}

// ---------------------------------------------------------------------------
// Go mailbox / carrier-transfer tests.
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum MailboxReply {
    Data(Destination, Vec<u8>),
}

struct MailboxChannel {
    queue: Mutex<std::collections::VecDeque<MailboxReply>>,
    notify: tokio::sync::Notify,
}

impl MailboxChannel {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(std::collections::VecDeque::new()),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn push(&self, source: Destination, payload: &[u8]) {
        self.queue
            .lock()
            .unwrap()
            .push_back(MailboxReply::Data(source, payload.to_vec()));
        self.notify.notify_waiters();
    }
}

struct MailboxShared {
    connects: AtomicUsize,
    dropped: AtomicUsize,
    requests: Mutex<Vec<(usize, Destination, Vec<u8>)>>,
    channel: Arc<MailboxChannel>,
}

struct MailboxConnector {
    shared: Arc<MailboxShared>,
}

impl MailboxConnector {
    fn new() -> (Arc<Self>, Arc<MailboxShared>) {
        let shared = Arc::new(MailboxShared {
            connects: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            channel: MailboxChannel::new(),
        });
        (
            Arc::new(Self {
                shared: Arc::clone(&shared),
            }),
            shared,
        )
    }
}

struct MailboxSession {
    index: usize,
    shared: Arc<MailboxShared>,
}

impl Drop for MailboxSession {
    fn drop(&mut self) {
        self.shared.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl UdpConnector for MailboxConnector {
    async fn connect_udp(
        &self,
        _initial_target: Destination,
    ) -> Result<BoxUdpSession, MuxSessionError> {
        let index = self.shared.connects.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(MailboxSession {
            index,
            shared: Arc::clone(&self.shared),
        }))
    }
}

#[async_trait]
impl UdpSession for MailboxSession {
    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), MuxSessionError> {
        self.shared
            .requests
            .lock()
            .unwrap()
            .push((self.index, target.clone(), payload.to_vec()));
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), MuxSessionError> {
        loop {
            let notified = self.shared.channel.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut queue = self.shared.channel.queue.lock().unwrap();
                if let Some(MailboxReply::Data(source, payload)) = queue.pop_front() {
                    let count = payload.len().min(buf.len());
                    buf[..count].copy_from_slice(&payload[..count]);
                    return Ok((count, source));
                }
            }
            notified.await;
        }
    }
}

async fn wait_requests(shared: &MailboxShared, expected: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if shared.requests.lock().unwrap().len() >= expected {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "requests timed out");
        sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn udp_xudp_mailbox_buffers_replies_while_detached_in_order() {
    let (connector, shared) = MailboxConnector::new();
    let manager = Arc::new(xrustcore_mux::XudpManager::new(
        xrustcore_mux::XudpManagerConfig {
            expire: Duration::from_secs(2),
            sweep_interval: Duration::from_millis(20),
            buffer_bytes: Some(8),
        },
    ));
    let options = MuxOptions {
        xudp_expire: Duration::from_secs(2),
        xudp_sweep_interval: Duration::from_millis(20),
        xudp_buffer_bytes: Some(8),
        ..no_idle()
    };
    let mux_server = Arc::new(MuxServer::new_with_udp_and_manager(
        Arc::new(EchoTcpConnector),
        Arc::clone(&connector) as Arc<dyn UdpConnector>,
        options,
        Arc::clone(&manager),
    ));
    let target = udp_dest("192.0.2.200", 5353);
    let global_id = [0x61; 8];

    // First carrier establishes the association and detaches gracefully.
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = {
        let mux_server = Arc::clone(&mux_server);
        tokio::spawn(async move { mux_server.serve(server_stream).await })
    };
    let client = MuxClient::new(client_stream, no_idle());
    let first = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, first.send_to(target.clone(), b"detach"))
        .await
        .unwrap()
        .unwrap();
    wait_requests(&shared, 1).await;
    timeout(WAIT, first.shutdown()).await.unwrap().unwrap();
    drop(first);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    join_server(server_task).await;
    assert_eq!(shared.connects.load(Ordering::SeqCst), 1);

    // Replies arriving while unbound are retained by the mailbox. The two
    // 8-byte replies fill the soft limit (bytes <= 8 before each append); the
    // third blocks the reply pump until a binding drains the queue.
    let reply_target = udp_dest("192.0.2.201", 5353);
    shared.channel.push(reply_target.clone(), b"reply-01");
    shared.channel.push(reply_target.clone(), b"reply-02");
    shared.channel.push(reply_target.clone(), b"reply-03");
    sleep(Duration::from_millis(60)).await;
    assert_eq!(manager.flow_count(), 1);

    // A new carrier with the same GlobalID rebinds the association and drains
    // the mailbox in FIFO order without redialing the backend UDP session.
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = {
        let mux_server = Arc::clone(&mux_server);
        tokio::spawn(async move { mux_server.serve(server_stream).await })
    };
    let client = MuxClient::new(client_stream, no_idle());
    let second = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, second.send_to(target.clone(), b"resume"))
        .await
        .unwrap()
        .unwrap();
    for expected in [b"reply-01".as_slice(), b"reply-02", b"reply-03"] {
        let (source, payload) = timeout(WAIT, second.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(source, reply_target);
        assert_eq!(payload, expected);
    }
    assert_eq!(shared.connects.load(Ordering::SeqCst), 1);
    timeout(WAIT, second.shutdown()).await.unwrap().unwrap();
    drop(second);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    join_server(server_task).await;
    manager.close();
    assert_eq!(manager.flow_count(), 0);
}

#[tokio::test]
async fn udp_xudp_carrier_transfer_aborts_old_session_and_preserves_flow() {
    let (connector, shared) = MailboxConnector::new();
    let manager = Arc::new(xrustcore_mux::XudpManager::new(
        xrustcore_mux::XudpManagerConfig {
            expire: Duration::from_secs(5),
            sweep_interval: Duration::from_millis(20),
            buffer_bytes: Some(4096),
        },
    ));
    let options = MuxOptions {
        xudp_expire: Duration::from_secs(5),
        xudp_sweep_interval: Duration::from_millis(20),
        xudp_buffer_bytes: Some(4096),
        ..no_idle()
    };
    let mux_server = Arc::new(MuxServer::new_with_udp_and_manager(
        Arc::new(EchoTcpConnector),
        Arc::clone(&connector) as Arc<dyn UdpConnector>,
        options,
        Arc::clone(&manager),
    ));
    let target = udp_dest("192.0.2.202", 5353);
    let global_id = [0x62; 8];

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = {
        let mux_server = Arc::clone(&mux_server);
        tokio::spawn(async move { mux_server.serve(server_stream).await })
    };
    let first_client = MuxClient::new(client_stream, no_idle());
    let first = timeout(
        WAIT,
        first_client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, first.send_to(target.clone(), b"one"))
        .await
        .unwrap()
        .unwrap();
    wait_requests(&shared, 1).await;

    // The response is queued after the second carrier has claimed the flow:
    // the old session must receive End(Error), while new responses go to the
    // new binding on the same backend UDP session.
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let second_server_task = {
        let mux_server = Arc::clone(&mux_server);
        tokio::spawn(async move { mux_server.serve(server_stream).await })
    };
    let second_client = MuxClient::new(client_stream, no_idle());
    let second = timeout(
        WAIT,
        second_client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, second.send_to(target.clone(), b"two"))
        .await
        .unwrap()
        .unwrap();
    wait_requests(&shared, 2).await;
    let old_result = timeout(WAIT, first.recv_packet()).await.unwrap();
    assert!(
        matches!(old_result, Err(MuxSessionError::Io(_))),
        "old binding must receive End(Error): {old_result:?}"
    );
    shared.channel.push(target.clone(), b"reply");
    let (source, reply) = timeout(WAIT, second.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, target);
    assert_eq!(reply, b"reply");
    assert_eq!(shared.connects.load(Ordering::SeqCst), 1);

    timeout(WAIT, second.shutdown()).await.unwrap().unwrap();
    drop(second);
    timeout(WAIT, second_client.shutdown()).await.unwrap();
    drop(second_client);
    drop(first);
    timeout(WAIT, first_client.shutdown()).await.unwrap();
    drop(first_client);
    join_server(server_task).await;
    join_server(second_server_task).await;
    manager.close();
}

#[tokio::test]
async fn udp_xudp_mailbox_expiry_releases_blocked_reply_and_backend() {
    let (connector, shared) = MailboxConnector::new();
    let manager = Arc::new(xrustcore_mux::XudpManager::new(
        xrustcore_mux::XudpManagerConfig {
            expire: Duration::from_millis(80),
            sweep_interval: Duration::from_millis(20),
            buffer_bytes: Some(16),
        },
    ));
    let options = MuxOptions {
        xudp_expire: Duration::from_millis(80),
        xudp_sweep_interval: Duration::from_millis(20),
        xudp_buffer_bytes: Some(16),
        ..no_idle()
    };
    let mux_server = Arc::new(MuxServer::new_with_udp_and_manager(
        Arc::new(EchoTcpConnector),
        Arc::clone(&connector) as Arc<dyn UdpConnector>,
        options,
        Arc::clone(&manager),
    ));
    let target = udp_dest("192.0.2.203", 5353);
    let global_id = [0x63; 8];

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = {
        let mux_server = Arc::clone(&mux_server);
        tokio::spawn(async move { mux_server.serve(server_stream).await })
    };
    let client = MuxClient::new(client_stream, no_idle());
    let first = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, first.send_to(target.clone(), b"expire"))
        .await
        .unwrap()
        .unwrap();
    wait_requests(&shared, 1).await;
    timeout(WAIT, first.shutdown()).await.unwrap().unwrap();
    drop(first);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    join_server(server_task).await;

    // Fill the bounded mailbox and let the detached flow expire while the
    // reply pump is blocked on capacity.
    shared.channel.push(target.clone(), &[1u8; 10]);
    shared.channel.push(target.clone(), &[2u8; 10]);
    shared.channel.push(target.clone(), &[3u8; 10]);
    let deadline = tokio::time::Instant::now() + WAIT;
    while (manager.flow_count() != 0 || shared.dropped.load(Ordering::SeqCst) == 0)
        && tokio::time::Instant::now() < deadline
    {
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(manager.flow_count(), 0, "detached XUDP flow must expire");
    assert_eq!(
        shared.dropped.load(Ordering::SeqCst),
        1,
        "expired flow must release its backend UDP session and pumps"
    );
    // A later association with the same GlobalID dials a fresh backend flow.
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = {
        let mux_server = Arc::clone(&mux_server);
        tokio::spawn(async move { mux_server.serve(server_stream).await })
    };
    let client = MuxClient::new(client_stream, no_idle());
    let second = timeout(
        WAIT,
        client.open_udp_session_with_global_id(target.clone(), global_id),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WAIT, second.send_to(target.clone(), b"fresh"))
        .await
        .unwrap()
        .unwrap();
    wait_requests(&shared, 2).await;
    assert_eq!(shared.connects.load(Ordering::SeqCst), 2);
    timeout(WAIT, second.shutdown()).await.unwrap().unwrap();
    drop(second);
    timeout(WAIT, client.shutdown()).await.unwrap();
    drop(client);
    join_server(server_task).await;
    manager.close();
}

#[tokio::test]
async fn unknown_keep_data_gets_graceful_end_and_data_less_keep_is_ignored() {
    let udp = Arc::new(MockUdpConnector::new());
    let (peer, server_stream) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(serve_mux_with_udp(
        server_stream,
        Arc::new(EchoTcpConnector) as Arc<dyn MuxConnector>,
        Arc::clone(&udp) as Arc<dyn UdpConnector>,
        no_idle(),
    ));
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer);
    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 777,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: None,
            global_id: None,
            endpoints: None,
        },
        Some(b"unknown-data"),
        &mut raw,
    )
    .unwrap();
    encode_frame(
        &FrameMetadata {
            session_id: 778,
            status: SessionStatus::Keep,
            option: FrameOption::NONE,
            target: None,
            global_id: None,
            endpoints: None,
        },
        None,
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let (meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 777);
    assert_eq!(meta.status, SessionStatus::End);
    assert!(!meta.option.contains(FrameOption::ERROR));
    // A Keep without OptionData does not trigger unknownEnd.
    assert!(
        timeout(Duration::from_millis(50), read_wire_frame(&mut peer_reader))
            .await
            .is_err()
    );
    // Repeated unknown data Keep frames each receive a graceful End.
    let mut raw = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: 777,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: None,
            global_id: None,
            endpoints: None,
        },
        Some(b"again"),
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let (meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, 777);
    assert_eq!(meta.status, SessionStatus::End);
    peer_writer.shutdown().await.unwrap();
    let result = timeout(WAIT, server).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected server result: {result:?}");
}
