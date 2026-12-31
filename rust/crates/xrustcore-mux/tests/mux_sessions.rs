use std::{io, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_mux::{
    BoxStream, FrameMetadata, FrameOption, MuxClient, MuxCloseReason, MuxConnector, MuxError,
    MuxOptions, MuxServer, MuxSessionError, SessionStatus, decode_frame, decode_metadata,
    encode_frame, encode_metadata, serve_mux,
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

struct EchoConnector;

#[async_trait]
impl MuxConnector for EchoConnector {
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

struct BlastConnector {
    payload: Arc<Vec<u8>>,
}

#[async_trait]
impl MuxConnector for BlastConnector {
    async fn connect(&self, _dest: Destination) -> Result<BoxStream, MuxSessionError> {
        let (target, mut remote) = tokio::io::duplex(1024);
        let payload = Arc::clone(&self.payload);
        tokio::spawn(async move {
            let mut offset = 0;
            while offset < payload.len() {
                match remote.write(&payload[offset..]).await {
                    Ok(0) => break,
                    Ok(written) => offset += written,
                    Err(_) => break,
                }
            }
            let _ = remote.flush().await;
            let _ = remote.shutdown().await;
        });
        Ok(Box::new(target))
    }
}

async fn start_pair(
    connector: Arc<dyn MuxConnector>,
    client_options: MuxOptions,
    server_options: MuxOptions,
) -> (
    MuxClient<DuplexStream>,
    JoinHandle<Result<(), MuxSessionError>>,
) {
    start_pair_with_capacity(connector, client_options, server_options, 64 * 1024).await
}

async fn start_pair_with_capacity(
    connector: Arc<dyn MuxConnector>,
    client_options: MuxOptions,
    server_options: MuxOptions,
    capacity: usize,
) -> (
    MuxClient<DuplexStream>,
    JoinHandle<Result<(), MuxSessionError>>,
) {
    let (client_stream, server_stream) = tokio::io::duplex(capacity);
    let server = tokio::spawn(serve_mux(server_stream, connector, server_options));
    let client = MuxClient::new(client_stream, client_options);
    (client, server)
}

async fn join_server(
    handle: JoinHandle<Result<(), MuxSessionError>>,
) -> Result<(), MuxSessionError> {
    match timeout(WAIT, handle).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => panic!("server task panicked: {error}"),
        Err(_) => panic!("server task timed out"),
    }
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

async fn serve_raw_bytes(bytes: Vec<u8>) -> Result<(), MuxSessionError> {
    let (mut peer, server_stream) = tokio::io::duplex(4096);
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let handle = tokio::spawn(serve_mux(
        server_stream,
        Arc::new(EchoConnector) as Arc<dyn MuxConnector>,
        options,
    ));
    peer.write_all(&bytes).await.unwrap();
    peer.shutdown().await.unwrap();
    match timeout(WAIT, handle).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => panic!("server task panicked: {error}"),
        Err(_) => panic!("server task timed out"),
    }
}

#[tokio::test]
async fn client_wire_frames_and_raw_peer_round_trip() {
    let (client_stream, peer_stream) = tokio::io::duplex(16 * 1024);
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let client = MuxClient::new(client_stream, options);
    let target = tcp_dest("example.test", 443);
    let mut stream = timeout(WAIT, client.open_stream(target.clone()))
        .await
        .unwrap()
        .unwrap();

    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    let (new_meta, new_payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(new_meta.status, SessionStatus::New);
    assert_eq!(new_meta.target, Some(target.clone()));
    assert_ne!(new_meta.session_id, 0);
    assert!(new_payload.is_empty());
    let id = new_meta.session_id;

    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let (data_meta, data_payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(data_meta.status, SessionStatus::Keep);
    assert_eq!(data_meta.session_id, id);
    assert!(data_meta.option.has_data());
    assert_eq!(data_payload, b"ping");

    let mut raw = Vec::new();
    encode_frame(
        &wire_meta(id, SessionStatus::Keep, FrameOption::DATA, None),
        Some(b"pong"),
        &mut raw,
    )
    .unwrap();
    encode_frame(
        &wire_meta(id, SessionStatus::End, FrameOption::NONE, None),
        None,
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();

    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, b"pong");
    drop(stream);
    client.shutdown().await;
    assert!(client.is_closed());
}

#[tokio::test]
async fn client_rejects_udp_target_without_sending_frame() {
    let (client_stream, peer_stream) = tokio::io::duplex(4096);
    let client = MuxClient::new(
        client_stream,
        MuxOptions {
            idle_timeout: None,
            ..MuxOptions::default()
        },
    );
    let error = client
        .open_stream(udp_dest("8.8.8.8", 53))
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        MuxSessionError::UnsupportedNetwork(Network::Udp)
    ));
    assert_eq!(client.active_streams(), 0);
    drop(peer_stream);
    client.close();
}

#[tokio::test]
async fn server_rejects_xudp_new_with_end_error_and_keeps_serving() {
    let (peer, server_stream) = tokio::io::duplex(16 * 1024);
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let server = tokio::spawn(serve_mux(
        server_stream,
        Arc::new(EchoConnector) as Arc<dyn MuxConnector>,
        options,
    ));
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer);

    let mut raw = Vec::new();
    encode_frame(
        &wire_meta(
            7,
            SessionStatus::New,
            FrameOption::NONE,
            Some(udp_dest("8.8.8.8", 53)),
        ),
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
    assert_eq!(meta.session_id, 7);
    assert_eq!(meta.status, SessionStatus::End);
    assert!(meta.option.contains(FrameOption::ERROR));

    let mut raw = Vec::new();
    encode_frame(
        &wire_meta(
            8,
            SessionStatus::New,
            FrameOption::NONE,
            Some(tcp_dest("127.0.0.1", 80)),
        ),
        None,
        &mut raw,
    )
    .unwrap();
    encode_frame(
        &wire_meta(8, SessionStatus::Keep, FrameOption::DATA, None),
        Some(b"hi"),
        &mut raw,
    )
    .unwrap();
    encode_frame(
        &wire_meta(8, SessionStatus::End, FrameOption::NONE, None),
        None,
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();

    let mut echoed = Vec::new();
    let mut saw_end = false;
    for _ in 0..8 {
        let Some((meta, payload)) = timeout(WAIT, read_wire_frame(&mut peer_reader))
            .await
            .unwrap()
            .unwrap()
        else {
            break;
        };
        if meta.status == SessionStatus::Keep && meta.session_id == 8 {
            echoed.extend_from_slice(&payload);
        }
        if meta.status == SessionStatus::End && meta.session_id == 8 {
            saw_end = true;
            break;
        }
    }
    assert_eq!(echoed, b"hi");
    assert!(saw_end);
    peer_writer.shutdown().await.unwrap();
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn server_accepts_payload_in_new_frame() {
    let (peer, server_stream) = tokio::io::duplex(16 * 1024);
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let server = tokio::spawn(serve_mux(
        server_stream,
        Arc::new(EchoConnector) as Arc<dyn MuxConnector>,
        options,
    ));
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer);
    let mut raw = Vec::new();
    encode_frame(
        &wire_meta(
            9,
            SessionStatus::New,
            FrameOption::DATA,
            Some(tcp_dest("127.0.0.1", 80)),
        ),
        Some(b"early"),
        &mut raw,
    )
    .unwrap();
    encode_frame(
        &wire_meta(9, SessionStatus::End, FrameOption::NONE, None),
        None,
        &mut raw,
    )
    .unwrap();
    peer_writer.write_all(&raw).await.unwrap();
    peer_writer.flush().await.unwrap();
    let mut echoed = Vec::new();
    let mut saw_end = false;
    for _ in 0..8 {
        let Some((meta, payload)) = timeout(WAIT, read_wire_frame(&mut peer_reader))
            .await
            .unwrap()
            .unwrap()
        else {
            break;
        };
        if meta.status == SessionStatus::Keep && meta.session_id == 9 {
            echoed.extend_from_slice(&payload);
        }
        if meta.status == SessionStatus::End && meta.session_id == 9 {
            saw_end = true;
            break;
        }
    }
    assert_eq!(echoed, b"early");
    assert!(saw_end);
    peer_writer.shutdown().await.unwrap();
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn multiple_streams_echo_and_closing_one_does_not_break_others() {
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let mut streams = Vec::new();
    let mut ids = Vec::new();
    for index in 0..6u8 {
        let stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
            .await
            .unwrap()
            .unwrap();
        ids.push(stream.session_id());
        streams.push(stream);
        let payload = vec![b'a' + index; 97 + usize::from(index)];
        let mut stream = streams.pop().unwrap();
        stream.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        timeout(WAIT, stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, payload);
        streams.push(stream);
    }
    assert_eq!(client.active_streams(), 6);
    assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);
    let closed = streams.remove(0);
    drop(closed);
    assert_eq!(client.active_streams(), 5);
    for (index, stream) in streams.iter_mut().enumerate() {
        let payload = format!("second-{index}");
        stream.write_all(payload.as_bytes()).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        timeout(WAIT, stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, payload.as_bytes());
    }
    let mut fresh = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fresh.session_id(), 7, "session ids stay monotonic");
    fresh.write_all(b"fresh").await.unwrap();
    let mut echoed = [0u8; 5];
    timeout(WAIT, fresh.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"fresh");
    drop(streams);
    drop(fresh);
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn half_close_delivers_response_then_eof() {
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"hello-half").await.unwrap();
    timeout(WAIT, stream.shutdown()).await.unwrap().unwrap();
    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, b"hello-half");
    let write_result = stream.write_all(b"after-shutdown").await;
    assert!(matches!(write_result, Err(ref error) if error.kind() == io::ErrorKind::BrokenPipe));
    drop(stream);
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn large_transfer_over_bounded_queues() {
    let options = MuxOptions {
        max_streams: 16,
        stream_queue_capacity: 4,
        global_queue_bytes: 32 * 1024,
        write_queue_capacity: 8,
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) =
        start_pair_with_capacity(Arc::new(EchoConnector), options.clone(), options, 8192).await;
    let stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let data: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
    let expected = data.clone();
    let write_task = tokio::spawn(async move {
        writer.write_all(&data).await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut received = Vec::new();
    timeout(WAIT, reader.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, write_task).await.unwrap().unwrap();
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);
    drop(reader);
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn slow_reader_applies_backpressure_without_data_loss() {
    let payload: Arc<Vec<u8>> = Arc::new((0..128 * 1024).map(|i| (i % 239) as u8).collect());
    let connector = Arc::new(BlastConnector {
        payload: Arc::clone(&payload),
    });
    let options = MuxOptions {
        max_streams: 8,
        stream_queue_capacity: 2,
        global_queue_bytes: 8192,
        write_queue_capacity: 4,
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) =
        start_pair_with_capacity(connector, options.clone(), options, 1024).await;
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("blast.test", 80)))
        .await
        .unwrap()
        .unwrap();
    sleep(Duration::from_millis(60)).await;
    let mut received = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, *payload);
    drop(stream);
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn writer_awaits_when_write_queue_is_full() {
    let (client_stream, peer_stream) = tokio::io::duplex(64);
    let client = MuxClient::new(
        client_stream,
        MuxOptions {
            write_queue_capacity: 1,
            idle_timeout: None,
            keepalive_interval: None,
            ..MuxOptions::default()
        },
    );
    let (mut peer_reader, _peer_writer) = tokio::io::split(peer_stream);
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let (new_meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(new_meta.status, SessionStatus::New);

    let first = vec![1u8; 8192];
    let second = vec![2u8; 8192];
    let third = vec![3u8; 8192];
    timeout(WAIT, stream.write_all(&first))
        .await
        .unwrap()
        .unwrap();
    sleep(Duration::from_millis(20)).await;
    timeout(WAIT, stream.write_all(&second))
        .await
        .unwrap()
        .unwrap();
    sleep(Duration::from_millis(20)).await;
    assert!(
        timeout(Duration::from_millis(80), stream.write_all(&third))
            .await
            .is_err(),
        "write should block while the bounded queue is full"
    );

    let drain = tokio::spawn(async move {
        let mut frames = Vec::new();
        for _ in 0..3 {
            let (meta, payload) = timeout(WAIT, read_wire_frame(&mut peer_reader))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(meta.status, SessionStatus::Keep);
            assert!(meta.option.has_data());
            frames.push(payload);
        }
        frames
    });
    timeout(WAIT, stream.write_all(&third))
        .await
        .unwrap()
        .unwrap();
    let frames = timeout(WAIT, drain).await.unwrap().unwrap();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0], first);
    assert_eq!(frames[1], second);
    assert_eq!(frames[2], third);
    drop(stream);
    client.close();
}

#[tokio::test]
async fn server_target_error_sends_end_error_and_carrier_survives() {
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let mut failing = timeout(
        WAIT,
        client.open_stream(
            Destination::new(
                Network::Tcp,
                Address::Domain("fail.invalid".into()),
                Port::new(80),
            )
            .unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let mut buf = [0u8; 16];
    let read_result = timeout(WAIT, failing.read(&mut buf)).await.unwrap();
    let error = read_result.expect_err("server target failure must error");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    let write_error = failing.write_all(b"x").await;
    assert!(write_error.is_err());

    let mut healthy = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    healthy.write_all(b"still-alive").await.unwrap();
    let mut echoed = vec![0u8; 11];
    timeout(WAIT, healthy.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"still-alive");
    drop(failing);
    drop(healthy);
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn malformed_and_truncated_frames_error_without_panicking() {
    assert!(serve_raw_bytes(Vec::new()).await.is_ok());

    let error = serve_raw_bytes(vec![0, 4, 0, 1, 0x7f, 0])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MuxSessionError::Codec(MuxError::UnsupportedStatus(0x7f))
    ));

    let error = serve_raw_bytes(vec![0, 4, 0, 1, 0x02, 0x04])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MuxSessionError::Codec(MuxError::UnsupportedOption(0x04))
    ));

    let error = serve_raw_bytes(vec![0x02, 0x01]).await.unwrap_err();
    assert!(matches!(
        error,
        MuxSessionError::Codec(MuxError::MetadataTooLarge(513))
    ));

    let error = serve_raw_bytes(vec![0, 4, 0, 1, 0x01]).await.unwrap_err();
    assert!(matches!(error, MuxSessionError::Codec(MuxError::Truncated)));

    let error = serve_raw_bytes(vec![0, 5, 0, 1, 0x01, 0x00, 0x09])
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        MuxSessionError::Codec(MuxError::UnsupportedNetwork(9))
    ));

    let metadata = wire_meta(
        1,
        SessionStatus::New,
        FrameOption::DATA,
        Some(tcp_dest("127.0.0.1", 80)),
    );
    let mut oversized = Vec::new();
    encode_metadata(&metadata, &mut oversized).unwrap();
    oversized.extend_from_slice(&8193u16.to_be_bytes());
    let error = serve_raw_bytes(oversized).await.unwrap_err();
    assert!(matches!(
        error,
        MuxSessionError::Codec(MuxError::PacketTooLarge(8193))
    ));

    let mut truncated_payload = Vec::new();
    encode_metadata(
        &wire_meta(1, SessionStatus::Keep, FrameOption::DATA, None),
        &mut truncated_payload,
    )
    .unwrap();
    truncated_payload.extend_from_slice(&10u16.to_be_bytes());
    truncated_payload.extend_from_slice(b"ab");
    let error = serve_raw_bytes(truncated_payload).await.unwrap_err();
    assert!(matches!(error, MuxSessionError::Codec(MuxError::Truncated)));
}

#[tokio::test]
async fn client_streams_fail_on_malformed_peer_frame() {
    let (client_stream, peer_stream) = tokio::io::duplex(4096);
    let client = MuxClient::new(
        client_stream,
        MuxOptions {
            idle_timeout: None,
            keepalive_interval: None,
            ..MuxOptions::default()
        },
    );
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    let _ = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    peer_writer.write_all(&[0, 4, 0, 1, 0x7f, 0]).await.unwrap();
    peer_writer.flush().await.unwrap();
    let mut buf = [0u8; 8];
    let result = timeout(WAIT, stream.read(&mut buf)).await.unwrap();
    assert!(result.is_err());
    assert!(client.is_closed());
    assert!(matches!(
        client.close_reason(),
        Some(MuxCloseReason::Protocol(_))
    ));
    drop(stream);
    client.close();
}

#[tokio::test]
async fn idle_timeout_closes_idle_carrier_but_not_active_stream() {
    let client_options = MuxOptions {
        idle_timeout: Some(Duration::from_millis(40)),
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let server_options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) =
        start_pair(Arc::new(EchoConnector), client_options, server_options).await;
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    sleep(Duration::from_millis(120)).await;
    assert!(!client.is_closed(), "active stream must prevent idle close");
    stream.write_all(b"alive").await.unwrap();
    let mut echoed = [0u8; 5];
    timeout(WAIT, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"alive");
    drop(stream);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !client.is_closed() && tokio::time::Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_closed());
    assert_eq!(client.close_reason(), Some(MuxCloseReason::IdleTimeout));
    assert!(matches!(
        client.open_stream(tcp_dest("echo.test", 80)).await,
        Err(MuxSessionError::Closed(_))
    ));
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn server_idle_timeout_retires_carrier() {
    let client_options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let server_options = MuxOptions {
        idle_timeout: Some(Duration::from_millis(40)),
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) =
        start_pair(Arc::new(EchoConnector), client_options, server_options).await;
    assert!(timeout(WAIT, server).await.unwrap().unwrap().is_ok());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !client.is_closed() && tokio::time::Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_closed());
    client.close();
}

#[tokio::test]
async fn keepalive_frames_are_emitted_and_keep_carrier_alive() {
    let (client_stream, peer_stream) = tokio::io::duplex(4096);
    let raw_client = MuxClient::new(
        client_stream,
        MuxOptions {
            idle_timeout: None,
            keepalive_interval: Some(Duration::from_millis(20)),
            ..MuxOptions::default()
        },
    );
    let (mut peer_reader, _peer_writer) = tokio::io::split(peer_stream);
    let (meta, _) = timeout(
        Duration::from_millis(500),
        read_wire_frame(&mut peer_reader),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(meta.status, SessionStatus::KeepAlive);
    assert_eq!(meta.session_id, 0);
    assert!(!meta.option.has_data());
    drop(raw_client);

    let client_options = MuxOptions {
        idle_timeout: Some(Duration::from_millis(120)),
        keepalive_interval: Some(Duration::from_millis(20)),
        ..MuxOptions::default()
    };
    let server_options = MuxOptions {
        idle_timeout: Some(Duration::from_millis(120)),
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) =
        start_pair(Arc::new(EchoConnector), client_options, server_options).await;
    sleep(Duration::from_millis(300)).await;
    assert!(!client.is_closed());
    assert!(!server.is_finished());
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"keepalive").await.unwrap();
    let mut echoed = [0u8; 9];
    timeout(WAIT, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"keepalive");
    drop(stream);
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn shutdown_fails_streams_and_closes_server() {
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let mut first = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let mut second = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    first.write_all(b"a").await.unwrap();
    let mut buf = [0u8; 1];
    timeout(WAIT, first.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.active_streams(), 2);

    timeout(WAIT, client.shutdown()).await.unwrap();
    assert!(client.is_closed());
    assert_eq!(client.active_streams(), 0);
    let mut small = [0u8; 4];
    assert!(first.read(&mut small).await.is_err());
    assert!(second.write_all(b"b").await.is_err());
    assert!(matches!(
        client.open_stream(tcp_dest("echo.test", 80)).await,
        Err(MuxSessionError::Closed(_))
    ));
    assert!(join_server(server).await.is_ok());
    drop(first);
    drop(second);
}

#[tokio::test]
async fn drop_of_client_closes_carrier_without_hanging() {
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    drop(stream);
    drop(client);
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn cancellation_token_stops_carrier_and_fails_streams() {
    let token = tokio_util::sync::CancellationToken::new();
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        cancel: Some(token.clone()),
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"before-cancel").await.unwrap();
    let mut echoed = vec![0u8; 13];
    timeout(WAIT, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    token.cancel();
    assert!(timeout(WAIT, server).await.unwrap().unwrap().is_ok());
    let mut buf = [0u8; 4];
    assert!(timeout(WAIT, stream.read(&mut buf)).await.unwrap().is_err());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !client.is_closed() && tokio::time::Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_closed());
    assert!(matches!(
        client.open_stream(tcp_dest("echo.test", 80)).await,
        Err(MuxSessionError::Closed(_)) | Err(MuxSessionError::Protocol(_))
    ));
    drop(stream);
    client.close();
}

#[tokio::test]
async fn max_streams_limit_is_enforced_and_released_on_drop() {
    let options = MuxOptions {
        max_streams: 2,
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let first = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let second = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let error = client
        .open_stream(tcp_dest("echo.test", 80))
        .await
        .err()
        .unwrap();
    assert!(matches!(error, MuxSessionError::StreamLimit(2)));
    drop(first);
    let replacement = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    drop(second);
    drop(replacement);
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn server_max_streams_limit_rejects_only_excess_stream() {
    let client_options = MuxOptions {
        max_streams: 4,
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let server_options = MuxOptions {
        max_streams: 1,
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) =
        start_pair(Arc::new(EchoConnector), client_options, server_options).await;
    let mut first = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    first.write_all(b"one").await.unwrap();
    let mut echoed = [0u8; 3];
    timeout(WAIT, first.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"one");

    let mut second = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0u8; 8];
    let error = timeout(WAIT, second.read(&mut buf))
        .await
        .unwrap()
        .expect_err("server limit must produce End(Error)");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);

    first.write_all(b"two").await.unwrap();
    timeout(WAIT, first.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"two");
    drop(first);
    drop(second);
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn stress_forty_concurrent_streams() {
    let options = MuxOptions {
        max_streams: 64,
        stream_queue_capacity: 8,
        global_queue_bytes: 256 * 1024,
        write_queue_capacity: 64,
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let client = Arc::new(client);
    let mut tasks = Vec::new();
    for task_index in 0..40u32 {
        let client = Arc::clone(&client);
        tasks.push(tokio::spawn(async move {
            let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
                .await
                .unwrap()
                .unwrap();
            let payload: Vec<u8> = (0..4096u32)
                .map(|i| (i.wrapping_add(task_index * 17) % 251) as u8)
                .collect();
            stream.write_all(&payload).await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            timeout(WAIT, stream.read_exact(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echoed, payload);
        }));
    }
    for task in tasks {
        timeout(WAIT, task).await.unwrap().unwrap();
    }
    client.shutdown().await;
    assert!(join_server(server).await.is_ok());
}

#[tokio::test]
async fn dropping_stream_sends_end_frame() {
    let (client_stream, peer_stream) = tokio::io::duplex(4096);
    let client = MuxClient::new(
        client_stream,
        MuxOptions {
            idle_timeout: None,
            keepalive_interval: None,
            ..MuxOptions::default()
        },
    );
    let (mut peer_reader, _peer_writer) = tokio::io::split(peer_stream);
    let stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let (new_meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let id = new_meta.session_id;
    drop(stream);
    let (end_meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(end_meta.session_id, id);
    assert_eq!(end_meta.status, SessionStatus::End);
    assert!(!end_meta.option.contains(FrameOption::ERROR));
    client.close();
}

#[tokio::test]
async fn dropping_server_future_cancels_tasks_and_fails_streams() {
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client, server) = start_pair(Arc::new(EchoConnector), options.clone(), options).await;
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("echo.test", 80)))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"live").await.unwrap();
    let mut echoed = [0u8; 4];
    timeout(WAIT, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"live");

    server.abort();
    let _ = timeout(WAIT, server).await;
    let mut buf = [0u8; 16];
    let result = timeout(WAIT, stream.read(&mut buf)).await.unwrap();
    assert!(
        result.is_err() || matches!(result, Ok(0)),
        "active stream must observe carrier loss"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !client.is_closed() && tokio::time::Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_closed());
    drop(stream);
    client.close();
}

#[tokio::test]
async fn mux_server_struct_is_usable() {
    let (mut peer, server_stream) = tokio::io::duplex(4096);
    let server = MuxServer::new(
        Arc::new(EchoConnector),
        MuxOptions {
            idle_timeout: None,
            keepalive_interval: None,
            ..MuxOptions::default()
        },
    );
    let handle = tokio::spawn(async move { server.serve(server_stream).await });
    peer.shutdown().await.unwrap();
    assert!(timeout(WAIT, handle).await.unwrap().unwrap().is_ok());
}

#[tokio::test]
async fn client_peer_end_closes_write_half_and_keeps_carrier_alive() {
    let options = MuxOptions {
        idle_timeout: None,
        keepalive_interval: None,
        ..MuxOptions::default()
    };
    let (client_stream, peer_stream) = tokio::io::duplex(16 * 1024);
    let client = MuxClient::new(client_stream, options);
    let mut stream = timeout(WAIT, client.open_stream(tcp_dest("peer-end.test", 80)))
        .await
        .unwrap()
        .unwrap();
    let id = stream.session_id();
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    let (new_meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(new_meta.session_id, id);
    assert_eq!(new_meta.status, SessionStatus::New);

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
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(WAIT, stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let error = stream.write_all(b"after-peer-end").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    drop(stream);
    // A new session on the same carrier still works after the peer End.
    let mut next = timeout(WAIT, client.open_stream(tcp_dest("next.test", 80)))
        .await
        .unwrap()
        .unwrap();
    // Dropping the ended stream emits its graceful End first.
    let (end_meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(end_meta.session_id, id);
    assert_eq!(end_meta.status, SessionStatus::End);
    let (meta, _) = timeout(WAIT, read_wire_frame(&mut peer_reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(meta.session_id, next.session_id());
    assert_eq!(meta.status, SessionStatus::New);
    let mut data = Vec::new();
    encode_frame(
        &FrameMetadata {
            session_id: meta.session_id,
            status: SessionStatus::Keep,
            option: FrameOption::DATA,
            target: None,
            global_id: None,
            endpoints: None,
        },
        Some(b"ok"),
        &mut data,
    )
    .unwrap();
    peer_writer.write_all(&data).await.unwrap();
    peer_writer.flush().await.unwrap();
    let mut reply = [0u8; 2];
    timeout(WAIT, next.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"ok");
    client.shutdown().await;
}
