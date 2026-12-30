use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    time::timeout,
};
use xrustcore_proxy::vless::{
    Uuid,
    vision::{
        DEFAULT_TEST_SEED, Flow, PaddingCommand, RandomSource, TestSeed, TrafficState, UnpadEvent,
        VisionError, VisionStream, VisionStreamConfig, VisionWriter, wrap_client,
        wrap_client_with_rng, wrap_server_with_rng, wrap_with_config, xtls_padding, xtls_unpadding,
    },
};

const WAIT: Duration = Duration::from_secs(10);
const UUID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn tls12_client() -> Vec<u8> {
    hex(include_str!("vectors/vision/tls12_client_go.hex"))
}

fn tls12_server_short() -> Vec<u8> {
    hex(include_str!("vectors/vision/tls12_server_go.hex"))
}

fn tls13_client() -> Vec<u8> {
    hex(include_str!("vectors/vision/tls13_client_go.hex"))
}

fn tls13_server_aes() -> Vec<u8> {
    hex(include_str!("vectors/vision/tls13_server_go_aes128.hex"))
}

fn tls_record(typ: u8, n: usize, seed: u8) -> Vec<u8> {
    let mut record = vec![typ, 3, 3, (n >> 8) as u8, n as u8];
    for i in 0..n {
        record.push(seed.wrapping_add((i % 251) as u8));
    }
    record
}

struct ScriptedRng {
    bytes: Vec<u8>,
    pos: usize,
    fail: bool,
}

impl ScriptedRng {
    fn repeating(byte: u8) -> Self {
        Self {
            bytes: vec![byte],
            pos: 0,
            fail: false,
        }
    }

    fn failing() -> Self {
        Self {
            bytes: Vec::new(),
            pos: 0,
            fail: true,
        }
    }
}

impl RandomSource for ScriptedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VisionError> {
        if self.fail || self.bytes.is_empty() {
            return Err(VisionError::RandomSource);
        }
        for slot in dest {
            *slot = self.bytes[self.pos % self.bytes.len()];
            self.pos += 1;
        }
        Ok(())
    }
}

struct Capture<S> {
    inner: S,
    written: Arc<Mutex<Vec<u8>>>,
}

impl<S> Capture<S> {
    fn new(inner: S, written: Arc<Mutex<Vec<u8>>>) -> Self {
        Self { inner, written }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Capture<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Capture<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = ready!(Pin::new(&mut this.inner).poll_write(cx, buf));
        if let Ok(written) = result {
            this.written
                .lock()
                .unwrap()
                .extend_from_slice(&buf[..written]);
        }
        Poll::Ready(result)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct Chunked<S> {
    inner: S,
    read_max: usize,
    write_max: usize,
}

impl<S> Chunked<S> {
    fn new(inner: S, read_max: usize, write_max: usize) -> Self {
        Self {
            inner,
            read_max,
            write_max,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Chunked<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let limit = buf.remaining().min(this.read_max).max(1);
        let mut scratch = vec![0u8; limit];
        let mut read_buf = ReadBuf::new(&mut scratch);
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read_buf))?;
        buf.put_slice(read_buf.filled());
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Chunked<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let limit = buf.len().min(this.write_max).max(1);
        Pin::new(&mut this.inner).poll_write(cx, &buf[..limit])
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct ErrorIo {
    kind: io::ErrorKind,
}

impl AsyncRead for ErrorIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::from(self.kind)))
    }
}

impl AsyncWrite for ErrorIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::from(self.kind)))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::from(self.kind)))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::from(self.kind)))
    }
}

fn pure_plan(
    state: &mut TrafficState,
    writer: &mut VisionWriter,
    rng: &mut ScriptedRng,
    chunk: &[u8],
) -> Vec<u8> {
    let plan = writer
        .plan_write(state, true, &[chunk.to_vec()], rng)
        .unwrap();
    let mut bytes = Vec::new();
    for block in plan.blocks.into_iter().chain(plan.raw_tail) {
        bytes.extend_from_slice(&block);
    }
    bytes
}

#[tokio::test]
async fn async_vision_writer_matches_pure_padding_wire_and_end_transition() {
    let (client_io, mut wire) = duplex(1 << 20);
    let mut client = wrap_client_with_rng(
        client_io,
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x01),
    );
    let chunks: Vec<Vec<u8>> = vec![
        b"hello".to_vec(),
        vec![0x11; 10],
        vec![0x22; 900],
        b"small".to_vec(),
        vec![0x33; 3],
        vec![0x44; 1],
        b"seven".to_vec(),
        b"eight".to_vec(),
    ];

    let mut state = TrafficState::new(UUID);
    let mut writer = VisionWriter::new(&state, TestSeed::DEFAULT);
    let mut rng = ScriptedRng::repeating(0x01);
    let mut expected = Vec::new();
    for chunk in &chunks {
        expected.extend_from_slice(&pure_plan(&mut state, &mut writer, &mut rng, chunk));
    }

    for chunk in &chunks {
        client.write_all(chunk).await.unwrap();
    }
    client.flush().await.unwrap();

    assert_eq!(&expected[..16], &UUID);
    assert!(!client.is_padding());
    assert!(!client.is_writer_direct());
    assert!(expected.ends_with(b"eight"));
    assert!(expected.len() > 16 + 5 + 5);

    let mut wire_bytes = vec![0; expected.len()];
    timeout(WAIT, wire.read_exact(&mut wire_bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire_bytes, expected);

    // The raw wire stream decodes to the original application bytes.
    let mut reader_state = TrafficState::new(UUID);
    let mut decoded = Vec::new();
    let mut events = Vec::new();
    for chunk in wire_bytes.chunks(7) {
        let out = xtls_unpadding(&mut reader_state, chunk, true);
        decoded.extend_from_slice(&out.content);
        events.extend(out.events);
    }
    let all: Vec<u8> = chunks.into_iter().flatten().collect();
    assert_eq!(decoded, all);
    assert!(events.contains(&UnpadEvent::Continue));
    assert!(events.contains(&UnpadEvent::End));
}

#[tokio::test]
async fn async_vision_roundtrip_fragmented_large_and_half_close() {
    timeout(WAIT, async {
        let (client_io, server_io) = duplex(2048);
        let mut client = wrap_client_with_rng(
            Chunked::new(client_io, 11, 23),
            UUID,
            TestSeed::DEFAULT,
            ScriptedRng::repeating(0x01),
        );
        let mut server = wrap_server_with_rng(
            Chunked::new(server_io, 17, 19),
            UUID,
            TestSeed::DEFAULT,
            ScriptedRng::repeating(0x02),
        );
        let request: Vec<u8> = (0..50_000u32)
            .map(|i| ((i.wrapping_mul(31)) % 251) as u8)
            .collect();
        let reply: Vec<u8> = (0..20_000u32)
            .map(|i| ((i.wrapping_mul(17)) % 241) as u8)
            .collect();
        let client_request = request.clone();
        let server_reply = reply.clone();
        let client_task = tokio::spawn(async move {
            client.write_all(&client_request).await.unwrap();
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = vec![0u8; server_reply.len()];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, server_reply);
        });
        let server_task = tokio::spawn(async move {
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, request);
            server.write_all(&reply).await.unwrap();
            server.flush().await.unwrap();
            server.shutdown().await.unwrap();
        });
        client_task.await.unwrap();
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn async_vision_direct_switch_with_tls13_vectors() {
    let (client_io, server_io) = duplex(1 << 20);
    let client_wire = Arc::new(Mutex::new(Vec::new()));
    let server_wire = Arc::new(Mutex::new(Vec::new()));
    let mut client = wrap_client_with_rng(
        Capture::new(client_io, Arc::clone(&client_wire)),
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x05),
    );
    let mut server = wrap_server_with_rng(
        Capture::new(server_io, Arc::clone(&server_wire)),
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x06),
    );

    let client_hello = tls13_client();
    client.write_all(&client_hello).await.unwrap();
    let mut got = vec![0; client_hello.len()];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, client_hello);
    assert!(client.state().is_tls);
    assert!(server.state().is_tls);
    assert!(!client.is_writer_direct());
    assert!(!server.is_reader_direct());

    let server_hello = tls13_server_aes();
    server.write_all(&server_hello).await.unwrap();
    let mut got = vec![0; server_hello.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, server_hello);
    assert!(client.state().enable_xtls);
    assert!(server.state().enable_xtls);
    assert!(client.is_padding());
    assert!(server.is_padding());

    let app = tls_record(0x17, 100, 0x33);
    client.write_all(&app).await.unwrap();
    let mut got = vec![0; app.len()];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, app);
    assert!(client.is_writer_direct());
    assert!(!client.is_padding());
    assert!(server.is_reader_direct());

    let client_tail = b"CLIENT-RAW-AFTER-DIRECT";
    client.write_all(client_tail).await.unwrap();
    let mut got = vec![0; client_tail.len()];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, client_tail);

    let server_app = tls_record(0x17, 50, 0x44);
    server.write_all(&server_app).await.unwrap();
    let mut got = vec![0; server_app.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, server_app);
    assert!(server.is_writer_direct());
    assert!(!server.is_padding());
    assert!(client.is_reader_direct());

    let server_tail = b"SERVER-RAW-AFTER-DIRECT";
    server.write_all(server_tail).await.unwrap();
    let mut got = vec![0; server_tail.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, server_tail);

    // Client captured wire: padded ClientHello (Continue), padded first
    // application record (Direct), then raw bytes.
    let captured_client = client_wire.lock().unwrap().clone();
    let mut state = TrafficState::new(UUID);
    let out = xtls_unpadding(&mut state, &captured_client, true);
    let mut expected = client_hello.clone();
    expected.extend_from_slice(&app);
    expected.extend_from_slice(client_tail);
    assert_eq!(out.content, expected);
    assert_eq!(
        out.events,
        vec![UnpadEvent::Continue, UnpadEvent::SwitchToDirect]
    );
    assert!(captured_client.ends_with(client_tail));

    let captured_server = server_wire.lock().unwrap().clone();
    let mut state = TrafficState::new(UUID);
    let out = xtls_unpadding(&mut state, &captured_server, false);
    let mut expected = server_hello;
    expected.extend_from_slice(&server_app);
    expected.extend_from_slice(server_tail);
    assert_eq!(out.content, expected);
    assert_eq!(
        out.events,
        vec![UnpadEvent::Continue, UnpadEvent::SwitchToDirect]
    );
    assert!(captured_server.ends_with(server_tail));
}

#[tokio::test]
async fn async_vision_tls12_end_keeps_same_stream_without_direct_switch() {
    let (client_io, server_io) = duplex(1 << 20);
    let client_wire = Arc::new(Mutex::new(Vec::new()));
    let server_wire = Arc::new(Mutex::new(Vec::new()));
    let mut client = wrap_client_with_rng(
        Capture::new(client_io, Arc::clone(&client_wire)),
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x07),
    );
    let mut server = wrap_server_with_rng(
        Capture::new(server_io, Arc::clone(&server_wire)),
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x08),
    );

    let client_hello = tls12_client();
    client.write_all(&client_hello).await.unwrap();
    let mut got = vec![0; client_hello.len()];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, client_hello);

    let server_hello = tls12_server_short();
    server.write_all(&server_hello).await.unwrap();
    let mut got = vec![0; server_hello.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, server_hello);
    assert!(client.state().is_tls12_or_above);
    assert!(server.state().is_tls12_or_above);
    assert!(!client.state().enable_xtls);
    assert!(!server.state().enable_xtls);

    let app = tls_record(0x17, 4000, 0x21);
    client.write_all(&app).await.unwrap();
    assert!(!client.is_padding());
    assert!(!client.is_writer_direct());
    let mut got = vec![0; app.len()];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, app);
    assert!(!server.is_reader_direct());

    let tail = b"TLS12-RAW-TAIL";
    client.write_all(tail).await.unwrap();
    let mut got = vec![0; tail.len()];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, tail);

    let captured = client_wire.lock().unwrap().clone();
    assert!(captured.ends_with(tail));
    let mut state = TrafficState::new(UUID);
    let out = xtls_unpadding(&mut state, &captured, true);
    let mut expected = client_hello;
    expected.extend_from_slice(&app);
    expected.extend_from_slice(tail);
    assert_eq!(out.content, expected);
    assert_eq!(out.events, vec![UnpadEvent::Continue, UnpadEvent::End]);
}

#[tokio::test]
async fn async_vision_eof_short_initial_and_truncated_blocks() {
    // Empty EOF.
    let (reader_io, peer) = duplex(64);
    let mut reader = wrap_server_with_rng(
        reader_io,
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x01),
    );
    drop(peer);
    let mut out = Vec::new();
    timeout(WAIT, reader.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.is_empty());

    // Short initial prefix (< 16 UUID bytes) is flushed raw at EOF.
    let (reader_io, mut peer) = duplex(64);
    let mut reader = wrap_server_with_rng(
        reader_io,
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x01),
    );
    peer.write_all(&UUID[..5]).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut out = Vec::new();
    timeout(WAIT, reader.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out, UUID[..5]);

    // Content before a truncated block is still delivered; EOF is clean.
    let (reader_io, mut peer) = duplex(1024);
    let mut reader = wrap_server_with_rng(
        reader_io,
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x01),
    );
    let mut header = UUID.to_vec();
    header.extend_from_slice(&[PaddingCommand::Continue.as_u8(), 0, 100, 0, 0]);
    header.extend_from_slice(b"0123456789");
    peer.write_all(&header).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut out = Vec::new();
    timeout(WAIT, reader.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out, b"0123456789");
}

#[tokio::test]
async fn async_vision_io_errors_and_rng_failure_are_reported_without_panic() {
    let mut reader = wrap_server_with_rng(
        ErrorIo {
            kind: io::ErrorKind::ConnectionReset,
        },
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x01),
    );
    let mut buf = [0u8; 8];
    let error = reader.read(&mut buf).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);

    let mut writer = wrap_client_with_rng(
        ErrorIo {
            kind: io::ErrorKind::BrokenPipe,
        },
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x01),
    );
    let error = writer.write(b"hello").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);

    let (client_io, mut peer) = duplex(64);
    let mut failing =
        wrap_client_with_rng(client_io, UUID, TestSeed::DEFAULT, ScriptedRng::failing());
    let error = failing.write_all(b"x").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(failing.is_padding());
    assert_eq!(failing.pending_write_len(), 0);
    drop(failing);
    let mut out = Vec::new();
    timeout(WAIT, peer.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.is_empty());
}

#[tokio::test]
async fn async_vision_testseed_empty_padding_and_config_validation() {
    let seed = TestSeed::new([10, 4, 20, 5]);
    let (client_io, mut peer) = duplex(1 << 20);
    let mut client = wrap_client_with_rng(client_io, UUID, seed, ScriptedRng::repeating(0x01));
    client.write_empty_padding().await.unwrap();

    let mut state = TrafficState::new(UUID);
    let mut writer = VisionWriter::new(&state, seed);
    let mut rng = ScriptedRng::repeating(0x01);
    let plan = writer
        .plan_empty_padding(&mut state, true, &mut rng)
        .unwrap();
    let expected: Vec<u8> = plan.blocks.into_iter().flatten().collect();
    let mut wire = vec![0; expected.len()];
    timeout(WAIT, peer.read_exact(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire, expected);
    let mut reader_state = TrafficState::new(UUID);
    let decoded = xtls_unpadding(&mut reader_state, &wire, true);
    assert!(decoded.content.is_empty());
    assert_eq!(decoded.events, vec![UnpadEvent::Continue]);

    let block2 = pure_plan(&mut state, &mut writer, &mut rng, b"abc");
    client.write_all(b"abc").await.unwrap();
    client.flush().await.unwrap();
    let mut wire2 = vec![0; block2.len()];
    timeout(WAIT, peer.read_exact(&mut wire2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire2, block2);
    assert_eq!(wire2[0], PaddingCommand::Continue.as_u8());

    let (plain_io, _) = duplex(64);
    let error = wrap_with_config(
        plain_io,
        VisionStreamConfig::client(Flow::None, UUID, TestSeed::DEFAULT),
    )
    .err()
    .unwrap();
    assert!(matches!(error, VisionError::FlowNotVision));
    let (vision_io, _) = duplex(64);
    let stream: VisionStream<DuplexStream> = wrap_with_config(
        vision_io,
        VisionStreamConfig::server(Flow::Vision, UUID, seed),
    )
    .unwrap();
    assert!(!stream.is_client());
}

#[tokio::test]
async fn async_vision_read_cancellation_keeps_stream_state() {
    let (server_io, mut client_io) = duplex(1024);
    let mut server = wrap_server_with_rng(
        server_io,
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x01),
    );
    let mut buf = [0u8; 4];
    assert!(
        timeout(Duration::from_millis(30), server.read(&mut buf))
            .await
            .is_err()
    );

    let mut slot = Some(UUID);
    let mut rng = ScriptedRng::repeating(0x02);
    let block = xtls_padding(
        b"late",
        PaddingCommand::Continue,
        Some(&mut slot),
        false,
        &TestSeed::DEFAULT,
        &mut rng,
    )
    .unwrap();
    client_io.write_all(&block).await.unwrap();
    client_io.shutdown().await.unwrap();
    timeout(WAIT, server.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"late");
}

#[tokio::test]
async fn async_vision_plain_wrap_helpers_match_config_path() {
    let (client_io, server_io) = duplex(1 << 20);
    let mut client = wrap_client(client_io, UUID, TestSeed::DEFAULT);
    let mut server = wrap_server_with_rng(
        server_io,
        UUID,
        TestSeed::DEFAULT,
        ScriptedRng::repeating(0x03),
    );
    let uuid = Uuid::from_bytes(UUID);
    assert_eq!(uuid.as_bytes(), &UUID);
    assert_eq!(DEFAULT_TEST_SEED, TestSeed::DEFAULT.values());

    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let mut got = [0u8; 4];
    timeout(WAIT, server.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"ping");
    server.write_all(b"pong").await.unwrap();
    server.flush().await.unwrap();
    timeout(WAIT, client.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"pong");
}
