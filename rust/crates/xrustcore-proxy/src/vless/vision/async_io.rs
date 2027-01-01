//! Asynchronous XTLS Vision byte-stream wrapper.
//!
//! [`VisionStream`] layers the XTLS Vision protocol over any bidirectional
//! Tokio stream (a raw socket, outer TLS/REALITY, VLESS Encryption, ...). It
//! follows Go `VisionReader`/`VisionWriter` wire semantics while operating on
//! arbitrary asynchronous read/write chunks:
//!
//! * framed writes are chunked to at most [`BUFFER_SIZE`] bytes, filtered for TLS
//!   ClientHello/ServerHello, wrapped in Vision padding blocks
//!   (`Continue`/`End`/`Direct`) and write the user UUID in the first block;
//! * reads unpadding streaming chunks, feed decoded bytes to [`TlsFilter`],
//!   return payload bytes to the caller and switch to pass-through after a
//!   `Direct` block;
//! * `End` preserves the carrier. `Direct` hands each direction independently
//!   to the nearest participating record layer, retaining the surrounding
//!   accounting, cancellation and timeout adapters.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_transport::{
    AsyncStream, HysteriaDatagram, HysteriaIdentity, StreamAddr,
    tls::{TlsInfo, direct},
};

use super::{
    BUFFER_SIZE, Flow, OsRandom, RandomSource, TestSeed, TlsFilter, TrafficState, VisionError,
    VisionWriter, finish_unpadding, xtls_unpadding,
};

/// Connection-level configuration for a [`VisionStream`].
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VisionStreamConfig {
    /// Flow setting. Must be [`Flow::Vision`] or [`Flow::VisionUdp443`].
    pub flow: Flow,
    /// Padding parameters (`testseed`).
    pub testseed: TestSeed,
    /// 16-byte UUID written in the first padding block of this endpoint.
    pub uuid: [u8; 16],
    /// True for the VLESS client endpoint, false for the server endpoint.
    pub is_client: bool,
}

impl std::fmt::Debug for VisionStreamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisionStreamConfig")
            .field("flow", &self.flow)
            .field("testseed", &self.testseed)
            .field("uuid", &"<redacted>")
            .field("is_client", &self.is_client)
            .finish()
    }
}

impl VisionStreamConfig {
    /// Client-side Vision stream config.
    pub const fn client(flow: Flow, uuid: [u8; 16], testseed: TestSeed) -> Self {
        Self {
            flow,
            testseed,
            uuid,
            is_client: true,
        }
    }

    /// Server-side Vision stream config.
    pub const fn server(flow: Flow, uuid: [u8; 16], testseed: TestSeed) -> Self {
        Self {
            flow,
            testseed,
            uuid,
            is_client: false,
        }
    }
}

/// Alias for the default OS-random Vision stream.
pub type AsyncVisionStream<S> = VisionStream<S, OsRandom>;

/// Bidirectional asynchronous XTLS Vision stream.
///
/// Both directions share one [`TrafficState`], exactly like Go's
/// `VisionReader`/`VisionWriter` pair: detecting the inner TLS ServerHello in
/// the reader enables `Direct` padding on the local writer, and vice versa.
pub struct VisionStream<S, R = OsRandom> {
    io: S,
    state: TrafficState,
    writer: VisionWriter,
    rng: R,
    is_client: bool,
    read_filter: TlsFilter,
    read_buf: Vec<u8>,
    pending: Vec<u8>,
    pending_offset: usize,
    read_eof: bool,
    switch_read: bool,
    out_buf: Vec<u8>,
    out_offset: usize,
    // Offset immediately *after* the protected Direct block. The same
    // write may also contain a partial inner record destined for raw I/O.
    switch_at: Option<usize>,
    carrier: bool,
    write_closed: bool,
}

impl<S, R> VisionStream<S, R>
where
    R: RandomSource,
{
    /// Creates a stream with an explicit random source.
    pub fn with_rng(io: S, uuid: [u8; 16], testseed: TestSeed, is_client: bool, rng: R) -> Self {
        let state = TrafficState::new(uuid);
        let writer = VisionWriter::new(&state, testseed);
        Self {
            io,
            state,
            writer,
            rng,
            is_client,
            read_filter: TlsFilter::new(),
            read_buf: vec![0; BUFFER_SIZE],
            pending: Vec::new(),
            pending_offset: 0,
            read_eof: false,
            switch_read: false,
            out_buf: Vec::new(),
            out_offset: 0,
            switch_at: None,
            carrier: false,
            write_closed: false,
        }
    }

    /// Creates a stream from a [`VisionStreamConfig`] and explicit RNG.
    pub fn from_config(io: S, config: VisionStreamConfig, rng: R) -> Result<Self, VisionError> {
        if !config.flow.is_vision() {
            return Err(VisionError::FlowNotVision);
        }
        Ok(Self::with_rng(
            io,
            config.uuid,
            config.testseed,
            config.is_client,
            rng,
        ))
    }

    /// Returns a reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }

    /// Mux, XUDP and reverse frames never take over the transport.
    pub(crate) fn buffered_carrier(mut self) -> Self {
        self.carrier = true;
        self
    }

    /// Queue the request header immediately before the initial empty block.
    pub(crate) fn buffer_request_header(&mut self, header: &[u8]) {
        self.out_buf.extend_from_slice(header);
    }

    /// Consumes the wrapper and returns the underlying stream.
    ///
    /// Any unread decoded bytes or queued Vision output are discarded; call at
    /// a clean boundary after flushing/draining.
    pub fn into_inner(self) -> S {
        self.io
    }

    /// Returns the shared Vision traffic state.
    pub const fn state(&self) -> &TrafficState {
        &self.state
    }

    /// Reports whether this is the client endpoint.
    pub const fn is_client(&self) -> bool {
        self.is_client
    }

    /// Reports whether Vision padding is active for the local writer.
    pub fn is_padding(&self) -> bool {
        if self.is_client {
            self.state.outbound.is_padding
        } else {
            self.state.inbound.is_padding
        }
    }

    /// Reports whether the local reader has switched to direct pass-through.
    pub fn is_reader_direct(&self) -> bool {
        self.state.reader_direct_copy(!self.is_client)
    }

    /// Reports whether the local writer has switched to direct pass-through.
    pub fn is_writer_direct(&self) -> bool {
        self.writer.direct_active()
    }

    /// Number of decoded bytes waiting to be returned by [`AsyncRead`].
    pub fn pending_read_len(&self) -> usize {
        self.pending.len().saturating_sub(self.pending_offset)
    }

    /// Number of encoded bytes waiting to be written to the underlying stream.
    pub fn pending_write_len(&self) -> usize {
        self.out_buf.len().saturating_sub(self.out_offset)
    }

    /// The switch request itself can be pending even with both byte queues
    /// empty. Stay on ordinary I/O until *both* handoffs have completed.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn direct_drained(&self) -> bool {
        !self.carrier
            && self.is_reader_direct()
            && self.is_writer_direct()
            && !self.switch_read
            && self.switch_at.is_none()
            && self.pending_read_len() == 0
            && self.pending_write_len() == 0
            && !self.read_eof
            && !self.write_closed
    }
}

impl<S> VisionStream<S, OsRandom> {
    /// Creates a stream using the OS random source.
    pub fn new(io: S, uuid: [u8; 16], testseed: TestSeed, is_client: bool) -> Self {
        Self::with_rng(io, uuid, testseed, is_client, OsRandom)
    }
}

impl<S, R> VisionStream<S, R>
where
    S: AsyncWrite + Unpin,
    R: RandomSource + Unpin,
{
    fn append_plan(&mut self, plan: super::WriterPlan) {
        for block in plan.blocks {
            self.out_buf.extend_from_slice(&block);
        }
        if plan.direct_copy && !plan.switch_before_blocks {
            self.switch_at = Some(self.out_buf.len());
        }
        for block in plan.raw_tail {
            self.out_buf.extend_from_slice(&block);
        }
    }

    fn encode_write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let is_uplink = self.is_client;
        // After End there are no more blocks to plan. Keep the bounded queue
        // and the protected carrier, including the last TLS filter packet.
        if !self.is_padding() && !self.state.writer_direct_copy(is_uplink) {
            if self.state.number_of_packet_to_filter > 0 {
                super::xtls_filter_tls(&mut self.state, &[bytes]);
            }
            self.out_buf.extend_from_slice(bytes);
            return Ok(());
        }
        let plan = self
            .writer
            .plan_write_owned(
                &mut self.state,
                is_uplink,
                vec![bytes.to_vec()],
                &mut self.rng,
            )
            .map_err(vision_io_error)?;
        self.append_plan(plan);
        Ok(())
    }

    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.switch_at == Some(self.out_offset) {
                if !self.carrier {
                    ready!(direct::poll_flush(&mut self.io, cx))?;
                }
                // With no raw_tail the pure planner leaves the switch for
                // the next call. The async fast path skips that call.
                super::writer::take_writer_switch(&mut self.state, self.is_client);
                self.switch_at = None;
            }
            if self.out_offset == self.out_buf.len() {
                break;
            }
            let end = self.switch_at.unwrap_or(self.out_buf.len());
            let remaining = &self.out_buf[self.out_offset..end];
            match Pin::new(&mut self.io).poll_write(cx, remaining) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(written)) => {
                    self.out_offset = self
                        .out_offset
                        .saturating_add(written)
                        .min(self.out_buf.len());
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out_offset = 0;
        if self.writer.direct_active() && !self.out_buf.is_empty() {
            // Both the protected block and any raw tail have drained.
            self.out_buf = Vec::new();
        } else {
            self.out_buf.clear();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_out(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
}

impl<S, R> VisionStream<S, R>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: RandomSource + Unpin,
{
    /// Writes a long empty `Continue` padding block (Go's `mb == [nil]`
    /// marker used to camouflage the VLESS header before the first payload)
    /// and flushes it.
    ///
    /// Does nothing when padding has already ended.
    pub async fn write_empty_padding(&mut self) -> io::Result<()> {
        if self.write_closed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        if !self.is_padding() {
            return std::future::poll_fn(|cx| self.poll_flush_inner(cx)).await;
        }
        let is_uplink = self.is_client;
        let plan = self
            .writer
            .plan_empty_padding(&mut self.state, is_uplink, &mut self.rng)
            .map_err(vision_io_error)?;
        self.append_plan(plan);
        std::future::poll_fn(|cx| self.poll_flush_inner(cx)).await
    }

    fn finish_read_eof(&mut self) {
        let read_is_uplink = !self.is_client;
        if !self.state.reader_direct_copy(read_is_uplink) {
            match finish_unpadding(&mut self.state, read_is_uplink) {
                Ok(output) => {
                    if !output.content.is_empty() {
                        self.pending = output.content;
                        self.pending_offset = 0;
                    }
                }
                Err(_) => {
                    // Matching Go, a peer that closes while padding is still
                    // active (no termination block) produces EOF rather than a
                    // protocol error. Any content already emitted was returned
                    // incrementally.
                }
            }
            self.read_filter.finish(&mut self.state);
        }
        self.read_eof = true;
    }
}

impl<S, R> AsyncRead for VisionStream<S, R>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: RandomSource + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            // Opportunistically drain queued writes so a caller that writes
            // once and then only polls reads still makes progress on a
            // flow-controlled underlying stream.
            if (this.out_offset < this.out_buf.len() || this.switch_at.is_some())
                && let Poll::Ready(Err(error)) = this.drain_out(cx)
            {
                this.out_buf.clear();
                this.out_offset = 0;
                this.switch_at = None;
                this.write_closed = true;
                return Poll::Ready(Err(error));
            }

            if this.pending_offset < this.pending.len() {
                let available = &this.pending[this.pending_offset..];
                let count = available.len().min(dst.remaining());
                dst.put_slice(&available[..count]);
                this.pending_offset += count;
                if this.pending_offset == this.pending.len() {
                    // The decoder returns a new allocation for each chunk.
                    this.pending = Vec::new();
                    this.pending_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }

            let read_is_uplink = !this.is_client;
            if this.state.reader_direct_copy(read_is_uplink) {
                if this.switch_read {
                    ready!(direct::poll_read(&mut this.io, cx, dst))?;
                    this.switch_read = false;
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.io).poll_read(cx, dst);
            }

            let within_padding = if read_is_uplink {
                this.state.inbound.within_padding_buffers
            } else {
                this.state.outbound.within_padding_buffers
            };
            if !within_padding && this.state.number_of_packet_to_filter <= 0 {
                // End (not Direct): read through the same carrier. Wait for
                // filtering to finish so a small caller buffer cannot change
                // the TLS filter's packet boundaries.
                if !this.read_buf.is_empty() {
                    this.read_buf = Vec::new();
                    this.read_filter = TlsFilter::new();
                }
                let count = dst
                    .remaining()
                    .min(if this.carrier { BUFFER_SIZE } else { 16 * 1024 });
                let mut buf = ReadBuf::new(dst.initialize_unfilled_to(count));
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut buf))?;
                let read = buf.filled().len();
                if read == 0 {
                    this.finish_read_eof();
                }
                dst.advance(read);
                return Poll::Ready(Ok(()));
            }

            let read = {
                let mut read_buf = ReadBuf::new(&mut this.read_buf);
                match Pin::new(&mut this.io).poll_read(cx, &mut read_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => read_buf.filled().len(),
                }
            };
            if read == 0 {
                this.finish_read_eof();
                continue;
            }

            let output = xtls_unpadding(&mut this.state, &this.read_buf[..read], read_is_uplink);
            if !output.content.is_empty() {
                if this.state.number_of_packet_to_filter > 0 {
                    this.read_filter.feed(&mut this.state, &output.content);
                }
                this.pending = output.content;
                this.pending_offset = 0;
            }
            if this.state.reader_direct_copy(read_is_uplink) {
                this.switch_read = !this.carrier;
                // Partial TLS records no longer matter after direct switch.
                this.read_buf = Vec::new();
                this.read_filter = TlsFilter::new();
            }
        }
    }
}

impl<S, R> AsyncWrite for VisionStream<S, R>
where
    S: AsyncWrite + Unpin,
    R: RandomSource + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        ready!(this.drain_out(cx))?;
        if this.writer.direct_active() {
            return Pin::new(&mut this.io).poll_write(cx, src);
        }
        // After End and the final filter packet this is an unframed byte
        // stream. Let a full TLS plaintext record through per poll without
        // changing padded block boundaries or waiting for more input.
        let limit = if !this.carrier
            && !this.is_padding()
            && !this.state.writer_direct_copy(this.is_client)
            && this.state.number_of_packet_to_filter <= 0
        {
            16 * 1024
        } else {
            BUFFER_SIZE
        };
        let count = src.len().min(limit);
        this.encode_write(&src[..count])?;
        if let Poll::Ready(Err(error)) = this.drain_out(cx) {
            this.out_buf.clear();
            this.out_offset = 0;
            this.switch_at = None;
            this.write_closed = true;
            return Poll::Ready(Err(error));
        }
        // The input bytes were accepted into the bounded output buffer; the
        // remaining bytes drain on the next write/flush/read/shutdown poll.
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_closed = true;
        ready!(this.drain_out(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

impl<S, R> AsyncStream for VisionStream<S, R>
where
    S: AsyncStream,
    R: RandomSource + Send + Unpin,
{
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.io.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.io.local_addr()
    }

    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        self.io.hysteria_datagram()
    }

    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        self.io.hysteria_identity()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.io.tls_info()
    }
}

fn vision_io_error(error: VisionError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Wraps a client-side stream with XTLS Vision using the OS random source.
pub fn wrap_client<S>(io: S, uuid: [u8; 16], testseed: TestSeed) -> VisionStream<S, OsRandom> {
    VisionStream::with_rng(io, uuid, testseed, true, OsRandom)
}

/// Wraps a server-side stream with XTLS Vision using the OS random source.
pub fn wrap_server<S>(io: S, uuid: [u8; 16], testseed: TestSeed) -> VisionStream<S, OsRandom> {
    VisionStream::with_rng(io, uuid, testseed, false, OsRandom)
}

/// Wraps a client-side stream with XTLS Vision and a custom random source.
pub fn wrap_client_with_rng<S, R>(
    io: S,
    uuid: [u8; 16],
    testseed: TestSeed,
    rng: R,
) -> VisionStream<S, R>
where
    R: RandomSource,
{
    VisionStream::with_rng(io, uuid, testseed, true, rng)
}

/// Wraps a server-side stream with XTLS Vision and a custom random source.
pub fn wrap_server_with_rng<S, R>(
    io: S,
    uuid: [u8; 16],
    testseed: TestSeed,
    rng: R,
) -> VisionStream<S, R>
where
    R: RandomSource,
{
    VisionStream::with_rng(io, uuid, testseed, false, rng)
}

/// Wraps a stream according to [`VisionStreamConfig`] and a custom RNG.
pub fn wrap_with_rng<S, R>(
    io: S,
    config: VisionStreamConfig,
    rng: R,
) -> Result<VisionStream<S, R>, VisionError>
where
    R: RandomSource,
{
    VisionStream::from_config(io, config, rng)
}

/// Wraps a stream according to [`VisionStreamConfig`] using the OS random
/// source.
pub fn wrap_with_config<S>(
    io: S,
    config: VisionStreamConfig,
) -> Result<VisionStream<S, OsRandom>, VisionError> {
    VisionStream::from_config(io, config, OsRandom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[derive(Default)]
    struct ShortWrites {
        protected: Vec<u8>,
        blocked: bool,
        raw: Option<Vec<u8>>,
    }

    impl AsyncWrite for ShortWrites {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            src: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let n = 3.min(src.len());
            this.raw
                .as_mut()
                .unwrap_or(&mut this.protected)
                .extend_from_slice(&src[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if direct::Handoff::Write.take() {
                assert!(self.raw.is_none());
                if !self.blocked {
                    self.blocked = true;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.raw = Some(Vec::new());
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    #[tokio::test]
    async fn end_retains_buffered_short_writes_and_last_filter_packet() {
        for client in [false, true] {
            let (inner, mut wire) = duplex(32);
            let id = [1; 16];
            let mut io = VisionStream::new(inner, id, TestSeed::new([0, 1, 0, 1]), client);
            io.state.number_of_packet_to_filter = 2;
            io.write_all(b"one").await.unwrap();
            assert!(!io.is_padding());
            assert_eq!(io.state.number_of_packet_to_filter, 1);
            let mut data = vec![42; BUFFER_SIZE + 1];
            data[..6].copy_from_slice(&[22, 3, 1, 0, 1, 1]);
            assert_eq!(io.write(&data).await.unwrap(), BUFFER_SIZE);
            assert!(io.pending_write_len() > 0);
            assert!(io.state.is_tls);
            assert!(!io.is_writer_direct());
            let mut received = Vec::new();
            let ((), read) = tokio::join!(
                async {
                    io.write_all(&data[BUFFER_SIZE..]).await.unwrap();
                    io.shutdown().await.unwrap();
                },
                wire.read_to_end(&mut received)
            );
            read.unwrap();
            let output = xtls_unpadding(&mut TrafficState::new(id), &received, client);
            assert_eq!(output.events, [super::super::UnpadEvent::End]);
            assert_eq!(output.content, [b"one".as_slice(), &data].concat());
        }
    }

    #[tokio::test]
    async fn only_unframed_end_can_accept_full_tls_records() {
        for carrier in [false, true] {
            let (inner, mut wire) = duplex(4 * BUFFER_SIZE);
            let id = [1; 16];
            let mut io = VisionStream::new(inner, id, TestSeed::new([0, 1, 0, 1]), true);
            io.carrier = carrier;
            io.state.number_of_packet_to_filter = 1;
            io.write_all(b"end").await.unwrap();
            assert!(!io.is_padding());
            let data = vec![42; 2 * BUFFER_SIZE + 1];
            let n = io.write(&data).await.unwrap();
            assert_eq!(
                n,
                if carrier {
                    BUFFER_SIZE
                } else {
                    2 * BUFFER_SIZE
                }
            );
            io.shutdown().await.unwrap();
            let mut received = Vec::new();
            wire.read_to_end(&mut received).await.unwrap();
            let output = xtls_unpadding(&mut TrafficState::new(id), &received, true);
            assert_eq!(output.content, [b"end".as_slice(), &data[..n]].concat());
        }
    }

    #[tokio::test]
    async fn end_drains_tail_before_reading_into_prefilled_buffer_and_latches_eof() {
        for client in [false, true] {
            let (inner, mut wire) = duplex(128);
            let id = [1; 16];
            let mut io = VisionStream::new(inner, id, TestSeed::DEFAULT, client);
            io.state.number_of_packet_to_filter = 2;
            wire.write_all(&id).await.unwrap();
            wire.write_all(&[1, 0, 1, 0, 1, 42, 0, 43]).await.unwrap();
            assert_eq!(io.read_u8().await.unwrap(), 42);
            assert_eq!(io.pending_read_len(), 1);
            assert_eq!(io.read_u8().await.unwrap(), 43);
            assert_eq!(io.state.number_of_packet_to_filter, 1);
            let packet = [22, 3, 1, 0, 1, 1];
            wire.write_all(&packet).await.unwrap();
            for byte in packet {
                assert_eq!(io.read_u8().await.unwrap(), byte);
            }
            assert!(io.state.is_tls);
            assert!(!io.is_reader_direct());
            wire.write_all(b"tail").await.unwrap();
            wire.shutdown().await.unwrap();
            let mut storage = [0; 8];
            let mut dst = ReadBuf::new(&mut storage);
            dst.put_slice(b"ok");
            for _ in 0..2 {
                std::future::poll_fn(|cx| Pin::new(&mut io).poll_read(cx, &mut dst))
                    .await
                    .unwrap();
                assert_eq!(dst.filled(), b"oktail");
            }
            assert!(io.read_eof);
        }
    }

    #[tokio::test]
    async fn direct_flush_backpressure_keeps_partial_record_on_the_raw_side() {
        let id = [1; 16];
        let mut io = wrap_client(ShortWrites::default(), id, TestSeed::DEFAULT);
        io.state.is_tls = true;
        io.state.enable_xtls = true;
        let record = [23, 3, 3, 0, 3, 11, 12, 13];
        let first = [&record[..], &record[..2]].concat();
        io.write_all(&first).await.unwrap();
        assert!(io.get_ref().blocked);
        assert_eq!(io.pending_write_len(), 2);
        assert!(io.get_ref().raw.is_none());
        io.write_all(&record[2..]).await.unwrap();
        io.shutdown().await.unwrap();
        let wire = io.into_inner();
        let decoded = xtls_unpadding(&mut TrafficState::new(id), &wire.protected, true);
        assert!(decoded.switched_to_direct());
        assert_eq!(decoded.content, record);
        assert_eq!(wire.raw.unwrap(), record);
    }
}
