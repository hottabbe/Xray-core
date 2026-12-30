//! Asynchronous XTLS Vision byte-stream wrapper.
//!
//! [`VisionStream`] layers the XTLS Vision protocol over any bidirectional
//! Tokio stream (a raw socket, outer TLS/REALITY, VLESS Encryption, ...). It
//! follows Go `VisionReader`/`VisionWriter` wire semantics while operating on
//! arbitrary asynchronous read/write chunks:
//!
//! * writes are chunked to at most [`BUFFER_SIZE`] bytes, filtered for TLS
//!   ClientHello/ServerHello, wrapped in Vision padding blocks
//!   (`Continue`/`End`/`Direct`) and write the user UUID in the first block;
//! * reads unpadding streaming chunks, feed decoded bytes to [`TlsFilter`],
//!   return payload bytes to the caller and switch to pass-through after a
//!   `Direct` block;
//! * once padding ends (`End`/`Direct`) bytes pass through the *same*
//!   underlying stream unchanged.
//!
//! Unlike Go's splice mode, this buffered implementation never unwraps outer
//! TLS/encryption layers: it is protocol-compatible on the Vision wire and
//! keeps every byte in the existing stream. Go's `UnwrapRawConn`/TCP splice,
//! `SuppressOuterCloseNotify` and uTLS buffer extraction are therefore not
//! reproduced (see `AGENTS/reports/m3-vless-vision-runtime.md`).

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_transport::{
    AsyncStream, HysteriaDatagram, HysteriaIdentity, StreamAddr, tls::TlsInfo,
};

use super::{
    BUFFER_SIZE, Flow, OsRandom, RandomSource, TestSeed, TlsFilter, TrafficState, VisionError,
    VisionWriter, finish_unpadding, xtls_unpadding,
};

/// Connection-level configuration for a [`VisionStream`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
    out_buf: Vec<u8>,
    out_offset: usize,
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
            out_buf: Vec::new(),
            out_offset: 0,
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
        for block in plan.raw_tail {
            self.out_buf.extend_from_slice(&block);
        }
    }

    fn encode_write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let buffers = [bytes.to_vec()];
        let is_uplink = self.is_client;
        let plan = self
            .writer
            .plan_write(&mut self.state, is_uplink, &buffers, &mut self.rng)
            .map_err(vision_io_error)?;
        self.append_plan(plan);
        Ok(())
    }

    fn drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_offset < self.out_buf.len() {
            let remaining = &self.out_buf[self.out_offset..];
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
        self.out_buf.clear();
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
            if this.out_offset < this.out_buf.len()
                && let Poll::Ready(Err(error)) = this.drain_out(cx)
            {
                this.out_buf.clear();
                this.out_offset = 0;
                this.write_closed = true;
                return Poll::Ready(Err(error));
            }

            if this.pending_offset < this.pending.len() {
                let available = &this.pending[this.pending_offset..];
                let count = available.len().min(dst.remaining());
                dst.put_slice(&available[..count]);
                this.pending_offset += count;
                if this.pending_offset == this.pending.len() {
                    this.pending.clear();
                    this.pending_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }

            let read_is_uplink = !this.is_client;
            if this.state.reader_direct_copy(read_is_uplink) {
                return Pin::new(&mut this.io).poll_read(cx, dst);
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
                // Partial TLS records no longer matter after direct switch.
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
        let count = src.len().min(BUFFER_SIZE);
        this.encode_write(&src[..count])?;
        if let Poll::Ready(Err(error)) = this.drain_out(cx) {
            this.out_buf.clear();
            this.out_offset = 0;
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
