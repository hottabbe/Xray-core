//! Asynchronous VMess encrypted body stream wrapper.
//!
//! [`VmessStream`] splits an already connected stream into a decrypting read
//! half and an encrypting write half. All chunk framing/state machines live in
//! [`super::body`]; the async halves only drive incremental reads, bounded
//! buffering and half-close semantics.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf, split};

use super::body::{DecodedChunkSize, VmessBodyKeys, VmessBodyReader, VmessBodyWriter};
use super::{RequestOption, SecurityType, VmessError};

const READ_SCRATCH_LEN: usize = 4096;

fn invalid_data(error: VmessError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

enum ReadStage {
    Size,
    Payload { padding_len: usize },
}

/// Async read half of a [`VmessStream`].
pub struct VmessReadHalf<R> {
    inner: R,
    decoder: VmessBodyReader,
    stage: ReadStage,
    wire: Vec<u8>,
    target: usize,
    plain: Vec<u8>,
    plain_pos: usize,
    done: bool,
    failed: bool,
}

impl<R> VmessReadHalf<R> {
    /// Wraps `inner` with an initialized chunk decoder.
    pub fn new(inner: R, decoder: VmessBodyReader) -> Self {
        let target = decoder.size_len();
        Self {
            inner,
            decoder,
            stage: ReadStage::Size,
            wire: Vec::with_capacity(target),
            target,
            plain: Vec::new(),
            plain_pos: 0,
            done: false,
            failed: false,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for VmessReadHalf<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess body read previously failed",
            )));
        }
        let result = this.poll_chunk(cx, buf);
        // A payload inspector can stop reading on error and hand the stream
        // to the relay. The decoder must not resume with advanced counters.
        if matches!(result, Poll::Ready(Err(_))) {
            this.failed = true;
        }
        result
    }
}

impl<R: AsyncRead + Unpin> VmessReadHalf<R> {
    fn poll_chunk(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self;
        loop {
            if this.plain_pos < this.plain.len() {
                let available = this.plain.len() - this.plain_pos;
                let count = available.min(buf.remaining());
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + count]);
                this.plain_pos += count;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Poll::Ready(Ok(()));
            }
            if this.wire.len() < this.target {
                let needed = this.target - this.wire.len();
                let mut scratch = [0u8; READ_SCRATCH_LEN];
                let limit = needed.min(scratch.len());
                let mut read_buf = ReadBuf::new(&mut scratch[..limit]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        let count = read_buf.filled().len();
                        if count == 0 {
                            if matches!(this.stage, ReadStage::Size) && this.wire.is_empty() {
                                // Clean TCP FIN at a chunk boundary (for example a
                                // Go peer using NoTerminationSignal).
                                this.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VMess body stream",
                            )));
                        }
                        this.wire.extend_from_slice(&scratch[..count]);
                    }
                }
                continue;
            }
            match this.stage {
                ReadStage::Size => {
                    let info: DecodedChunkSize = match this.decoder.decode_size(&this.wire) {
                        Ok(info) => info,
                        Err(error) => return Poll::Ready(Err(invalid_data(error))),
                    };
                    this.wire.clear();
                    if info.is_final {
                        this.done = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.target = info.wire_payload_len;
                    this.stage = ReadStage::Payload {
                        padding_len: info.padding_len,
                    };
                    if this.wire.capacity() < this.target {
                        let additional = this.target.saturating_sub(this.wire.len());
                        this.wire.reserve(additional);
                    }
                }
                ReadStage::Payload { padding_len } => {
                    let ciphertext_len = this.target.saturating_sub(padding_len);
                    let Some(ciphertext) = this.wire.get(..ciphertext_len) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid VMess chunk payload length",
                        )));
                    };
                    let plain = match this.decoder.open_payload(ciphertext) {
                        Ok(plain) => plain,
                        Err(error) => return Poll::Ready(Err(invalid_data(error))),
                    };
                    this.wire.clear();
                    this.stage = ReadStage::Size;
                    this.target = this.decoder.size_len();
                    if plain.is_empty() {
                        continue;
                    }
                    this.plain = plain;
                    this.plain_pos = 0;
                }
            }
        }
    }
}

/// Async write half of a [`VmessStream`].
pub struct VmessWriteHalf<W> {
    inner: W,
    writer: VmessBodyWriter,
    pending: Vec<u8>,
    pending_pos: usize,
    pending_plain: usize,
    send_final_chunk: bool,
    finished: bool,
}

impl<W> VmessWriteHalf<W> {
    /// Wraps `inner` with an initialized chunk writer and configures whether
    /// graceful shutdown emits the terminating empty chunk.
    pub fn new(inner: W, writer: VmessBodyWriter, send_final_chunk: bool) -> Self {
        Self {
            inner,
            writer,
            pending: Vec::new(),
            pending_pos: 0,
            pending_plain: 0,
            send_final_chunk,
            finished: false,
        }
    }

    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess transport write returned zero",
                    )));
                }
                Poll::Ready(Ok(written)) => self.pending_pos += written,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for VmessWriteHalf<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write after VMess shutdown",
            )));
        }
        if !this.pending.is_empty() || this.pending_pos > 0 {
            match this.drain_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            if this.pending_plain > 0 {
                // The previous poll_write returned Pending after encoding
                // this chunk; report the retried buffer as accepted now that
                // the whole chunk reached the transport.
                let count = std::mem::take(&mut this.pending_plain);
                return Poll::Ready(Ok(count));
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_payload = this.writer.max_payload_len();
        let count = buf.len().min(max_payload);
        if let Err(error) = this.writer.write_chunk(&buf[..count], &mut this.pending) {
            return Poll::Ready(Err(invalid_data(error)));
        }
        this.pending_plain = count;
        match this.drain_pending(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                this.pending_plain = 0;
                Poll::Ready(Ok(count))
            }
            // Do not report the chunk as accepted while wire bytes are still
            // buffered here. Callers (e.g. bidirectional relays) only flush at
            // EOF, so returning Ready(Ok) here would strand the tail until
            // another write happens to arrive.
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drain_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        this.pending_plain = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending.is_empty() || this.pending_pos > 0 {
            match this.drain_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        this.pending_plain = 0;
        if !this.finished {
            if this.send_final_chunk
                && let Err(error) = this.writer.write_final_chunk(&mut this.pending)
            {
                this.finished = true;
                return Poll::Ready(Err(invalid_data(error)));
            }
            this.finished = true;
        }
        if !this.pending.is_empty() || this.pending_pos > 0 {
            match this.drain_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Async VMess encrypted body stream over an underlying transport.
///
/// Reads decrypt chunks using the response body keys (client side) or request
/// body keys (server side); writes encrypt chunks using request keys (client)
/// or response keys (server). Dropping the stream closes the transport.
pub struct VmessStream<S> {
    read: VmessReadHalf<ReadHalf<S>>,
    write: VmessWriteHalf<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VmessStream<S> {
    pub(crate) fn from_halves(
        read: VmessReadHalf<ReadHalf<S>>,
        write: VmessWriteHalf<WriteHalf<S>>,
    ) -> Self {
        Self { read, write }
    }

    /// Wraps a client-side transport after header exchange.
    ///
    /// Reads decrypt the response body (derived response keys), writes encrypt
    /// the request body. `send_final_chunk` controls whether graceful shutdown
    /// emits the terminating empty chunk (`false` matches Go
    /// `NoTerminationSignal`).
    pub fn new_client(
        stream: S,
        request_body_key: [u8; 16],
        request_body_iv: [u8; 16],
        security: SecurityType,
        option: RequestOption,
        send_final_chunk: bool,
    ) -> Result<Self, VmessError> {
        let request_keys = VmessBodyKeys::request(request_body_key, request_body_iv);
        let response_keys = VmessBodyKeys::response(request_body_key, request_body_iv);
        let writer = VmessBodyWriter::new(security, option, &request_keys)?;
        let decoder = VmessBodyReader::new(security, option, &response_keys)?;
        let (read_inner, write_inner) = split(stream);
        Ok(Self {
            read: VmessReadHalf::new(read_inner, decoder),
            write: VmessWriteHalf::new(write_inner, writer, send_final_chunk),
        })
    }

    /// Wraps a server-side transport after request header decoding and
    /// response header encoding.
    ///
    /// Reads decrypt the request body, writes encrypt the response body.
    pub fn new_server(
        stream: S,
        request_body_key: [u8; 16],
        request_body_iv: [u8; 16],
        security: SecurityType,
        option: RequestOption,
    ) -> Result<Self, VmessError> {
        let request_keys = VmessBodyKeys::request(request_body_key, request_body_iv);
        let response_keys = VmessBodyKeys::response(request_body_key, request_body_iv);
        let decoder = VmessBodyReader::new(security, option, &request_keys)?;
        let writer = VmessBodyWriter::new(security, option, &response_keys)?;
        let (read_inner, write_inner) = split(stream);
        Ok(Self {
            read: VmessReadHalf::new(read_inner, decoder),
            write: VmessWriteHalf::new(write_inner, writer, true),
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.read).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VmessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.write).poll_shutdown(cx)
    }
}
