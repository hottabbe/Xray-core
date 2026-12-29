//! Async encrypted read/write halves for legacy Shadowsocks AEAD streams.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    AeadStreamReader, AeadStreamWriter, DecodedChunk, LegacyMethod, STREAM_CHUNK_PAYLOAD,
    ShadowsocksError, TAG_LEN,
};

const LENGTH_BLOCK_LEN: usize = 2 + TAG_LEN;
const READ_SCRATCH_LEN: usize = 4096;

pub(super) fn io_error(error: ShadowsocksError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn protocol_io_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone, Copy)]
enum ReadStage {
    Salt,
    Length,
    Payload { payload_len: usize },
    Done,
}

/// Async reader that decrypts legacy Shadowsocks AEAD chunks from `inner`.
///
/// The server-side constructor starts with an already-derived reader positioned
/// after the request header and an optional buffer of leftover ciphertext read
/// with the header. The client-side constructor lazily reads and initializes
/// the server salt on the first read so that client-first protocols do not
/// deadlock waiting for a server response.
pub(super) struct AeadReadHalf<R> {
    inner: R,
    method: LegacyMethod,
    master_key: Vec<u8>,
    reader: Option<AeadStreamReader>,
    stage: ReadStage,
    wire: Vec<u8>,
    target: usize,
    pending: Vec<u8>,
    pending_pos: usize,
    plain: Vec<u8>,
    plain_pos: usize,
}

impl<R> AeadReadHalf<R> {
    pub(super) fn new_server(
        inner: R,
        method: LegacyMethod,
        master_key: Vec<u8>,
        reader: AeadStreamReader,
        pending: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            method,
            master_key,
            reader: Some(reader),
            stage: ReadStage::Length,
            wire: Vec::new(),
            target: LENGTH_BLOCK_LEN,
            pending,
            pending_pos: 0,
            plain: Vec::new(),
            plain_pos: 0,
        }
    }

    pub(super) fn new_client(inner: R, method: LegacyMethod, master_key: Vec<u8>) -> Self {
        Self {
            inner,
            method,
            master_key,
            reader: None,
            stage: ReadStage::Salt,
            wire: Vec::new(),
            target: method.iv_len(),
            pending: Vec::new(),
            pending_pos: 0,
            plain: Vec::new(),
            plain_pos: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for AeadReadHalf<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if this.plain_pos < this.plain.len() {
                let remaining = this.plain.len() - this.plain_pos;
                let count = remaining.min(buf.remaining());
                let start = this.plain_pos;
                buf.put_slice(&this.plain[start..start + count]);
                this.plain_pos += count;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if matches!(this.stage, ReadStage::Done) {
                return Poll::Ready(Ok(()));
            }

            if this.wire.len() < this.target {
                let needed = this.target - this.wire.len();
                if this.pending_pos < this.pending.len() {
                    let count = (this.pending.len() - this.pending_pos).min(needed);
                    let start = this.pending_pos;
                    this.wire
                        .extend_from_slice(&this.pending[start..start + count]);
                    this.pending_pos += count;
                    if this.pending_pos == this.pending.len() {
                        this.pending.clear();
                        this.pending_pos = 0;
                    }
                    continue;
                }

                let mut scratch = [0u8; READ_SCRATCH_LEN];
                let limit = needed.min(scratch.len());
                let mut read_buf = ReadBuf::new(&mut scratch[..limit]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        let count = read_buf.filled().len();
                        if count == 0 {
                            if this.wire.is_empty() && matches!(this.stage, ReadStage::Length) {
                                // TCP FIN at a chunk boundary is the normal end of a
                                // legacy Shadowsocks stream (Go writers do not emit
                                // an end chunk on close).
                                this.stage = ReadStage::Done;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks AEAD stream",
                            )));
                        }
                        this.wire.extend_from_slice(&scratch[..count]);
                    }
                }
                continue;
            }

            match this.stage {
                ReadStage::Salt => {
                    let salt = std::mem::take(&mut this.wire);
                    match AeadStreamReader::new(this.method, &this.master_key, &salt) {
                        Ok(reader) => {
                            this.reader = Some(reader);
                            this.stage = ReadStage::Length;
                            this.target = LENGTH_BLOCK_LEN;
                        }
                        Err(error) => return Poll::Ready(Err(io_error(error))),
                    }
                }
                ReadStage::Length => {
                    let Some(reader) = this.reader.as_ref() else {
                        return Poll::Ready(Err(protocol_io_error(
                            "Shadowsocks reader is not initialized",
                        )));
                    };
                    match reader.peek_chunk_payload_len(&this.wire) {
                        Ok(None) => {
                            let mut end_output = Vec::new();
                            let Some(reader) = this.reader.as_mut() else {
                                return Poll::Ready(Err(protocol_io_error(
                                    "Shadowsocks reader is not initialized",
                                )));
                            };
                            match reader.open_chunk(&this.wire, &mut end_output) {
                                Ok(DecodedChunk::End { .. }) => {}
                                Ok(_) | Err(_) => {
                                    return Poll::Ready(Err(protocol_io_error(
                                        "unexpected Shadowsocks end chunk state",
                                    )));
                                }
                            }
                            this.wire.clear();
                            this.stage = ReadStage::Done;
                            return Poll::Ready(Ok(()));
                        }
                        Ok(Some(payload_len)) => {
                            this.stage = ReadStage::Payload { payload_len };
                            this.target = LENGTH_BLOCK_LEN + payload_len + TAG_LEN;
                        }
                        Err(error) => return Poll::Ready(Err(io_error(error))),
                    }
                }
                ReadStage::Payload { payload_len } => {
                    let mut plain = Vec::with_capacity(payload_len);
                    let Some(reader) = this.reader.as_mut() else {
                        return Poll::Ready(Err(protocol_io_error(
                            "Shadowsocks reader is not initialized",
                        )));
                    };
                    match reader.open_chunk(&this.wire, &mut plain) {
                        Ok(DecodedChunk::Data {
                            consumed,
                            payload_len: decoded_len,
                        }) if consumed == this.wire.len() && decoded_len == payload_len => {
                            this.wire.clear();
                            this.stage = ReadStage::Length;
                            this.target = LENGTH_BLOCK_LEN;
                            this.plain = plain;
                            this.plain_pos = 0;
                        }
                        Ok(_) => {
                            return Poll::Ready(Err(protocol_io_error(
                                "unexpected Shadowsocks chunk framing",
                            )));
                        }
                        Err(error) => return Poll::Ready(Err(io_error(error))),
                    }
                }
                ReadStage::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Async writer that encrypts plaintext into legacy Shadowsocks AEAD chunks.
///
/// For server responses the clear salt is prepended lazily to the first write,
/// matching Go `WriteTCPResponse` (no bytes are emitted if the response side
/// closes without writing). For client requests the salt and request header
/// were already written by the connect helper.
pub(super) struct AeadWriteHalf<W> {
    inner: W,
    writer: AeadStreamWriter,
    salt: Vec<u8>,
    salt_pending: bool,
    pending_out: Vec<u8>,
    pending_pos: usize,
}

impl<W> AeadWriteHalf<W> {
    pub(super) fn new_server(
        inner: W,
        method: LegacyMethod,
        master_key: &[u8],
        salt: Vec<u8>,
    ) -> Result<Self, ShadowsocksError> {
        let writer = AeadStreamWriter::new(method, master_key, &salt)?;
        Ok(Self {
            inner,
            writer,
            salt,
            salt_pending: true,
            pending_out: Vec::new(),
            pending_pos: 0,
        })
    }

    pub(super) fn new_client(inner: W, writer: AeadStreamWriter) -> Self {
        Self {
            inner,
            writer,
            salt: Vec::new(),
            salt_pending: false,
            pending_out: Vec::new(),
            pending_pos: 0,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        while self.pending_pos < self.pending_out.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_out[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write encrypted Shadowsocks data",
                    )));
                }
                Poll::Ready(Ok(count)) => self.pending_pos += count,
            }
        }
        self.pending_out.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for AeadWriteHalf<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.poll_drain(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }

        let consume = buf.len().min(STREAM_CHUNK_PAYLOAD);
        let mut output = Vec::with_capacity(
            consume
                + 2 * TAG_LEN
                + 2
                + if this.salt_pending {
                    this.salt.len()
                } else {
                    0
                },
        );
        if this.salt_pending {
            output.extend_from_slice(&this.salt);
            this.salt_pending = false;
        }
        if let Err(error) = this.writer.seal_chunk(&buf[..consume], &mut output) {
            return Poll::Ready(Err(io_error(error)));
        }
        this.pending_out = output;
        this.pending_pos = 0;

        match Pin::new(&mut this.inner).poll_write(cx, &this.pending_out[..]) {
            Poll::Pending => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write encrypted Shadowsocks data",
                )));
            }
            Poll::Ready(Ok(count)) => {
                this.pending_pos = count;
                if this.pending_pos == this.pending_out.len() {
                    this.pending_out.clear();
                    this.pending_pos = 0;
                }
            }
        }
        Poll::Ready(Ok(consume))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
