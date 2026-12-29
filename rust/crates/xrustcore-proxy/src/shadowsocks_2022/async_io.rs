//! Async encrypted read/write halves for Shadowsocks 2022 TCP streams.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    AEAD_TAG_SIZE, CipherMethod, MAX_PACKET_SIZE, Shadowsocks2022Error, StreamReader, StreamWriter,
    decode_server_fixed_header, encode_server_response,
};

const LENGTH_BLOCK_LEN: usize = 2 + AEAD_TAG_SIZE;
const READ_SCRATCH_LEN: usize = 4096;

pub(super) fn io_error(error: Shadowsocks2022Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn protocol_io_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn current_timestamp_secs() -> Result<u64, io::Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(io::Error::other)
}

fn current_timestamp_i64() -> Result<i64, io::Error> {
    let seconds = current_timestamp_secs()?;
    i64::try_from(seconds).map_err(|_| io::Error::other("system time is out of range"))
}

fn random_bytes(length: usize) -> Result<Vec<u8>, io::Error> {
    let mut bytes = vec![0u8; length];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

fn server_response_header_wire_len(method: CipherMethod) -> usize {
    let salt_len = method.key_salt_length();
    let fixed_plain_len = 1 + 8 + salt_len + 2;
    salt_len + fixed_plain_len + AEAD_TAG_SIZE
}

#[derive(Clone, Copy)]
enum ReadStage {
    Header,
    Initial { len: usize },
    Length,
    Payload { payload_len: usize },
    Done,
}

/// Async reader that decrypts a Shadowsocks 2022 stream.
///
/// The server-side constructor starts with a decoder positioned at nonce 2
/// after the request header. The client-side constructor lazily reads and
/// validates the server response header (including the optional initial
/// payload) on the first read, allowing writes to proceed before the server
/// sends its first response bytes.
pub(super) struct StreamReadHalf<R> {
    inner: R,
    method: CipherMethod,
    final_psk: Vec<u8>,
    client_salt: Vec<u8>,
    reader: Option<StreamReader>,
    stage: ReadStage,
    wire: Vec<u8>,
    target: usize,
    pending: Vec<u8>,
    pending_pos: usize,
    plain: Vec<u8>,
    plain_pos: usize,
}

impl<R> StreamReadHalf<R> {
    pub(super) fn new_server(inner: R, reader: StreamReader, pending: Vec<u8>) -> Self {
        let method = reader.method();
        Self {
            inner,
            method,
            final_psk: Vec::new(),
            client_salt: Vec::new(),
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

    pub(super) fn new_client(
        inner: R,
        method: CipherMethod,
        final_psk: Vec<u8>,
        client_salt: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            method,
            final_psk,
            client_salt,
            reader: None,
            stage: ReadStage::Header,
            wire: Vec::new(),
            target: server_response_header_wire_len(method),
            pending: Vec::new(),
            pending_pos: 0,
            plain: Vec::new(),
            plain_pos: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for StreamReadHalf<R> {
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
                                // TCP FIN at a chunk boundary ends the stream;
                                // SS2022 has no zero-length terminator chunk.
                                this.stage = ReadStage::Done;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks 2022 stream",
                            )));
                        }
                        this.wire.extend_from_slice(&scratch[..count]);
                    }
                }
                continue;
            }

            match this.stage {
                ReadStage::Header => {
                    let salt_len = this.method.key_salt_length();
                    let Some(server_salt) = this.wire.get(..salt_len) else {
                        return Poll::Ready(Err(protocol_io_error(
                            "missing Shadowsocks 2022 server salt",
                        )));
                    };
                    let Some(fixed_cipher) = this.wire.get(salt_len..) else {
                        return Poll::Ready(Err(protocol_io_error(
                            "missing Shadowsocks 2022 response header",
                        )));
                    };
                    let now = match current_timestamp_i64() {
                        Ok(now) => now,
                        Err(error) => return Poll::Ready(Err(error)),
                    };
                    let fixed = match decode_server_fixed_header(
                        this.method,
                        &this.final_psk,
                        &this.client_salt,
                        server_salt,
                        fixed_cipher,
                        now,
                    ) {
                        Ok(fixed) => fixed,
                        Err(error) => return Poll::Ready(Err(io_error(error))),
                    };
                    let reader = match StreamReader::new(this.method, &this.final_psk, server_salt)
                    {
                        Ok(reader) => reader,
                        Err(error) => return Poll::Ready(Err(io_error(error))),
                    };
                    let mut reader = reader;
                    if let Err(error) = reader.open_raw(fixed_cipher) {
                        return Poll::Ready(Err(io_error(error)));
                    }
                    this.reader = Some(reader);
                    this.wire.clear();
                    if fixed.initial_payload_len > 0 {
                        this.stage = ReadStage::Initial {
                            len: fixed.initial_payload_len,
                        };
                        this.target = fixed.initial_payload_len + AEAD_TAG_SIZE;
                    } else {
                        this.stage = ReadStage::Length;
                        this.target = LENGTH_BLOCK_LEN;
                    }
                }
                ReadStage::Initial { len } => {
                    let Some(reader) = this.reader.as_mut() else {
                        return Poll::Ready(Err(protocol_io_error(
                            "Shadowsocks 2022 reader is not initialized",
                        )));
                    };
                    let plain = match reader.open_raw(&this.wire) {
                        Ok(plain) => plain,
                        Err(error) => return Poll::Ready(Err(io_error(error))),
                    };
                    if plain.len() != len {
                        return Poll::Ready(Err(protocol_io_error(
                            "unexpected Shadowsocks 2022 initial payload length",
                        )));
                    }
                    this.wire.clear();
                    this.stage = ReadStage::Length;
                    this.target = LENGTH_BLOCK_LEN;
                    this.plain = plain;
                    this.plain_pos = 0;
                }
                ReadStage::Length => {
                    let Some(reader) = this.reader.as_ref() else {
                        return Poll::Ready(Err(protocol_io_error(
                            "Shadowsocks 2022 reader is not initialized",
                        )));
                    };
                    match reader.peek_chunk_payload_len(&this.wire) {
                        Ok(payload_len) => {
                            this.stage = ReadStage::Payload { payload_len };
                            this.target = LENGTH_BLOCK_LEN + payload_len + AEAD_TAG_SIZE;
                        }
                        Err(error) => return Poll::Ready(Err(io_error(error))),
                    }
                }
                ReadStage::Payload { payload_len } => {
                    let mut plain = Vec::with_capacity(payload_len);
                    let Some(reader) = this.reader.as_mut() else {
                        return Poll::Ready(Err(protocol_io_error(
                            "Shadowsocks 2022 reader is not initialized",
                        )));
                    };
                    match reader.open_chunk(&this.wire, &mut plain) {
                        Ok(decoded)
                            if decoded.consumed == this.wire.len()
                                && decoded.payload_len == payload_len =>
                        {
                            this.wire.clear();
                            this.stage = ReadStage::Length;
                            this.target = LENGTH_BLOCK_LEN;
                            this.plain = plain;
                            this.plain_pos = 0;
                        }
                        Ok(_) | Err(_) => {
                            return Poll::Ready(Err(protocol_io_error(
                                "unexpected Shadowsocks 2022 chunk framing",
                            )));
                        }
                    }
                }
                ReadStage::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Async writer that encrypts plaintext into Shadowsocks 2022 chunks.
///
/// The client writer starts after the request header (nonce 2). The server
/// writer lazily sends the server response header together with the first
/// payload chunk (or a header-only response on shutdown when the target sends
/// no data), matching Go `ServerStreamWriter`.
pub(super) struct StreamWriteHalf<W> {
    inner: W,
    method: CipherMethod,
    psk: Vec<u8>,
    client_salt: Vec<u8>,
    writer: Option<StreamWriter>,
    pending_out: Vec<u8>,
    pending_pos: usize,
}

impl<W> StreamWriteHalf<W> {
    pub(super) fn new_client(inner: W, writer: StreamWriter) -> Self {
        let method = writer.method();
        Self {
            inner,
            method,
            psk: Vec::new(),
            client_salt: Vec::new(),
            writer: Some(writer),
            pending_out: Vec::new(),
            pending_pos: 0,
        }
    }

    pub(super) fn new_server(
        inner: W,
        method: CipherMethod,
        psk: Vec<u8>,
        client_salt: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            method,
            psk,
            client_salt,
            writer: None,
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
                        "failed to write encrypted Shadowsocks 2022 data",
                    )));
                }
                Poll::Ready(Ok(count)) => self.pending_pos += count,
            }
        }
        self.pending_out.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn encode_server_header(&mut self, initial_payload: &[u8]) -> io::Result<()> {
        let salt_len = self.method.key_salt_length();
        let server_salt = random_bytes(salt_len)?;
        let timestamp = current_timestamp_secs()?;
        let mut output = Vec::new();
        let writer = encode_server_response(
            self.method,
            &self.psk,
            &self.client_salt,
            &server_salt,
            timestamp,
            initial_payload,
            &mut output,
        )
        .map_err(io_error)?;
        self.writer = Some(writer);
        self.pending_out = output;
        self.pending_pos = 0;
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for StreamWriteHalf<W> {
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

        let consume = buf.len().min(MAX_PACKET_SIZE);
        if this.writer.is_none() {
            if let Err(error) = this.encode_server_header(&buf[..consume]) {
                return Poll::Ready(Err(error));
            }
        } else {
            let mut output = Vec::with_capacity(consume + 2 * AEAD_TAG_SIZE + 2);
            let Some(writer) = this.writer.as_mut() else {
                return Poll::Ready(Err(protocol_io_error(
                    "Shadowsocks 2022 writer is not initialized",
                )));
            };
            if let Err(error) = writer.seal_chunk(&buf[..consume], &mut output) {
                return Poll::Ready(Err(io_error(error)));
            }
            this.pending_out = output;
            this.pending_pos = 0;
        }

        match Pin::new(&mut this.inner).poll_write(cx, &this.pending_out[..]) {
            Poll::Pending => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write encrypted Shadowsocks 2022 data",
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
        if this.writer.is_none() {
            if let Err(error) = this.encode_server_header(&[]) {
                return Poll::Ready(Err(error));
            }
            match this.poll_drain(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
