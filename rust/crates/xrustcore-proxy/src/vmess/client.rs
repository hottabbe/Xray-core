//! Asynchronous VMess client handshake helpers.
//!
//! [`connect_vmess`] builds and seals the AEAD request header (AuthID,
//! connection nonce, plaintext header with FNV-1a checksum), writes it over an
//! already connected stream, reads and validates the AEAD response header and
//! returns a [`VmessStream`] that transparently encrypts/decrypts body chunks.
//!
//! Random inputs (body key/IV, response header byte, AuthID random bytes,
//! connection nonce, header padding) and the wall-clock timestamp are taken
//! from the OS RNG / system clock by default. [`VmessHandshakeInputs`] allows
//! deterministic tests to inject every value.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, join, split};
use xrustcore_net::{Destination, Network};

use super::aead::CONNECTION_NONCE_LEN;
use super::body::{VmessBodyKeys, VmessBodyReader, VmessBodyWriter};
pub use super::config::VmessClientConfig;
use super::drain::{BehaviorSeedLimitedDrainer, client_behavior_seed};
use super::header::{
    decode_response_header_plain, encode_request_header, open_response_header_length,
    open_response_header_payload,
};
pub use super::stream::VmessStream;
use super::stream::{VmessReadHalf, VmessWriteHalf};
use super::{
    MAX_RESPONSE_PLAINTEXT_HEADER_LEN, RequestCommand, RequestHeader, ResponseHeader,
    VMESS_VERSION, VmessError, cmd_key_from_bytes, create_auth_id, unix_timestamp_secs,
};
use crate::{ProxyError, timed};

const AEAD_LENGTH_CIPHERTEXT_LEN: usize = 2 + super::AEAD_TAG_LEN;

/// Deterministic overrides for the client handshake.
///
/// Every field defaults to `None`, meaning "generate from OS randomness /
/// system clock". Supplying all fields makes request header encoding
/// reproducible and is also used by the loopback tests.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct VmessHandshakeInputs {
    /// Unix timestamp in seconds placed into the AuthID.
    pub timestamp: Option<i64>,
    /// Four random AuthID bytes.
    pub auth_id_random: Option<[u8; 4]>,
    /// Eight-byte connection nonce bound into header AEAD keys.
    pub connection_nonce: Option<[u8; CONNECTION_NONCE_LEN]>,
    /// 16-byte request body key.
    pub body_key: Option<[u8; 16]>,
    /// 16-byte request body IV.
    pub body_iv: Option<[u8; 16]>,
    /// Single response header byte echoed by the server.
    pub response_header: Option<u8>,
    /// Plaintext request header padding (0..=15 bytes).
    pub header_padding: Option<Vec<u8>>,
}

impl std::fmt::Debug for VmessHandshakeInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessHandshakeInputs")
            .field("timestamp", &self.timestamp)
            .field("auth_id_random", &self.auth_id_random)
            .field("connection_nonce", &self.connection_nonce)
            .field("body_key", &"<redacted>")
            .field("body_iv", &"<redacted>")
            .field("response_header", &self.response_header)
            .field("header_padding", &self.header_padding)
            .finish()
    }
}

/// Performs the VMess TCP handshake using default random inputs.
pub async fn connect_vmess<S>(
    stream: S,
    config: &VmessClientConfig,
    target: Destination,
) -> Result<VmessStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_vmess_with_inputs_and_early_data(
        stream,
        config,
        target,
        &[],
        &VmessHandshakeInputs::default(),
    )
    .await
}

/// Like [`connect_vmess`], but encrypts `early_data` into body chunks in the
/// same write as the request header (important for Go servers that flush their
/// response header only with the first response body bytes).
pub async fn connect_vmess_with_early_data<S>(
    stream: S,
    config: &VmessClientConfig,
    target: Destination,
    early_data: &[u8],
) -> Result<VmessStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_vmess_with_inputs_and_early_data(
        stream,
        config,
        target,
        early_data,
        &VmessHandshakeInputs::default(),
    )
    .await
}

/// Like [`connect_vmess`], but injects deterministic handshake inputs.
pub async fn connect_vmess_with_inputs<S>(
    stream: S,
    config: &VmessClientConfig,
    target: Destination,
    inputs: &VmessHandshakeInputs,
) -> Result<VmessStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_vmess_with_inputs_and_early_data(stream, config, target, &[], inputs).await
}

/// Like [`connect_vmess_with_early_data`], but injects deterministic
/// handshake inputs.
pub async fn connect_vmess_with_inputs_and_early_data<S>(
    mut stream: S,
    config: &VmessClientConfig,
    target: Destination,
    early_data: &[u8],
    inputs: &VmessHandshakeInputs,
) -> Result<VmessStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match target.network {
        Network::Tcp => {}
        Network::Udp => return Err(ProxyError::Unsupported("VMess UDP")),
        Network::Unix => return Err(ProxyError::Unsupported("VMess Unix destination")),
    }

    let prepared = prepare_request(
        config,
        RequestCommand::Tcp,
        target,
        inputs,
        |writer, wire| {
            if !early_data.is_empty() {
                let max_payload = writer.max_payload_len();
                if max_payload == 0 {
                    return Err(VmessError::ChunkTooLarge(super::MAX_CHUNK_SIZE).into());
                }
                for chunk in early_data.chunks(max_payload) {
                    writer.write_chunk(chunk, wire)?;
                }
            }
            Ok(())
        },
    )?;

    write_request_wire(&mut stream, config.handshake_timeout, &prepared.wire).await?;

    let _response = timed(
        config.handshake_timeout,
        "VMess response",
        read_response_header(
            &mut stream,
            &prepared.response_keys,
            prepared.response_header,
            prepared.behavior_seed,
        ),
    )
    .await?;

    let decoder = VmessBodyReader::new(prepared.security, config.option, &prepared.response_keys)?;
    let (read_inner, write_inner) = split(stream);
    Ok(VmessStream::from_halves(
        VmessReadHalf::new(read_inner, decoder),
        VmessWriteHalf::new(write_inner, prepared.writer, !config.no_termination_signal),
    ))
}

/// Sends the VMess TCP request and allows writes before the response arrives.
///
/// Go servers can delay the response header until the target writes. The
/// first read waits up to `response_start_timeout` for a byte, then verifies
/// the header within `config.handshake_timeout` before exposing any payload.
/// A rejected request or invalid response is reported on the read side.
pub async fn connect_vmess_optimistic<S>(
    mut stream: S,
    config: &VmessClientConfig,
    target: Destination,
    response_start_timeout: Duration,
) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + use<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prepared = prepare_request(
        config,
        RequestCommand::Tcp,
        target,
        &VmessHandshakeInputs::default(),
        |_, _| Ok(()),
    )?;
    write_request_wire(&mut stream, config.handshake_timeout, &prepared.wire).await?;
    let keys = prepared.response_keys;
    let expected = prepared.response_header;
    let behavior_seed = prepared.behavior_seed;
    let decoder = VmessBodyReader::new(prepared.security, config.option, &keys)?;
    let (mut reader, writer) = split(stream);
    let handshake_timeout = config.handshake_timeout;
    let response = ResponseReader::Pending(Box::pin(async move {
        let mut length_cipher = [0u8; AEAD_LENGTH_CIPHERTEXT_LEN];
        timed(
            response_start_timeout,
            "VMess response start",
            read_exact_response(&mut reader, &mut length_cipher[..1]),
        )
        .await
        .map_err(response_error)?;
        timed(
            handshake_timeout,
            "VMess response",
            read_response_header_remaining(
                &mut reader,
                &keys,
                expected,
                length_cipher,
                1,
                behavior_seed,
            ),
        )
        .await
        .map_err(response_error)?;
        Ok(VmessReadHalf::new(reader, decoder))
    }));
    Ok(join(
        response,
        VmessWriteHalf::new(writer, prepared.writer, !config.no_termination_signal),
    ))
}

fn response_error(error: ProxyError) -> io::Error {
    let kind = match error {
        ProxyError::Timeout(_) => io::ErrorKind::TimedOut,
        ProxyError::Vmess(VmessError::Truncated) => io::ErrorKind::UnexpectedEof,
        ProxyError::Vmess(_) => io::ErrorKind::InvalidData,
        ProxyError::Io(error) => return error,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

/// Handshake material shared by the TCP, UDP and Mux client helpers.
pub(super) struct PreparedRequest {
    pub(super) security: super::SecurityType,
    pub(super) body_key: [u8; 16],
    pub(super) body_iv: [u8; 16],
    pub(super) response_header: u8,
    pub(super) response_keys: VmessBodyKeys,
    pub(super) writer: VmessBodyWriter,
    pub(super) wire: Vec<u8>,
    pub(super) behavior_seed: i64,
}

/// Builds the sealed VMess request header and any optional initial body chunks.
///
/// The body chunks are appended to the same buffer as the request header so
/// they are written in one transport write, matching Go's buffered writer with
/// `SetBuffered(false)`/early data behaviour. Nothing touches the transport
/// here, so validation errors leave the stream untouched.
pub(super) fn prepare_request<F>(
    config: &VmessClientConfig,
    command: RequestCommand,
    destination: Destination,
    inputs: &VmessHandshakeInputs,
    encode_body: F,
) -> Result<PreparedRequest, ProxyError>
where
    F: FnOnce(&mut VmessBodyWriter, &mut Vec<u8>) -> Result<(), ProxyError>,
{
    let security = config.security.resolve()?;

    let body_key = random_or_input(inputs.body_key)?;
    let body_iv = random_or_input(inputs.body_iv)?;
    let auth_id_random = random_or_input(inputs.auth_id_random)?;
    let connection_nonce = random_or_input(inputs.connection_nonce)?;
    let response_header = match inputs.response_header {
        Some(value) => value,
        None => {
            let mut byte = [0u8; 1];
            fill_random(&mut byte)?;
            byte[0]
        }
    };
    let timestamp = match inputs.timestamp {
        Some(value) => value,
        None => unix_timestamp_secs()?,
    };
    let header_padding = match inputs.header_padding.as_ref() {
        Some(padding) => padding.clone(),
        None => {
            let mut length_byte = [0u8; 1];
            fill_random(&mut length_byte)?;
            let length = usize::from(length_byte[0] & 0x0f);
            let mut padding = vec![0u8; length];
            fill_random(&mut padding)?;
            padding
        }
    };

    let request_keys = VmessBodyKeys::request(body_key, body_iv);
    let mut writer = VmessBodyWriter::new(security, config.option, &request_keys)?;

    let header = RequestHeader {
        version: VMESS_VERSION,
        body_iv,
        body_key,
        response_header,
        option: config.option,
        security,
        command,
        destination,
    };
    let cmd_key = cmd_key_from_bytes(&config.user.id);
    let auth_id = create_auth_id(&cmd_key, timestamp, auth_id_random);
    let mut wire = Vec::new();
    encode_request_header(
        &header,
        &cmd_key,
        &auth_id,
        &connection_nonce,
        &header_padding,
        &mut wire,
    )?;

    encode_body(&mut writer, &mut wire)?;

    let response_keys = VmessBodyKeys::response(body_key, body_iv);
    let behavior_seed = client_behavior_seed(&config.user.id);
    Ok(PreparedRequest {
        security,
        body_key,
        body_iv,
        response_header,
        response_keys,
        writer,
        wire,
        behavior_seed,
    })
}

pub(super) async fn write_request_wire<S>(
    stream: &mut S,
    timeout: Duration,
    wire: &[u8],
) -> Result<(), ProxyError>
where
    S: AsyncWrite + Unpin,
{
    timed(timeout, "VMess request", async {
        stream.write_all(wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

/// Reads and validates the AEAD response header from `stream`.
pub(super) async fn read_response_header<S>(
    stream: &mut S,
    keys: &VmessBodyKeys,
    expected_response_header: u8,
    behavior_seed: i64,
) -> Result<ResponseHeader, ProxyError>
where
    S: AsyncRead + Unpin,
{
    read_response_header_remaining(
        stream,
        keys,
        expected_response_header,
        [0; AEAD_LENGTH_CIPHERTEXT_LEN],
        0,
        behavior_seed,
    )
    .await
}

async fn read_response_header_remaining<S>(
    stream: &mut S,
    keys: &VmessBodyKeys,
    expected_response_header: u8,
    mut length_cipher: [u8; AEAD_LENGTH_CIPHERTEXT_LEN],
    already_read: usize,
    behavior_seed: i64,
) -> Result<ResponseHeader, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut drainer = BehaviorSeedLimitedDrainer::client(behavior_seed);
    let mut acknowledged = already_read;
    if let Err(error) = read_response_exact_accounted(
        stream,
        &mut length_cipher[already_read..],
        &mut acknowledged,
    )
    .await
    {
        drain_response_error(stream, &mut drainer, acknowledged).await;
        return Err(error);
    }
    let length =
        match open_response_header_length(keys.payload_key(), keys.payload_iv(), &length_cipher) {
            Ok(length) => length,
            Err(error) => {
                drain_response_error(stream, &mut drainer, acknowledged).await;
                return Err(error.into());
            }
        };
    if length > MAX_RESPONSE_PLAINTEXT_HEADER_LEN {
        return Err(VmessError::HeaderTooLarge(length).into());
    }
    let mut payload_cipher = vec![0u8; length + super::AEAD_TAG_LEN];
    if let Err(error) =
        read_response_exact_accounted(stream, &mut payload_cipher, &mut acknowledged).await
    {
        drain_response_error(stream, &mut drainer, acknowledged).await;
        return Err(error);
    }
    let payload = match open_response_header_payload(
        keys.payload_key(),
        keys.payload_iv(),
        &payload_cipher,
    ) {
        Ok(payload) => payload,
        Err(error) => {
            drain_response_error(stream, &mut drainer, acknowledged).await;
            return Err(error.into());
        }
    };
    let (header, _) = decode_response_header_plain(&payload, expected_response_header)?;
    Ok(header)
}

async fn read_response_exact_accounted<S>(
    stream: &mut S,
    buffer: &mut [u8],
    acknowledged: &mut usize,
) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut filled = 0usize;
    while filled < buffer.len() {
        match stream.read(&mut buffer[filled..]).await {
            Ok(0) => return Err(VmessError::Truncated.into()),
            Ok(read) => {
                filled = filled.saturating_add(read);
                *acknowledged = acknowledged.saturating_add(read);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

async fn drain_response_error<S>(
    stream: &mut S,
    drainer: &mut BehaviorSeedLimitedDrainer,
    acknowledged: usize,
) where
    S: AsyncRead + Unpin,
{
    drainer.acknowledge_receive(acknowledged);
    let _ = drainer.drain(stream).await;
}

/// Wraps `stream` so the response header is validated lazily on the first read.
///
/// This mirrors the optimistic handshake used by the VLESS helpers: some
/// servers (including Go Xray) queue the response header until the first
/// response body frame is written, so waiting for it before sending any body
/// frame would deadlock. Writes pass through immediately; the first read
/// consumes and verifies the response header under `budget` before yielding
/// any body bytes to the body decoder.
pub(super) fn with_pending_response<S>(
    stream: S,
    keys: VmessBodyKeys,
    expected_response_header: u8,
    budget: Duration,
    response_start_timeout: Option<Duration>,
    behavior_seed: i64,
) -> impl AsyncRead + AsyncWrite + Unpin + Send
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = split(stream);
    let response = ResponseReader::Pending(Box::pin(async move {
        let mut length_cipher = [0; AEAD_LENGTH_CIPHERTEXT_LEN];
        let already_read = if let Some(timeout) = response_start_timeout {
            timed(
                timeout,
                "VMess response start",
                read_exact_response(&mut reader, &mut length_cipher[..1]),
            )
            .await
            .map_err(response_error)?;
            1
        } else {
            0
        };
        timed(
            budget,
            "VMess response",
            read_response_header_remaining(
                &mut reader,
                &keys,
                expected_response_header,
                length_cipher,
                already_read,
                behavior_seed,
            ),
        )
        .await
        .map_err(io::Error::other)?;
        Ok(reader)
    }));
    join(response, writer)
}

enum ResponseReader<R> {
    Pending(Pin<Box<dyn Future<Output = io::Result<R>> + Send>>),
    Ready(R),
    Failed,
}

impl<R: AsyncRead + Unpin> AsyncRead for ResponseReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let Self::Pending(response) = this {
            match ready!(response.as_mut().poll(cx)) {
                Ok(reader) => *this = Self::Ready(reader),
                Err(error) => {
                    *this = Self::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match this {
            Self::Ready(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::Failed => Poll::Ready(Err(io::Error::other("VMess response failed"))),
            Self::Pending(_) => Poll::Ready(Err(io::Error::other("VMess response pending"))),
        }
    }
}

async fn read_exact_response<S>(stream: &mut S, buffer: &mut [u8]) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(VmessError::Truncated.into())
        }
        Err(error) => Err(error.into()),
    }
}

fn fill_random(buffer: &mut [u8]) -> Result<(), ProxyError> {
    getrandom::fill(buffer).map_err(|error| ProxyError::Io(io::Error::other(error)))
}

fn random_or_input<const N: usize>(input: Option<[u8; N]>) -> Result<[u8; N], ProxyError> {
    match input {
        Some(value) => Ok(value),
        None => {
            let mut value = [0u8; N];
            fill_random(&mut value)?;
            Ok(value)
        }
    }
}
