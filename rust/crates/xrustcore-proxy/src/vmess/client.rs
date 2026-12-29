//! Asynchronous VMess TCP client handshake helpers.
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

use std::{io, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, join, split};
use xrustcore_net::{Destination, Network};

use super::aead::CONNECTION_NONCE_LEN;
use super::body::{VmessBodyKeys, VmessBodyReader, VmessBodyWriter};
pub use super::config::VmessClientConfig;
use super::header::{
    decode_response_header_plain, encode_request_header, open_response_header_length,
    open_response_header_payload,
};
pub use super::stream::VmessStream;
use super::stream::{VmessReadHalf, VmessWriteHalf};
use super::{
    MAX_RESPONSE_PLAINTEXT_HEADER_LEN, RequestCommand, RequestHeader, VMESS_VERSION, VmessError,
    cmd_key_from_bytes, create_auth_id, unix_timestamp_secs,
};
use crate::{ProxyError, connector::ResponseReader, timed};

const AEAD_LENGTH_CIPHERTEXT_LEN: usize = 2 + super::AEAD_TAG_LEN;

/// Deterministic overrides for the client handshake.
///
/// Every field defaults to `None`, meaning "generate from OS randomness /
/// system clock". Supplying all fields makes request header encoding
/// reproducible and is also used by the loopback tests.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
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
    let handshake = write_request(
        &mut stream,
        config,
        target,
        &[],
        &VmessHandshakeInputs::default(),
    )
    .await?;
    let (mut reader, writer) = split(stream);
    let handshake_timeout = config.handshake_timeout;
    let response = ResponseReader::Pending(Box::pin(async move {
        let mut length_cipher = [0; AEAD_LENGTH_CIPHERTEXT_LEN];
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
            read_response_header(
                &mut reader,
                &handshake.response_keys,
                handshake.expected_response,
                &mut length_cipher,
                1,
            ),
        )
        .await
        .map_err(response_error)?;
        Ok(VmessReadHalf::new(reader, handshake.decoder))
    }));
    Ok(join(
        response,
        VmessWriteHalf::new(writer, handshake.writer, !config.no_termination_signal),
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
    let handshake = write_request(&mut stream, config, target, early_data, inputs).await?;
    timed(
        config.handshake_timeout,
        "VMess response",
        read_response_header(
            &mut stream,
            &handshake.response_keys,
            handshake.expected_response,
            &mut [0; AEAD_LENGTH_CIPHERTEXT_LEN],
            0,
        ),
    )
    .await?;

    let (read_inner, write_inner) = split(stream);
    Ok(VmessStream::from_halves(
        VmessReadHalf::new(read_inner, handshake.decoder),
        VmessWriteHalf::new(write_inner, handshake.writer, !config.no_termination_signal),
    ))
}

struct ClientHandshake {
    response_keys: VmessBodyKeys,
    expected_response: u8,
    decoder: VmessBodyReader,
    writer: VmessBodyWriter,
}

async fn write_request<S>(
    stream: &mut S,
    config: &VmessClientConfig,
    target: Destination,
    early_data: &[u8],
    inputs: &VmessHandshakeInputs,
) -> Result<ClientHandshake, ProxyError>
where
    S: AsyncWrite + Unpin,
{
    match target.network {
        Network::Tcp => {}
        Network::Udp => return Err(ProxyError::Unsupported("VMess UDP")),
        Network::Unix => return Err(ProxyError::Unsupported("VMess Unix destination")),
    }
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
        command: RequestCommand::Tcp,
        destination: target,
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

    if !early_data.is_empty() {
        let max_payload = writer.max_payload_len();
        if max_payload == 0 {
            return Err(VmessError::ChunkTooLarge(super::MAX_CHUNK_SIZE).into());
        }
        for chunk in early_data.chunks(max_payload) {
            writer.write_chunk(chunk, &mut wire)?;
        }
    }

    timed(config.handshake_timeout, "VMess request", async {
        stream.write_all(&wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await?;

    let response_keys = VmessBodyKeys::response(body_key, body_iv);
    let decoder = VmessBodyReader::new(security, config.option, &response_keys)?;
    Ok(ClientHandshake {
        response_keys,
        expected_response: response_header,
        decoder,
        writer,
    })
}

async fn read_response_header<S>(
    stream: &mut S,
    keys: &VmessBodyKeys,
    expected_response_header: u8,
    length_cipher: &mut [u8; AEAD_LENGTH_CIPHERTEXT_LEN],
    bytes_read: usize,
) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    read_exact_response(stream, &mut length_cipher[bytes_read..]).await?;
    let length = open_response_header_length(keys.payload_key(), keys.payload_iv(), length_cipher)?;
    if length > MAX_RESPONSE_PLAINTEXT_HEADER_LEN {
        return Err(VmessError::HeaderTooLarge(length).into());
    }
    let mut payload_cipher = vec![0u8; length + super::AEAD_TAG_LEN];
    read_exact_response(stream, &mut payload_cipher).await?;
    let payload =
        open_response_header_payload(keys.payload_key(), keys.payload_iv(), &payload_cipher)?;
    decode_response_header_plain(&payload, expected_response_header)?;
    Ok(())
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
