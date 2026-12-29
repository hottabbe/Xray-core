//! Asynchronous VMess TCP server handler.
//!
//! Handles one accepted stream (plain TCP, or a stream wrapped in TLS/REALITY
//! outside this crate) following Go `proxy/vmess/inbound` and
//! `proxy/vmess/encoding/server.go`:
//!
//! 1. Read the 16-byte AuthID and match it against every configured user's
//!    command key, checking the CRC32, the ±120 s timestamp window and the
//!    shared AuthID replay cache.
//! 2. Stream the AEAD request header length, connection nonce and payload,
//!    decode the plaintext header with FNV-1a validation and reject replayed
//!    `(user, bodyKey, bodyIV)` session triples.
//! 3. Decode the TCP uplink for routing, dial the destination and write the
//!    AEAD response header.
//! 4. Relay both directions with half-close support under `relay_timeout`.
//!
//! UDP and mux commands are rejected after header authentication; legacy
//! MD5 authentication and the deterministic drainer are out of scope.

use std::sync::Arc;

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional, join, split,
};
use tokio::net::TcpListener;
use xrustcore_transport::PrefixedStream;

use super::aead::{
    AUTH_ID_LEN, AuthIdData, CONNECTION_NONCE_LEN, open_aead_request_header_length,
    open_aead_request_header_payload,
};
use super::body::{VmessBodyKeys, VmessBodyReader, VmessBodyWriter};
use super::config::{VmessServerConfig, VmessUser};
use super::header::decode_request_header_plain;
use super::replay::VmessSessionId;
use super::stream::{VmessReadHalf, VmessWriteHalf};
use super::{
    MAX_REQUEST_PLAINTEXT_HEADER_LEN, RequestCommand, RequestHeader, ResponseHeader,
    ResponseOption, VmessError, decode_auth_id, encode_response_header, unix_timestamp_secs,
    validate_auth_id_time,
};
use crate::{Connector, ProxyError, timed};

const AEAD_LENGTH_CIPHERTEXT_LEN: usize = 2 + super::AEAD_TAG_LEN;

/// Handles one VMess client connection.
///
/// The request header is read incrementally under `handshake_timeout`. After
/// user authentication, replay checks, option validation and TCP command
/// validation, the target is dialed through `connector`, the AEAD response
/// header is written and both directions are relayed. If the connector
/// inspects payload, the response is sent before dialing so clients that
/// wait for it can begin sending target traffic.
///
/// Bytes following the request header (early data) are not buffered by the
/// header reader and are consumed by the body decoder. Dropping the returned
/// future closes the client and target streams and cancels any in-flight dial.
pub async fn handle_vmess<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &VmessServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let now = unix_timestamp_secs()?;
    let parsed = timed(
        config.handshake_timeout,
        "VMess handshake",
        read_request_header(&mut stream, config, now),
    )
    .await?;

    let RequestHeader {
        body_key,
        body_iv,
        response_header,
        option,
        security,
        command,
        destination,
        ..
    } = parsed.header;

    match command {
        RequestCommand::Tcp => {}
        RequestCommand::Udp => return Err(ProxyError::Unsupported("VMess UDP")),
        RequestCommand::Mux => return Err(ProxyError::Unsupported("VMess mux")),
    }

    // Validate the body option combination and prepare state machines before
    // dialing so malformed options fail without touching the target.
    let request_keys = VmessBodyKeys::request(body_key, body_iv);
    let response_keys = VmessBodyKeys::response(body_key, body_iv);
    let decoder = VmessBodyReader::new(security, option, &request_keys)?;
    let writer = VmessBodyWriter::new(security, option, &response_keys)?;

    let response = ResponseHeader {
        response_header,
        option: ResponseOption::NONE,
    };
    let mut response_wire = Vec::with_capacity(AEAD_LENGTH_CIPHERTEXT_LEN + 4 + 16);
    encode_response_header(
        &response,
        response_keys.payload_key(),
        response_keys.payload_iv(),
        &mut response_wire,
    )?;
    let (read_inner, mut write_inner) = split(stream);
    let mut reader = VmessReadHalf::new(read_inner, decoder);
    let mut prefix = Vec::new();
    let early_response = connector.inspects_payload();
    if early_response {
        write_response(&mut write_inner, &response_wire, config).await?;
    }

    let mut target = timed(
        config.handshake_timeout,
        "dial",
        connector.connect_with_payload(destination, &mut reader, &mut prefix),
    )
    .await?;
    if !early_response {
        write_response(&mut write_inner, &response_wire, config).await?;
    }
    let writer = VmessWriteHalf::new(write_inner, writer, true);
    let mut vmess = PrefixedStream::new(prefix, join(reader, writer));

    timed(config.relay_timeout, "relay", async {
        copy_bidirectional(&mut vmess, &mut target).await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

async fn write_response(
    stream: &mut (impl AsyncWrite + Unpin),
    wire: &[u8],
    config: &VmessServerConfig,
) -> Result<(), ProxyError> {
    timed(config.handshake_timeout, "VMess response", async {
        stream.write_all(wire).await?;
        stream.flush().await?;
        Ok(())
    })
    .await
}

/// Accepts TCP connections on `listener` and serves each with
/// [`handle_vmess`].
///
/// Per-connection errors are dropped after closing the stream. Dropping the
/// returned future aborts all spawned connection tasks and stops accepting.
pub async fn serve_vmess<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: Arc<VmessServerConfig>,
) -> Result<(), ProxyError>
where
    C: Connector + ?Sized + 'static,
{
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(ProxyError::Io)?;
                let connector = Arc::clone(&connector);
                let config = Arc::clone(&config);
                tasks.spawn(async move {
                    let _ = handle_vmess(stream, connector, &config).await;
                });
            }
            Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {
                // Handlers report errors by closing the connection.
            }
        }
    }
}

struct ParsedRequest {
    header: RequestHeader,
}

async fn read_request_header<S>(
    stream: &mut S,
    config: &VmessServerConfig,
    now: i64,
) -> Result<ParsedRequest, ProxyError>
where
    S: AsyncRead + Unpin,
{
    if config.users.is_empty() {
        return Err(ProxyError::Authentication);
    }

    let mut auth_id = [0u8; AUTH_ID_LEN];
    read_exact_header(stream, &mut auth_id).await?;
    let user_index = find_auth_user(&config.users, &auth_id, now)?;
    if !config.accept_auth_id(auth_id, now) {
        return Err(VmessError::AuthIdReplay.into());
    }

    let cmd_key = config
        .users
        .get(user_index)
        .ok_or(ProxyError::Authentication)?
        .cmd_key();
    let mut length_cipher = [0u8; AEAD_LENGTH_CIPHERTEXT_LEN];
    read_exact_header(stream, &mut length_cipher).await?;
    let mut connection_nonce = [0u8; CONNECTION_NONCE_LEN];
    read_exact_header(stream, &mut connection_nonce).await?;

    let length =
        open_aead_request_header_length(&cmd_key, &auth_id, &connection_nonce, &length_cipher)?;
    if length > MAX_REQUEST_PLAINTEXT_HEADER_LEN {
        return Err(VmessError::HeaderTooLarge(length).into());
    }
    let mut payload_cipher = vec![0u8; length + super::AEAD_TAG_LEN];
    read_exact_header(stream, &mut payload_cipher).await?;
    let plaintext =
        open_aead_request_header_payload(&cmd_key, &auth_id, &connection_nonce, &payload_cipher)?;
    let (header, _) = decode_request_header_plain(&plaintext)?;

    let session = VmessSessionId {
        user: config
            .users
            .get(user_index)
            .ok_or(ProxyError::Authentication)?
            .id,
        key: header.body_key,
        nonce: header.body_iv,
    };
    if !config.accept_session(session, now) {
        return Err(VmessError::SessionReplay.into());
    }

    Ok(ParsedRequest { header })
}

/// Matches the AuthID against every configured user without early exit.
///
/// Returns the last matching user (Go's map overwrites duplicate command
/// keys) and applies the negative-time and ±120 s window checks.
fn find_auth_user(
    users: &[VmessUser],
    auth_id: &[u8; AUTH_ID_LEN],
    now: i64,
) -> Result<usize, ProxyError> {
    let mut matched: Option<(usize, AuthIdData)> = None;
    for (index, user) in users.iter().enumerate() {
        let key = user.cmd_key();
        if let Ok(data) = decode_auth_id(&key, auth_id) {
            matched = Some((index, data));
        }
    }
    let Some((index, data)) = matched else {
        return Err(ProxyError::Authentication);
    };
    validate_auth_id_time(data.time, now)?;
    Ok(index)
}

async fn read_exact_header<S>(stream: &mut S, buffer: &mut [u8]) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(VmessError::Truncated.into())
        }
        Err(error) => Err(error.into()),
    }
}
