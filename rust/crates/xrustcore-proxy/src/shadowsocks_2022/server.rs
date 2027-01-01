//! Asynchronous Shadowsocks 2022 (SIP022) TCP server handler.
//!
//! Implements Go `proxy/shadowsocks_2022/{inbound,inbound_multi,stream}.go`
//! for TCP:
//!
//! 1. Read the client salt, optional EIH (multi-user identity PSK lookup),
//!    fixed header (type/timestamp/variable header length) and variable header
//!    incrementally under the handshake timeout.
//! 2. Validate the ±30 second timestamp, authenticate the headers, parse the
//!    SOCKS destination and early data, and enforce the shared salt replay
//!    filter.
//! 3. Dial the target through [`Connector`], lazily emit the server response
//!    header with the first payload chunk (or header-only on shutdown), and
//!    relay both directions with half-close.
//!
//! Relay inbound, UDP and `SO_LINGER=0`/RST signalling are deferred to later
//! tracks.

use std::{
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, join};
use tokio::net::TcpListener;
use xrustcore_net::Destination;
use xrustcore_transport::PrefixedStream;

use super::async_io::{StreamReadHalf, StreamWriteHalf};
use super::config::Shadowsocks2022ServerConfig;
use super::{
    AEAD_TAG_SIZE, AES_BLOCK_SIZE, REQUEST_HEADER_FIXED_CHUNK_LENGTH, Shadowsocks2022Error,
    StreamReader, decode_client_fixed_header, decode_client_request, decrypt_eih,
};
use crate::{Connector, ProxyError, relay::copy_with_policy, timed};

const FIXED_CIPHER_LEN: usize = REQUEST_HEADER_FIXED_CHUNK_LENGTH + AEAD_TAG_SIZE;

/// Handles one Shadowsocks 2022 TCP client connection.
///
/// Listener ownership and per-connection task management stay with the caller
/// (or use [`serve_shadowsocks_2022`]); dropping the returned future closes
/// both streams and cancels any in-flight dial. Authentication, timestamp,
/// replay and header errors close the stream without a protocol response.
pub async fn handle_shadowsocks_2022<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &Shadowsocks2022ServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let now = current_timestamp_i64()?;
    let header = timed(
        config.handshake_timeout,
        "Shadowsocks 2022 handshake",
        read_request_header(&mut stream, config, now),
    )
    .await?;
    let lifecycle = header.lifecycle.clone();
    let relay = async move {
        connector.authenticated(header.email.as_deref(), header.level, None);

        let (client_read_half, client_write_half) = tokio::io::split(stream);
        let mut client_reader =
            StreamReadHalf::new_server(client_read_half, header.reader, Vec::new());
        let mut prefix = header.early_data;
        let target = timed(
            config.handshake_timeout,
            "dial",
            connector.connect_with_payload(header.destination, &mut client_reader, &mut prefix),
        )
        .await?;

        let client_writer = StreamWriteHalf::new_server(
            client_write_half,
            config.method(),
            header.psk,
            header.client_salt,
        );

        let client = PrefixedStream::new(prefix, join(client_reader, client_writer));
        copy_with_policy(
            client,
            target,
            connector.relay_policy(header.level),
            config.relay_timeout,
        )
        .await
    };
    match lifecycle {
        Some(lifecycle) => lifecycle.relay(relay).await,
        None => relay.await,
    }
}

/// Accepts TCP connections on `listener` and serves each with
/// [`handle_shadowsocks_2022`].
///
/// Per-connection handler errors are dropped (the connection is closed).
/// Dropping the returned future aborts all spawned connection tasks.
pub async fn serve_shadowsocks_2022<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: Arc<Shadowsocks2022ServerConfig>,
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
                    let _ = handle_shadowsocks_2022(stream, connector, &config).await;
                });
            }
            Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {
                // Per-connection errors are reported by closing the stream.
            }
        }
    }
}

struct Handshake {
    destination: Destination,
    early_data: Vec<u8>,
    reader: StreamReader,
    psk: Vec<u8>,
    client_salt: Vec<u8>,
    email: Option<String>,
    level: u32,
    lifecycle: Option<crate::account::AccountLifecycle>,
}

async fn read_exact_header<S>(stream: &mut S, buffer: &mut [u8]) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(Shadowsocks2022Error::PacketTooShort.into())
        }
        Err(error) => Err(ProxyError::Io(error)),
    }
}

async fn read_request_header<S>(
    stream: &mut S,
    config: &Shadowsocks2022ServerConfig,
    now: i64,
) -> Result<Handshake, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let method = config.method();
    let salt_len = method.key_salt_length();

    let single_psk = config.single_psk().map(Vec::from);
    let master_psk = config.master_psk().map(Vec::from);

    let (expected_psk, client_salt, email, level, lifecycle) = if let Some(psk) = single_psk {
        (
            psk,
            read_single_salt(stream, salt_len).await?,
            config.email().map(str::to_owned),
            config.level(),
            None,
        )
    } else if let Some(master) = master_psk {
        let salt = read_single_salt(stream, salt_len).await?;
        let mut eih = [0u8; AES_BLOCK_SIZE];
        read_exact_header(stream, &mut eih).await?;
        let hash = decrypt_eih(method, &master, &salt, &eih)?;
        let user = config
            .find_user(&hash)
            .ok_or(Shadowsocks2022Error::InvalidRequest)?;
        (
            user.psk().to_vec(),
            salt,
            user.email.clone(),
            user.level,
            Some(user.lifecycle.clone()),
        )
    } else {
        return Err(Shadowsocks2022Error::InvalidRequest.into());
    };

    let mut fixed_cipher = [0u8; FIXED_CIPHER_LEN];
    read_exact_header(stream, &mut fixed_cipher).await?;
    let fixed =
        decode_client_fixed_header(method, &expected_psk, &client_salt, &fixed_cipher, now)?;

    let mut var_cipher = vec![0u8; fixed.var_header_len + AEAD_TAG_SIZE];
    read_exact_header(stream, &mut var_cipher).await?;

    let mut full_request =
        Vec::with_capacity(client_salt.len() + fixed_cipher.len() + var_cipher.len());
    full_request.extend_from_slice(&client_salt);
    full_request.extend_from_slice(&fixed_cipher);
    full_request.extend_from_slice(&var_cipher);
    let decoded = decode_client_request(method, &expected_psk, &full_request, now)?;
    if decoded.consumed != full_request.len() {
        return Err(Shadowsocks2022Error::InvalidRequest.into());
    }
    if !config.check_and_record_salt(&decoded.salt, now) {
        return Err(ProxyError::Authentication);
    }

    Ok(Handshake {
        destination: decoded.destination,
        early_data: decoded.early_data,
        reader: decoded.reader,
        psk: expected_psk,
        client_salt: decoded.salt,
        email,
        level,
        lifecycle,
    })
}

async fn read_single_salt<S>(stream: &mut S, salt_len: usize) -> Result<Vec<u8>, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut salt = vec![0u8; salt_len];
    read_exact_header(stream, &mut salt).await?;
    Ok(salt)
}

fn current_timestamp_i64() -> Result<i64, ProxyError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| ProxyError::Io(io::Error::other(error)))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| ProxyError::InvalidMessage("system time out of range"))
}
