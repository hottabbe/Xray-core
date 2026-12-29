//! Asynchronous legacy Shadowsocks AEAD server handler.
//!
//! The handler works on an already accepted stream (plain TCP, or a stream
//! wrapped in TLS/REALITY by the transport layer) and implements Go
//! `proxy/shadowsocks/server.go` for TCP:
//!
//! 1. Read the client salt and AEAD chunks incrementally under the handshake
//!    timeout, trying every configured user's method/key until one
//!    authenticates the first chunk (Go single-port multi-user validator).
//! 2. Decode the SOCKS destination address and preserve payload that arrived
//!    in the same chunk as early data.
//! 3. Dial the target through [`Connector`], lazily emit the server salt with
//!    the first response chunk, and relay both directions with half-close.
//!
//! UDP is deferred to a later track.

use std::{io, sync::Arc};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use xrustcore_net::Destination;

use super::async_io::{AeadReadHalf, AeadWriteHalf};
use super::config::ShadowsocksServerConfig;
use super::{
    AeadStreamReader, DecodedTcpRequest, ShadowsocksError, TAG_LEN, decode_tcp_request_header,
};
use crate::{Connector, ProxyError, timed};

/// Conservative upper bound for buffered request-header ciphertext.
///
/// A valid first chunk is at most `salt (32) + 18 + 65519 + 16` bytes; an
/// address split across several chunks adds at most 259 small chunks.
pub const MAX_REQUEST_HEADER_LEN: usize = 128 * 1024;

const READ_CHUNK_LEN: usize = 4096;
const LENGTH_BLOCK_LEN: usize = 2 + TAG_LEN;

/// Handles one legacy Shadowsocks AEAD TCP client connection.
///
/// Listener ownership and per-connection task management stay with the
/// caller (or use [`serve_shadowsocks`]); dropping the returned future closes
/// both streams and cancels any in-flight dial. Per-connection errors close
/// the stream without sending a protocol error response, matching Go.
pub async fn handle_shadowsocks<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &ShadowsocksServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    if config.users.is_empty() {
        return Err(ProxyError::Authentication);
    }

    let header = timed(
        config.handshake_timeout,
        "Shadowsocks handshake",
        read_request_header(&mut stream, config),
    )
    .await?;

    let user = config
        .users
        .get(header.user_index)
        .ok_or(ProxyError::Authentication)?;

    let target = timed(
        config.handshake_timeout,
        "dial",
        connector.connect(header.destination),
    )
    .await?;

    let salt = random_salt(user.method.iv_len())?;
    let (client_read_half, client_write_half) = tokio::io::split(stream);
    let mut client_reader = AeadReadHalf::new_server(
        client_read_half,
        user.method,
        user.master_key().to_vec(),
        header.reader,
        header.pending_ciphertext,
    );
    let mut client_writer =
        AeadWriteHalf::new_server(client_write_half, user.method, user.master_key(), salt)?;

    let (target_read_half, target_write_half) = tokio::io::split(target);
    let mut target_reader = target_read_half;
    let mut target_writer = target_write_half;
    let early_data = header.early_data;

    timed(config.relay_timeout, "relay", async {
        if !early_data.is_empty() {
            target_writer.write_all(&early_data).await?;
            target_writer.flush().await?;
        }

        let client_to_target = async {
            let mut buffer = [0u8; 16 * 1024];
            loop {
                let read = client_reader.read(&mut buffer).await?;
                if read == 0 {
                    target_writer.shutdown().await?;
                    return Ok::<(), ProxyError>(());
                }
                target_writer.write_all(&buffer[..read]).await?;
            }
        };

        let target_to_client = async {
            let mut buffer = [0u8; 16 * 1024];
            loop {
                let read = target_reader.read(&mut buffer).await?;
                if read == 0 {
                    client_writer.shutdown().await?;
                    return Ok::<(), ProxyError>(());
                }
                client_writer.write_all(&buffer[..read]).await?;
            }
        };

        tokio::try_join!(client_to_target, target_to_client)?;
        Ok::<(), ProxyError>(())
    })
    .await
}

/// Accepts TCP connections on `listener` and serves each with
/// [`handle_shadowsocks`].
///
/// Per-connection handler errors are dropped (the connection is closed).
/// Dropping the returned future aborts all spawned connection tasks and stops
/// accepting. Only listener accept errors terminate the loop.
pub async fn serve_shadowsocks<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: Arc<ShadowsocksServerConfig>,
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
                    let _ = handle_shadowsocks(stream, connector, &config).await;
                });
            }
            Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {
                // Connection handlers report errors by closing the stream;
                // join errors cannot occur without a panic in a handler.
            }
        }
    }
}

struct HeaderOutcome {
    user_index: usize,
    destination: Destination,
    early_data: Vec<u8>,
    reader: AeadStreamReader,
    pending_ciphertext: Vec<u8>,
}

enum HeaderScan {
    Success {
        user_index: usize,
        payload_len: usize,
    },
    Invalid {
        error: ShadowsocksError,
    },
    NeedMore,
    AuthenticationFailed,
}

fn scan_header(users: &[super::ShadowsocksUser], buffer: &[u8]) -> HeaderScan {
    let mut need_more = false;
    let mut matched: Option<(usize, usize)> = None;
    let mut invalid: Option<ShadowsocksError> = None;

    for (index, user) in users.iter().enumerate() {
        let iv_len = user.method.iv_len();
        let length_block_start = iv_len;
        let minimum = length_block_start.saturating_add(LENGTH_BLOCK_LEN);
        if buffer.len() < minimum {
            need_more = true;
            continue;
        }
        let Some(salt) = buffer.get(..iv_len) else {
            need_more = true;
            continue;
        };
        let Some(length_input) = buffer.get(length_block_start..) else {
            need_more = true;
            continue;
        };
        let reader = match AeadStreamReader::new(user.method, user.master_key(), salt) {
            Ok(reader) => reader,
            Err(_) => continue,
        };
        match reader.peek_chunk_payload_len(length_input) {
            Ok(Some(payload_len)) => {
                if matched.is_none() {
                    matched = Some((index, payload_len));
                }
            }
            Ok(None) => {
                if invalid.is_none() {
                    invalid = Some(ShadowsocksError::Truncated);
                }
            }
            Err(ShadowsocksError::Authentication) => {}
            Err(error) => {
                if invalid.is_none() {
                    invalid = Some(error);
                }
            }
        }
    }

    if let Some((user_index, payload_len)) = matched {
        HeaderScan::Success {
            user_index,
            payload_len,
        }
    } else if let Some(error) = invalid {
        HeaderScan::Invalid { error }
    } else if need_more {
        HeaderScan::NeedMore
    } else {
        HeaderScan::AuthenticationFailed
    }
}

async fn read_request_header<S>(
    stream: &mut S,
    config: &ShadowsocksServerConfig,
) -> Result<HeaderOutcome, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let users = &config.users;
    let mut buffer = Vec::new();
    let mut eof = false;

    loop {
        match scan_header(users, &buffer) {
            HeaderScan::Success {
                user_index,
                payload_len,
            } => {
                let user = users.get(user_index).ok_or(ProxyError::Authentication)?;
                let iv_len = user.method.iv_len();
                let total = iv_len
                    .checked_add(LENGTH_BLOCK_LEN)
                    .and_then(|value| value.checked_add(payload_len))
                    .and_then(|value| value.checked_add(TAG_LEN))
                    .ok_or(ShadowsocksError::Truncated)?;
                if buffer.len() >= total {
                    match decode_tcp_request_header(user.method, user.master_key(), &buffer) {
                        Ok(DecodedTcpRequest {
                            destination,
                            early_data,
                            consumed,
                            reader,
                        }) => {
                            let pending_ciphertext =
                                buffer.get(consumed..).unwrap_or_default().to_vec();
                            return Ok(HeaderOutcome {
                                user_index,
                                destination,
                                early_data,
                                reader,
                                pending_ciphertext,
                            });
                        }
                        Err(ShadowsocksError::Truncated) => {
                            if eof {
                                return Err(ShadowsocksError::Truncated.into());
                            }
                        }
                        Err(error) => return Err(error.into()),
                    }
                } else if eof {
                    return Err(ShadowsocksError::Truncated.into());
                }
            }
            HeaderScan::Invalid { error } => return Err(error.into()),
            HeaderScan::AuthenticationFailed => return Err(ProxyError::Authentication),
            HeaderScan::NeedMore => {
                if eof {
                    return Err(ShadowsocksError::Truncated.into());
                }
            }
        }

        if buffer.len() >= MAX_REQUEST_HEADER_LEN {
            return Err(ShadowsocksError::Truncated.into());
        }
        let mut scratch = [0u8; READ_CHUNK_LEN];
        let read = stream.read(&mut scratch).await?;
        if read == 0 {
            eof = true;
        } else {
            buffer.extend_from_slice(&scratch[..read]);
        }
    }
}

fn random_salt(length: usize) -> Result<Vec<u8>, ProxyError> {
    let mut salt = vec![0u8; length];
    getrandom::fill(&mut salt).map_err(|error| ProxyError::Io(io::Error::other(error)))?;
    Ok(salt)
}
