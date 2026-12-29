//! Asynchronous Shadowsocks 2022 (SIP022) client helpers.
//!
//! [`connect_shadowsocks_2022`] sends the client salt, optional EIH blocks,
//! fixed/variable request header and optional early data over an already
//! connected stream, then returns a [`Shadowsocks2022Stream`] that transparently
//! encrypts writes and decrypts reads. The server response header is read and
//! validated lazily on the first read so client-first protocols and Go servers
//! using lazy `ServerStreamWriter` responses cannot deadlock.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use xrustcore_net::{Destination, Network};

use super::async_io::{StreamReadHalf, StreamWriteHalf};
use super::config::Shadowsocks2022ClientConfig;
use super::{CipherMethod, MAX_PADDING_LENGTH, Shadowsocks2022Error, encode_client_request};
use crate::{ProxyError, timed};

/// Async encrypted Shadowsocks 2022 stream returned by the connect helpers.
///
/// Writes are encrypted as stream chunks (up to 65535 bytes each); reads
/// lazily validate the server response header and initial payload before
/// decrypting subsequent chunks. Dropping the stream closes the transport.
pub struct Shadowsocks2022Stream<S> {
    read: StreamReadHalf<ReadHalf<S>>,
    write: StreamWriteHalf<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Shadowsocks2022Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.read).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Shadowsocks2022Stream<S> {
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

/// Performs a Shadowsocks 2022 TCP handshake with default timeouts.
///
/// `key` is a base64 or raw PSK string, or a colon-separated list for
/// multi-user/relay chains (`<identity_psk>:<user_psk>`; the last key is the
/// final destination PSK). Only TCP targets are supported.
pub async fn connect_shadowsocks_2022<S>(
    stream: S,
    method: CipherMethod,
    key: &str,
    target: Destination,
) -> Result<Shadowsocks2022Stream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let config = Shadowsocks2022ClientConfig::from_key(method, key)?;
    connect_shadowsocks_2022_with_config(stream, &config, target).await
}

/// Like [`connect_shadowsocks_2022`], but places `early_data` inside the
/// variable request header (SIP022 initial payload).
pub async fn connect_shadowsocks_2022_with_early_data<S>(
    stream: S,
    method: CipherMethod,
    key: &str,
    target: Destination,
    early_data: &[u8],
) -> Result<Shadowsocks2022Stream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let config = Shadowsocks2022ClientConfig::from_key(method, key)?;
    connect_shadowsocks_2022_with_config_and_early_data(stream, &config, target, early_data).await
}

/// Performs a Shadowsocks 2022 TCP handshake using a client config.
pub async fn connect_shadowsocks_2022_with_config<S>(
    stream: S,
    config: &Shadowsocks2022ClientConfig,
    target: Destination,
) -> Result<Shadowsocks2022Stream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    connect_shadowsocks_2022_with_config_and_early_data(stream, config, target, &[]).await
}

/// Like [`connect_shadowsocks_2022_with_config`], but includes `early_data` in
/// the variable request header.
pub async fn connect_shadowsocks_2022_with_config_and_early_data<S>(
    mut stream: S,
    config: &Shadowsocks2022ClientConfig,
    target: Destination,
    early_data: &[u8],
) -> Result<Shadowsocks2022Stream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    match target.network {
        Network::Tcp => {}
        Network::Udp => return Err(ProxyError::Unsupported("Shadowsocks 2022 UDP")),
        Network::Unix => {
            return Err(ProxyError::Unsupported("Shadowsocks 2022 Unix destination"));
        }
    }

    let method = config.method();
    let salt_len = method.key_salt_length();
    let client_salt = random_bytes(salt_len)?;
    let timestamp = current_timestamp_secs()?;
    let padding_len = if early_data.len() < MAX_PADDING_LENGTH {
        let value = getrandom::u32().map_err(|error| ProxyError::Io(io::Error::other(error)))?;
        (value as usize % MAX_PADDING_LENGTH) + 1
    } else {
        0
    };
    let padding = vec![0u8; padding_len];

    let mut wire = Vec::new();
    let writer = encode_client_request(
        method,
        config.psk_list(),
        &target,
        &client_salt,
        timestamp,
        &padding,
        early_data,
        &mut wire,
    )?;
    let final_psk = config
        .final_psk()
        .ok_or(Shadowsocks2022Error::EmptyPskList)?
        .to_vec();

    timed(
        config.handshake_timeout,
        "Shadowsocks 2022 request",
        async {
            stream.write_all(&wire).await?;
            stream.flush().await?;
            Ok::<(), ProxyError>(())
        },
    )
    .await?;

    let (read_half, write_half) = split(stream);
    let read = StreamReadHalf::new_client(read_half, method, final_psk, client_salt);
    let write = StreamWriteHalf::new_client(write_half, writer);
    Ok(Shadowsocks2022Stream { read, write })
}

fn random_bytes(length: usize) -> Result<Vec<u8>, ProxyError> {
    let mut bytes = vec![0u8; length];
    getrandom::fill(&mut bytes).map_err(|error| ProxyError::Io(io::Error::other(error)))?;
    Ok(bytes)
}

fn current_timestamp_secs() -> Result<u64, ProxyError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| ProxyError::Io(io::Error::other(error)))
}
