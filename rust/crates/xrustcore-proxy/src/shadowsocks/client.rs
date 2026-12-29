//! Asynchronous legacy Shadowsocks AEAD client helpers.
//!
//! [`connect_shadowsocks`] writes the clear salt, encrypted SOCKS destination
//! and optional early data over an already connected stream, then returns a
//! [`ShadowsocksStream`] that transparently encrypts writes and decrypts
//! reads. The server salt is read lazily on the first read so client-first
//! protocols (and Go servers that emit the response salt only with the first
//! response chunk) do not deadlock.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use xrustcore_net::{Destination, Network};

use super::async_io::{AeadReadHalf, AeadWriteHalf};
use super::config::ShadowsocksClientConfig;
use super::{LegacyMethod, encode_tcp_request_header};
use crate::{ProxyError, timed};

/// Async encrypted legacy Shadowsocks stream returned by the connect helpers.
///
/// Writes are split into AEAD chunks of at most 8174 bytes; reads decrypt the
/// server's salt and chunk stream lazily. Dropping the stream closes the
/// underlying transport.
pub struct ShadowsocksStream<S> {
    read: AeadReadHalf<ReadHalf<S>>,
    write: AeadWriteHalf<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShadowsocksStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.read).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ShadowsocksStream<S> {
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

/// Performs a legacy Shadowsocks AEAD TCP handshake with default timeouts.
///
/// `password` is hashed with the method's key derivation; only TCP targets are
/// supported. The request header and optional early data are written under the
/// default 20-second handshake budget.
pub async fn connect_shadowsocks<S>(
    stream: S,
    method: LegacyMethod,
    password: &str,
    target: Destination,
) -> Result<ShadowsocksStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let config = ShadowsocksClientConfig::from_password(method, password.as_bytes());
    connect_shadowsocks_with_config(stream, &config, target).await
}

/// Like [`connect_shadowsocks`], but includes `early_data` as encrypted
/// payload chunks in the same initial write as the request header.
pub async fn connect_shadowsocks_with_early_data<S>(
    stream: S,
    method: LegacyMethod,
    password: &str,
    target: Destination,
    early_data: &[u8],
) -> Result<ShadowsocksStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let config = ShadowsocksClientConfig::from_password(method, password.as_bytes());
    connect_shadowsocks_with_config_and_early_data(stream, &config, target, early_data).await
}

/// Performs a legacy Shadowsocks AEAD TCP handshake using a client config.
pub async fn connect_shadowsocks_with_config<S>(
    stream: S,
    config: &ShadowsocksClientConfig,
    target: Destination,
) -> Result<ShadowsocksStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    connect_shadowsocks_with_config_and_early_data(stream, config, target, &[]).await
}

/// Like [`connect_shadowsocks_with_config`], but includes `early_data` in the
/// initial encrypted write.
pub async fn connect_shadowsocks_with_config_and_early_data<S>(
    mut stream: S,
    config: &ShadowsocksClientConfig,
    target: Destination,
    early_data: &[u8],
) -> Result<ShadowsocksStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    match target.network {
        Network::Tcp => {}
        Network::Udp => return Err(ProxyError::Unsupported("Shadowsocks UDP")),
        Network::Unix => return Err(ProxyError::Unsupported("Shadowsocks Unix destination")),
    }

    let salt = random_salt(config.method.iv_len())?;
    let mut wire = Vec::new();
    let mut writer = encode_tcp_request_header(
        config.method,
        config.master_key(),
        &salt,
        &target,
        &mut wire,
    )?;
    if !early_data.is_empty() {
        writer.seal_data(early_data, &mut wire)?;
    }

    timed(config.handshake_timeout, "Shadowsocks request", async {
        stream.write_all(&wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await?;

    let (read_half, write_half) = split(stream);
    let read = AeadReadHalf::new_client(read_half, config.method, config.master_key().to_vec());
    let write = AeadWriteHalf::new_client(write_half, writer);
    Ok(ShadowsocksStream { read, write })
}

fn random_salt(length: usize) -> Result<Vec<u8>, ProxyError> {
    let mut salt = vec![0u8; length];
    getrandom::fill(&mut salt).map_err(|error| ProxyError::Io(io::Error::other(error)))?;
    Ok(salt)
}
