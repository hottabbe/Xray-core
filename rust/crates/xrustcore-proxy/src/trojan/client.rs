//! Asynchronous Trojan client handshake helpers.
//!
//! [`connect_trojan`] sends a TCP Trojan request header over an already
//! connected stream (plain TCP, or a stream wrapped in TLS/REALITY outside
//! this crate) and returns that stream for payload traffic. Trojan has no
//! server response header, so no response read is needed: server-first
//! protocols and early data both work without buffering.

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xrustcore_net::{Destination, Network};

use super::config::TrojanClientConfig;
use super::{RequestHeader, TrojanCommand, encode_request_header};
use crate::{ProxyError, timed};

/// Performs the Trojan TCP handshake over an already connected stream.
///
/// Encodes and writes
/// `hash[56] || CRLF || 0x01 || SOCKS address/port || CRLF` for `target`,
/// flushes it under [`TrojanClientConfig::handshake_timeout`], and returns the
/// same stream so the caller can send and receive payload bytes.
///
/// Only TCP destinations are supported. UDP (`0x03`) and Unix destinations
/// return [`ProxyError::Unsupported`] before writing any bytes.
pub async fn connect_trojan<S>(
    stream: S,
    config: &TrojanClientConfig,
    target: Destination,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    connect_trojan_with_early_data(stream, config, target, &[]).await
}

/// Like [`connect_trojan`], but writes `early_data` in the same buffer as the
/// request header so client-first payloads can be sent in one write.
///
/// The target network/address is validated and the header encoded before any
/// byte is written; unsupported targets or encoding errors leave `stream`
/// unmodified and return an error.
pub async fn connect_trojan_with_early_data<S>(
    mut stream: S,
    config: &TrojanClientConfig,
    target: Destination,
    early_data: &[u8],
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    match target.network {
        Network::Tcp => {}
        Network::Udp => return Err(ProxyError::Unsupported("Trojan UDP")),
        Network::Unix => return Err(ProxyError::Unsupported("Trojan Unix destination")),
    }

    let header = RequestHeader {
        hash: config.user.hash,
        command: TrojanCommand::Tcp,
        destination: target,
    };
    let mut wire = Vec::with_capacity(64 + 2 + 1 + 1 + 16 + 2 + 2 + early_data.len());
    encode_request_header(&header, &mut wire)?;
    wire.extend_from_slice(early_data);

    timed(config.handshake_timeout, "Trojan request", async {
        stream.write_all(&wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await?;
    Ok(stream)
}
