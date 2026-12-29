//! Outbound helpers for streams opened by the Hysteria transport.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use xrustcore_net::{Destination, Network};

use super::{
    HysteriaClientConfig, HysteriaError, HysteriaUdpSession, net_addr,
    protocol::{read_tcp_response, write_tcp_request},
};
use crate::{BoxStream, ProxyError, timed};

/// Complete a TCP handshake and return the same stream at the first data byte.
pub async fn connect_hysteria<S>(
    stream: S,
    config: &HysteriaClientConfig,
    target: Destination,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_hysteria_with_early_data(stream, config, target, &[]).await
}

/// Send a client-first payload while reading the response, as in Go's
/// concurrent upload/download. No data is replayed on rejection.
pub async fn connect_hysteria_with_early_data<S>(
    mut stream: S,
    config: &HysteriaClientConfig,
    target: Destination,
    early_data: &[u8],
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let addr = net_addr(&target, Network::Tcp)?;
    timed(config.handshake_timeout, "Hysteria handshake", async {
        write_tcp_request(&mut stream, &addr).await?;
        if early_data.is_empty() {
            check_response(&mut stream).await?;
        } else {
            let (mut reader, mut writer) = tokio::io::split(&mut stream);
            tokio::try_join!(check_response(&mut reader), async {
                writer.write_all(early_data).await?;
                writer.flush().await
            })?;
        }
        Ok(())
    })
    .await?;
    Ok(stream)
}

async fn check_response(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let response = read_tcp_response(reader).await?;
    if !response.is_ok() {
        return Err(HysteriaError::Rejected {
            status: response.status,
            message: String::from_utf8_lossy(&response.message).into_owned(),
        }
        .into());
    }
    Ok(())
}

/// Wrap a stream dialed with `DialContext.hysteria_datagram = true`.
/// UDP has no handshake: the first packet carries the destination.
pub fn connect_hysteria_udp(
    stream: BoxStream,
    target: Destination,
) -> Result<HysteriaUdpSession, ProxyError> {
    HysteriaUdpSession::new(stream, target)
}
