//! SOCKS4/4a client helpers over an already connected stream.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xrustcore_net::{Address, Destination, Network, Port};

use super::{Socks4Command, Socks4Request, SocksError, decode_socks4_reply, encode_socks4_request};
use crate::{ProxyError, timed};

const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(20);
const SOCKS4_REPLY_LEN: usize = 8;

/// Connects through an already opened SOCKS4/4a stream.
///
/// IPv4 destinations use SOCKS4, domains use the SOCKS4a marker. The request is
/// encoded with [`encode_socks4_request`], written and flushed, then the 8-byte
/// reply is read without over-reading any server-first tunnel data. The same
/// stream is returned on success.
pub async fn connect_socks4<S>(
    stream: S,
    destination: &Destination,
    user_id: &str,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_socks4_with_timeout(stream, destination, user_id, DEFAULT_CLIENT_TIMEOUT).await
}

/// Same as [`connect_socks4`] with explicit request/reply budgets.
pub async fn connect_socks4_with_timeout<S>(
    mut stream: S,
    destination: &Destination,
    user_id: &str,
    timeout: Duration,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = Socks4Request {
        command: Socks4Command::Connect,
        destination: destination.clone(),
        user_id: user_id.to_owned(),
    };
    let mut wire = Vec::with_capacity(16 + destination.address.to_string().len());
    encode_socks4_request(&request, &mut wire)?;

    timed(timeout, "SOCKS4 request", async {
        stream.write_all(&wire).await?;
        stream.flush().await?;
        Ok(())
    })
    .await?;

    let mut reply = [0u8; SOCKS4_REPLY_LEN];
    timed(timeout, "SOCKS4 reply", async {
        stream.read_exact(&mut reply).await?;
        Ok(())
    })
    .await?;
    let (reply, consumed) = decode_socks4_reply(&reply)?;
    if consumed != SOCKS4_REPLY_LEN {
        return Err(ProxyError::InvalidMessage("trailing SOCKS4 reply bytes"));
    }
    if !reply.code.is_granted() {
        return Err(SocksError::Socks4Rejected(reply.code).into());
    }
    Ok(stream)
}

/// Connects to a domain through SOCKS4a.
///
/// The domain is sent verbatim after the `0.0.0.1` marker following the user id.
pub async fn connect_socks4a<S>(
    stream: S,
    domain: &str,
    port: Port,
    user_id: &str,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_socks4a_with_timeout(stream, domain, port, user_id, DEFAULT_CLIENT_TIMEOUT).await
}

/// Same as [`connect_socks4a`] with explicit request/reply budgets.
pub async fn connect_socks4a_with_timeout<S>(
    stream: S,
    domain: &str,
    port: Port,
    user_id: &str,
    timeout: Duration,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let address = Address::parse_host(domain).map_err(SocksError::from)?;
    let destination = Destination::new(Network::Tcp, address, port).map_err(SocksError::from)?;
    connect_socks4_with_timeout(stream, &destination, user_id, timeout).await
}
