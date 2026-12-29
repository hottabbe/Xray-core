//! Asynchronous plain VLESS client handshake helper.
//!
//! [`connect_vless`] works on an already connected stream (plain TCP, or TCP
//! wrapped in TLS/REALITY outside this crate). It writes one plain VLESS TCP
//! request header, verifies the server response header and returns the same
//! stream ready for application payload.

use std::{io, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xrustcore_net::{Destination, Network};

use super::{
    Addons, RequestCommand, RequestHeader, VLESS_VERSION, VlessError, decode_response_header,
    encode_request_header, server::VlessUser, uuid::Uuid,
};
use crate::{DEFAULT_HANDSHAKE_TIMEOUT, ProxyError, timed};

/// Client configuration for a plain VLESS connection.
#[derive(Clone, Debug)]
pub struct VlessClientConfig {
    /// User credentials. Only an empty flow is supported by this helper.
    pub user: VlessUser,
    /// Budget for writing the request header and for reading the response
    /// header; each stage receives this budget separately.
    pub handshake_timeout: Duration,
}

impl Default for VlessClientConfig {
    fn default() -> Self {
        Self {
            user: VlessUser::new(Uuid::from_bytes([0; 16])),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

impl VlessClientConfig {
    /// Creates a configuration for the given user ID with default timeout.
    pub fn new(id: Uuid) -> Self {
        Self {
            user: VlessUser::new(id),
            ..Self::default()
        }
    }

    /// Sets the handshake stage budget.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }
}

/// Performs the plain VLESS handshake over an already connected stream.
///
/// Sends a TCP request header for `target` with the configured UUID and no
/// flow, then reads and validates the VLESS response version and Addons.
/// Partial reads are handled with exact-length reads, so bytes following the
/// response header remain in `stream` for the caller.
///
/// Only a TCP destination with an empty user flow is supported. Unsupported
/// targets or flows return an error before any bytes are written.
pub async fn connect_vless<S>(
    mut stream: S,
    config: &VlessClientConfig,
    target: Destination,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if config
        .user
        .flow
        .as_deref()
        .is_some_and(|flow| !flow.is_empty())
    {
        return Err(ProxyError::Unsupported("VLESS flow"));
    }
    match target.network {
        Network::Tcp => {}
        Network::Udp => return Err(ProxyError::Unsupported("VLESS UDP")),
        Network::Unix => return Err(ProxyError::Unsupported("VLESS Unix destination")),
    }

    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: config.user.id,
        addons: Addons::default(),
        command: RequestCommand::Tcp,
        destination: target,
    };
    let mut request_wire = Vec::new();
    encode_request_header(&header, &mut request_wire)?;

    timed(config.handshake_timeout, "VLESS request", async {
        stream.write_all(&request_wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await?;

    timed(
        config.handshake_timeout,
        "VLESS response",
        read_response_header(&mut stream),
    )
    .await?;
    Ok(stream)
}

async fn read_response_header<S>(stream: &mut S) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut version = [0u8; 1];
    read_exact_vless(stream, &mut version).await?;
    if version[0] != VLESS_VERSION {
        return Err(VlessError::VersionMismatch {
            expected: VLESS_VERSION,
            actual: version[0],
        }
        .into());
    }

    let mut addons_len = [0u8; 1];
    read_exact_vless(stream, &mut addons_len).await?;
    let length = usize::from(addons_len[0]);
    let mut wire = Vec::with_capacity(2 + length);
    wire.push(version[0]);
    wire.push(addons_len[0]);
    if length > 0 {
        let start = wire.len();
        wire.resize(start + length, 0);
        read_exact_vless(stream, &mut wire[start..]).await?;
    }

    let (response, _) = decode_response_header(&wire, VLESS_VERSION)?;
    if length > 0 || !response.addons.flow.is_empty() || !response.addons.seed.is_empty() {
        return Err(ProxyError::Unsupported("VLESS response addons"));
    }
    Ok(())
}

async fn read_exact_vless<S>(stream: &mut S, buffer: &mut [u8]) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(VlessError::Truncated.into())
        }
        Err(error) => Err(error.into()),
    }
}
