//! Asynchronous plain VLESS TCP server handler.
//!
//! This handler implements the non-Vision, non-encrypted VLESS TCP path over
//! an already accepted stream. TLS/REALITY transports wrap the stream outside
//! this module, matching the Go inbound where the stream transport is layered
//! below the proxy protocol.

use std::{sync::Arc, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use xrustcore_net::AddressError;

use super::{
    Addons, MAX_ADDONS_LEN, RequestCommand, RequestHeader, ResponseHeader, VLESS_VERSION,
    VlessError, decode_request_header, encode_response_header, uuid::Uuid,
};
use crate::{Connector, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT, ProxyError, timed};

/// Maximum encoded size of a plain VLESS request header.
///
/// version (1) + UUID (16) + Addons length (1) + Addons (255) + command (1) +
/// port (2) + address type (1) + domain length (1) + domain (255) = 533 bytes.
pub const MAX_REQUEST_HEADER_LEN: usize = 1 + 16 + 1 + MAX_ADDONS_LEN + 1 + 2 + 1 + 1 + 255;

/// A configured VLESS user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessUser {
    /// Configured 16-byte user UUID.
    pub id: Uuid,
    /// Optional flow. Only `None` or an empty string is supported in plain VLESS.
    pub flow: Option<String>,
    /// Optional account email label.
    pub email: Option<String>,
    /// User policy level.
    pub level: u32,
}

impl VlessUser {
    /// Creates a user with no flow, no email and level zero.
    pub fn new(id: Uuid) -> Self {
        Self {
            id,
            flow: None,
            email: None,
            level: 0,
        }
    }

    /// Sets the configured flow.
    pub fn with_flow(mut self, flow: impl Into<String>) -> Self {
        self.flow = Some(flow.into());
        self
    }

    /// Sets the account email label.
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Sets the policy level.
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    /// Reports whether a wire UUID matches this user like Go's validator.
    ///
    /// Go keys users by [`Uuid::processed`], which ignores bytes 6 and 7 of
    /// the UUID; those bytes carry `VlessRoute` on the wire.
    pub fn matches(&self, sent: &Uuid) -> bool {
        self.id.processed() == sent.processed()
    }

    fn has_plain_flow(&self) -> bool {
        self.flow.as_deref().is_none_or(str::is_empty)
    }
}

/// Configuration for [`handle_vless`].
#[derive(Clone, Debug)]
pub struct VlessServerConfig {
    /// Accepted users. Later entries win when processed UUID keys collide,
    /// matching Go's map-backed `MemoryValidator`.
    pub users: Vec<VlessUser>,
    /// Budget for request parsing, dialing the target, and writing the
    /// response header; each stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Maximum total relay time, including after a half-close.
    pub relay_timeout: Duration,
}

impl Default for VlessServerConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
        }
    }
}

impl VlessServerConfig {
    /// Creates a configuration with the given users and default timeouts.
    pub fn new(users: impl IntoIterator<Item = VlessUser>) -> Self {
        Self {
            users: users.into_iter().collect(),
            ..Self::default()
        }
    }
}

/// Handles one plain VLESS TCP client connection.
///
/// The request header is parsed incrementally under `handshake_timeout`,
/// including any payload arriving in the same read. After user, flow and
/// command validation the target is dialed through `connector`, the VLESS
/// response header is sent, and the remaining bytes plus the bidirectional
/// stream are relayed under `relay_timeout`.
///
/// Only the TCP command with an empty flow is implemented. UDP, Mux, Rvs and
/// all non-empty flows are rejected before dialing. Drop the future to cancel
/// the session; both streams are then closed and no background tasks remain.
pub async fn handle_vless<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &VlessServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    let (request, user, early_data) = timed(
        config.handshake_timeout,
        "VLESS handshake",
        read_request_header(&mut stream, &config.users),
    )
    .await?;

    if !request.addons.flow.is_empty() || !user.has_plain_flow() {
        return Err(ProxyError::Unsupported("VLESS flow"));
    }
    match request.command {
        RequestCommand::Tcp => {}
        RequestCommand::Udp => return Err(ProxyError::Unsupported("VLESS UDP")),
        RequestCommand::Mux => return Err(ProxyError::Unsupported("VLESS mux")),
        RequestCommand::Rvs => return Err(ProxyError::Unsupported("VLESS reverse")),
    }

    let mut target = timed(
        config.handshake_timeout,
        "dial",
        connector.connect(request.destination),
    )
    .await?;

    let mut response_wire = Vec::with_capacity(2);
    encode_response_header(
        &ResponseHeader {
            version: VLESS_VERSION,
            addons: Addons::default(),
        },
        &mut response_wire,
    )?;
    timed(config.handshake_timeout, "VLESS response", async {
        stream.write_all(&response_wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await?;

    timed(config.relay_timeout, "relay", async {
        if !early_data.is_empty() {
            target.write_all(&early_data).await?;
            target.flush().await?;
        }
        copy_bidirectional(&mut stream, &mut target).await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

async fn read_request_header<'a, S>(
    stream: &mut S,
    users: &'a [VlessUser],
) -> Result<(RequestHeader, &'a VlessUser, Vec<u8>), ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(MAX_REQUEST_HEADER_LEN);
    let mut chunk = [0u8; 128];
    loop {
        // Match Go's DecodeRequestHeader order: validate the user as soon as
        // the version and 16-byte UUID are present, before reading the rest.
        if buffer.first() == Some(&VLESS_VERSION)
            && let Some(id) = buffer.get(1..17)
        {
            let raw: [u8; 16] = id.try_into().map_err(|_| VlessError::Truncated)?;
            let sent = Uuid::from_bytes(raw);
            if !users.iter().any(|user| user.matches(&sent)) {
                return Err(ProxyError::Authentication);
            }
        }
        match decode_request_header(&buffer) {
            Ok((header, consumed)) => {
                let user = users
                    .iter()
                    .rev()
                    .find(|user| user.matches(&header.uuid))
                    .ok_or(ProxyError::Authentication)?;
                let early_data = buffer.get(consumed..).unwrap_or_default().to_vec();
                return Ok((header, user, early_data));
            }
            Err(error) if is_incomplete(&error) => {
                if buffer.len() >= MAX_REQUEST_HEADER_LEN {
                    return Err(VlessError::Truncated.into());
                }
                let limit = (MAX_REQUEST_HEADER_LEN - buffer.len()).min(chunk.len());
                let read = stream.read(&mut chunk[..limit]).await?;
                if read == 0 {
                    return Err(VlessError::Truncated.into());
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn is_incomplete(error: &VlessError) -> bool {
    matches!(
        error,
        VlessError::Truncated | VlessError::Address(AddressError::Truncated)
    )
}
