//! Extension point for stream security handshakes.

use std::{fmt, str::FromStr};

use xrustcore_core::async_trait;

use crate::{BoxStream, DialContext, ListenContext, TransportError};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SecurityType {
    #[default]
    None,
    Tls,
    Reality,
}

impl SecurityType {
    /// Full protobuf name used in StreamConfig and TypedMessage.
    pub const fn proto_name(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Tls => Some("xray.transport.internet.tls.Config"),
            Self::Reality => Some("xray.transport.internet.reality.Config"),
        }
    }
}

impl FromStr for SecurityType {
    type Err = TransportError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "" | "none" => Ok(Self::None),
            "tls" => Ok(Self::Tls),
            "reality" => Ok(Self::Reality),
            _ if Some(name) == Self::Tls.proto_name() => Ok(Self::Tls),
            _ if Some(name) == Self::Reality.proto_name() => Ok(Self::Reality),
            _ => Err(TransportError::UnknownSecurity(name.to_owned())),
        }
    }
}

impl fmt::Display for SecurityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Tls => "tls",
            Self::Reality => "reality",
        })
    }
}

/// Consumes the underlying stream and returns a stream after the handshake.
/// A transport integrating this layer must apply its handshake deadline and
/// cancellation while waiting for these futures. RAW does not integrate a
/// security layer yet.
#[async_trait]
pub trait SecurityLayer: Send + Sync {
    fn security_type(&self) -> SecurityType;

    async fn connect(
        &self,
        stream: BoxStream,
        ctx: &DialContext,
    ) -> Result<BoxStream, TransportError>;

    async fn accept(
        &self,
        stream: BoxStream,
        ctx: &ListenContext,
    ) -> Result<BoxStream, TransportError>;
}
