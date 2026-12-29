//! Outbound byte-stream interface and basic Freedom TCP connector.

use std::{io, time::Duration};

use async_trait::async_trait;
use tokio::io::AsyncRead;
use xrustcore_net::{Destination, DialOptions, SocketError, dial_tcp};

pub use xrustcore_transport::{AsyncStream, BoxStream};

pub use crate::vless::mux::ProxyMuxConnector;

/// Opens a stream to a logical destination. Dropping the future cancels the dial.
#[async_trait]
pub trait Connector: Send + Sync {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError>;

    /// Whether a tunnel must acknowledge the proxy handshake before dialing,
    /// so that a client waiting for the reply can send target traffic.
    fn inspects_payload(&self) -> bool {
        false
    }

    /// Dial with access to the decoded TCP uplink. A connector that reads any
    /// bytes must append them to `prefix`, which already contains read-ahead
    /// data from the handler. The caller replays the prefix during relay.
    async fn connect_with_payload(
        &self,
        dest: Destination,
        _uplink: &mut (dyn AsyncRead + Unpin + Send),
        _prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, ProxyError> {
        self.connect(dest).await
    }

    /// Dial for a plain HTTP request whose protocol is known by the handler.
    async fn connect_http(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        self.connect(dest).await
    }
}

/// Direct TCP dial via the system resolver and xrustcore-net.
#[derive(Clone, Debug)]
pub struct DirectConnector {
    /// Overall dial deadline, including resolution and address attempts.
    pub connect_timeout: Duration,
}

impl Default for DirectConnector {
    fn default() -> Self {
        Self {
            connect_timeout: DialOptions::default().connect_timeout,
        }
    }
}

#[async_trait]
impl Connector for DirectConnector {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        Ok(Box::new(dial_tcp(&dest, self.connect_timeout).await?))
    }
}

/// Errors returned by the standalone handlers and connectors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyError {
    #[error("proxy authentication rejected")]
    Authentication,
    #[error("invalid proxy message: {0}")]
    InvalidMessage(&'static str),
    #[error("unsupported proxy operation: {0}")]
    Unsupported(&'static str),
    #[error("HTTP method not allowed")]
    MethodNotAllowed,
    #[error("proxy {0} timed out")]
    Timeout(&'static str),
    #[error(transparent)]
    Socket(#[from] SocketError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Socks(#[from] crate::socks::SocksError),
    #[error(transparent)]
    Http(#[from] crate::http::HttpError),
    #[error(transparent)]
    Vless(#[from] crate::vless::VlessError),
    #[error(transparent)]
    Trojan(#[from] crate::trojan::TrojanError),
    #[error(transparent)]
    Vmess(#[from] crate::vmess::VmessError),
    #[error(transparent)]
    Shadowsocks(#[from] crate::shadowsocks::ShadowsocksError),
    #[error(transparent)]
    Shadowsocks2022(#[from] crate::shadowsocks_2022::Shadowsocks2022Error),
    #[error(transparent)]
    Fallback(#[from] crate::vless::FallbackError),
    #[error(transparent)]
    Mux(#[from] xrustcore_mux::MuxSessionError),
}
