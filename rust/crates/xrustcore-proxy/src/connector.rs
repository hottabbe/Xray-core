//! Outbound byte-stream interface and basic Freedom TCP connector.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use tokio::io::{AsyncRead, ReadBuf};
use xrustcore_net::{Destination, DialOptions, SocketError, dial_tcp};

pub use xrustcore_transport::{AsyncStream, BoxStream};

pub use crate::vless::mux::ProxyMuxConnector;

/// Deferred success reply for an inbound tunnel handshake.
pub type TunnelReply<'a> = Pin<Box<dyn Future<Output = Result<(), ProxyError>> + Send + 'a>>;

/// Resolves a response handshake before exposing the first downlink bytes.
pub(crate) enum ResponseReader<R> {
    Pending(Pin<Box<dyn Future<Output = io::Result<R>> + Send>>),
    Ready(R),
    Failed,
}

impl<R: AsyncRead + Unpin> AsyncRead for ResponseReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Self::Pending(response) = this {
            match std::task::ready!(response.as_mut().poll(cx)) {
                Ok(reader) => *this = Self::Ready(reader),
                Err(error) => {
                    *this = Self::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match this {
            Self::Ready(reader) => Pin::new(reader).poll_read(cx, buf),
            _ => Poll::Ready(Err(io::Error::other("proxy response handshake failed"))),
        }
    }
}

/// Opens a stream to a logical destination. Dropping the future cancels the dial.
#[async_trait]
pub trait Connector: Send + Sync {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError>;

    /// Called by an inbound after authenticating the link, before dispatch.
    fn authenticated(&self, _email: Option<&str>, _level: u32, _route: Option<u16>) {}

    /// Optional per-user relay policy. Standalone handlers keep their
    /// configured relay deadline when the connector has no policy manager.
    fn relay_policy(&self, _level: u32) -> Option<crate::PolicyTimeouts> {
        None
    }

    /// Scope identity to one HTTP request, which may have different
    /// credentials from earlier requests on the same connection.
    fn authenticated_request(
        &self,
        _email: Option<&str>,
        _level: u32,
    ) -> Option<Box<dyn Connector>> {
        None
    }

    /// Whether a tunnel must acknowledge the proxy handshake before dialing,
    /// so that a client waiting for the reply can send target traffic.
    fn inspects_payload(&self) -> bool {
        false
    }

    /// Called once when the Vision downlink starts copying through the kernel.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn vision_splice_started(&self) {}

    /// Dial with access to the decoded TCP uplink. Append any bytes read
    /// to `prefix`, after the handler's read-ahead. A connector may send
    /// the prefix itself and remove sent bytes; the caller replays what remains.
    async fn connect_with_payload(
        &self,
        dest: Destination,
        _uplink: &mut (dyn AsyncRead + Unpin + Send),
        _prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, ProxyError> {
        self.connect(dest).await
    }

    /// Like `connect_with_payload`, with the option to acknowledge the inbound
    /// before reading its first bytes. Dropping `reply` leaves the handler
    /// responsible for the reply, including any dial failure.
    async fn connect_tunnel(
        &self,
        dest: Destination,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
        reply: TunnelReply<'_>,
    ) -> Result<BoxStream, ProxyError> {
        if self.inspects_payload() {
            reply.await?;
        }
        self.connect_with_payload(dest, uplink, prefix).await
    }

    /// Dial for a plain HTTP request whose protocol is known by the handler.
    async fn connect_http(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        self.connect(dest).await
    }

    /// Dial a plain HTTP request with its routing attributes. Connectors that
    /// do not use request metadata can implement just `connect_http`.
    async fn connect_http_request(
        &self,
        dest: Destination,
        _attributes: std::collections::HashMap<String, String>,
    ) -> Result<BoxStream, ProxyError> {
        self.connect_http(dest).await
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
    #[error("Freedom UDP firewall blackhole expired")]
    UdpBlackholeExpired,
    #[error(transparent)]
    Socket(#[from] SocketError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Socks(#[from] crate::socks::SocksError),
    #[error(transparent)]
    Http(#[from] crate::http::HttpError),
    #[error(transparent)]
    HttpProxy(#[from] crate::http::HttpProxyError),
    #[error("HTTP/2 proxy: {0}")]
    Http2(#[from] h2::Error),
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
    #[error(transparent)]
    Reverse(#[from] crate::vless::reverse::ReverseError),
    #[error(transparent)]
    Masque(#[from] crate::masque::MasqueError),
}
