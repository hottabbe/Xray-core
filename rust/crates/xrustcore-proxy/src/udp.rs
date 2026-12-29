//! Datagram connector for proxy handlers that need packet boundaries and reply sources.

use std::net::SocketAddr;

use async_trait::async_trait;
use xrustcore_net::Destination;

use crate::ProxyError;

#[async_trait]
pub trait UdpConnector: Send + Sync {
    /// Open a session for one client and target. `None` means silently drop traffic.
    async fn connect_udp(
        &self,
        source: SocketAddr,
        target: Destination,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError>;
}

#[async_trait]
pub trait UdpSession: Send + Sync {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError>;

    /// Receive one datagram with its source. Dropping the future must not consume
    /// a datagram (handlers race this call against sends, idle timers and shutdown).
    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError>;
}
