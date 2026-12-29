//! Datagram connector for proxy handlers that need packet boundaries and reply sources.

use std::net::SocketAddr;

use async_trait::async_trait;
use xrustcore_net::{Destination, Network, Port};

use crate::ProxyError;

#[async_trait]
pub trait UdpConnector: Send + Sync {
    /// Open a session for one client and target. `None` means silently drop traffic.
    async fn connect_udp(
        &self,
        source: SocketAddr,
        target: Destination,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError>;

    /// Open a session with access to the first datagram for routing. The
    /// caller still sends the datagram after the session is established.
    async fn connect_udp_with_payload(
        &self,
        source: SocketAddr,
        target: Destination,
        _payload: &[u8],
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        self.connect_udp(source, target).await
    }
}

#[async_trait]
pub trait UdpSession: Send + Sync {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError>;

    /// Receive one datagram with its source. Dropping the future must not consume
    /// a datagram (handlers race this call against sends, idle timers and shutdown).
    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError>;

    /// Like `recv`, but also supports logical domain sources from a remote proxy.
    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let (size, source) = self.recv(buffer).await?;
        Ok((
            size,
            Destination {
                network: Network::Udp,
                address: source.ip().to_canonical().into(),
                port: Port::new(source.port()),
            },
        ))
    }
}
