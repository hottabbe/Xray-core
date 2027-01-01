//! Datagram connector for proxy handlers that need packet boundaries and reply sources.

use std::{io, net::SocketAddr, time::Duration};

use async_trait::async_trait;
use tokio::net::UdpSocket;
use xrustcore_net::{Address, Destination, Network, Port, dial_udp};
use xrustcore_transport::finalmask::PacketIo;

use crate::ProxyError;

/// Keeps standalone proxy sockets and runtime-managed packet sockets on the
/// same handler path.
pub(crate) enum PacketSocket {
    Plain(UdpSocket),
    Masked(PacketIo),
}

impl PacketSocket {
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(socket) => socket.local_addr(),
            Self::Masked(socket) => socket.local_addr(),
        }
    }

    pub(crate) async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Plain(socket) => socket.recv_from(buffer).await,
            Self::Masked(socket) => socket.recv_from(buffer).await,
        }
    }

    pub(crate) async fn send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => socket.send_to(data, peer).await,
            Self::Masked(socket) => socket.send_to(data, peer).await,
        }
    }

    pub(crate) async fn send(&self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => socket.send(data).await,
            Self::Masked(socket) => socket.send(data).await,
        }
    }
}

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

    /// Like `connect_udp_with_payload`, for a protocol authenticating each flow.
    async fn connect_udp_as_user(
        &self,
        source: SocketAddr,
        target: Destination,
        payload: &[u8],
        _email: Option<&str>,
        _level: u32,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        self.connect_udp_with_payload(source, target, payload).await
    }

    /// Per-user connection idle timeout for protocol servers whose Go link
    /// policy is selected by an authenticated user level.
    fn user_connection_idle(&self, _level: u32) -> Option<Duration> {
        None
    }

    /// Wire bytes at a native inbound UDP socket.
    fn inbound_datagram(&self, _received: bool, _size: usize) {}
}

#[async_trait]
pub trait UdpSession: Send + Sync {
    /// A rejected session drains incoming datagrams without replying.
    fn rejection(&self) -> Option<&'static str> {
        None
    }

    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError>;

    /// Sends one datagram to an explicit destination.
    ///
    /// Sessions backed by XUDP/multiplex (or another target-aware protocol)
    /// may switch destinations on the same established link, matching Go's
    /// `UDPDispatcher` reuse of one dispatched link per association. Fixed
    /// target sessions ignore `target` and use their dial destination.
    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        let _ = target;
        self.send(payload).await
    }

    /// Reports whether [`Self::send_to`] routes to a different destination on
    /// the same established link without opening another session.
    fn supports_target_change(&self) -> bool {
        false
    }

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

/// Direct (local OS socket) implementation of [`UdpConnector`] for loopback
/// and standalone handlers.
///
/// Each session is a connected UDP socket opened by
/// [`xrustcore_net::dial_udp`]: it resolves domains with the system resolver,
/// binds a wildcard socket matching the chosen IPv4/IPv6 family and sends
/// datagrams to exactly one target. Use a runtime connector when routing,
/// firewall or sniffing policy is needed.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectUdpConnector;

impl DirectUdpConnector {
    /// Creates a direct UDP connector.
    pub const fn new() -> Self {
        Self
    }
}

struct DirectUdpSession {
    socket: UdpSocket,
}

#[async_trait]
impl UdpConnector for DirectUdpConnector {
    async fn connect_udp(
        &self,
        _source: SocketAddr,
        target: Destination,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        if target.network != Network::Udp {
            return Err(ProxyError::Unsupported(
                "UDP connector requires a UDP destination",
            ));
        }
        let socket = dial_udp(&target).await?;
        Ok(Some(Box::new(DirectUdpSession { socket })))
    }
}

#[async_trait]
impl UdpSession for DirectUdpSession {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.socket.send(payload).await?;
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        Ok(self.socket.recv_from(buffer).await?)
    }
}

struct MuxDirectSession {
    inner: xrustcore_mux::BoxUdpSession,
    target: Destination,
}

#[async_trait]
impl UdpSession for MuxDirectSession {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.inner
            .send_to(&self.target, payload)
            .await
            .map_err(ProxyError::Mux)
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, source) = self.inner.recv_from(buffer).await?;
        let ip = match source.address {
            Address::Ipv4(ip) => ip.into(),
            Address::Ipv6(ip) => ip.into(),
            _ => {
                return Err(ProxyError::Unsupported(
                    "UDP source address is not an IP address",
                ));
            }
        };
        Ok((size, SocketAddr::new(ip, source.port.get())))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        self.inner.recv_from(buffer).await.map_err(ProxyError::Mux)
    }
}

/// Adapts the existing VLESS/XUDP direct UDP connector to the proxy
/// [`UdpConnector`] trait so handlers can use the same `DirectUdpConnector`
/// type as XUDP/Hysteria.
#[async_trait]
impl UdpConnector for crate::vless::DirectUdpConnector {
    async fn connect_udp(
        &self,
        _source: SocketAddr,
        target: Destination,
    ) -> Result<Option<Box<dyn UdpSession>>, ProxyError> {
        if target.network != Network::Udp {
            return Err(ProxyError::Unsupported(
                "UDP connector requires a UDP destination",
            ));
        }
        let inner =
            <Self as xrustcore_mux::UdpConnector>::connect_udp(self, target.clone()).await?;
        Ok(Some(Box::new(MuxDirectSession { inner, target })))
    }
}
