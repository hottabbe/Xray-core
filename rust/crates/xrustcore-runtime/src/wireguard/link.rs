use std::{
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_tun::DeviceError;

use super::*;

#[derive(Clone)]
pub(super) enum Dialer {
    User(Stack),
    #[cfg(target_os = "linux")]
    Kernel(Arc<str>),
}

pub(super) enum PacketLink {
    User(MemoryTun),
    #[cfg(target_os = "linux")]
    Kernel(Box<super::kernel::Packets>),
}

impl PacketLink {
    pub(super) async fn recv(&self) -> Result<Vec<u8>, DeviceError> {
        match self {
            Self::User(tun) => tun.recv_outbound().await,
            #[cfg(target_os = "linux")]
            Self::Kernel(tun) => tun.recv().await,
        }
    }

    pub(super) fn deliver(&self, packet: Vec<u8>) {
        match self {
            Self::User(tun) => {
                let _ = tun.try_inject(packet);
            }
            #[cfg(target_os = "linux")]
            Self::Kernel(tun) => tun.deliver(packet),
        }
    }

    pub(super) async fn write_packets(&self) -> Result<(), DeviceError> {
        match self {
            Self::User(_) => future::pending().await,
            #[cfg(target_os = "linux")]
            Self::Kernel(tun) => tun.write_packets().await,
        }
    }
}

impl Link {
    pub(super) async fn dial_tcp(&self, target: SocketAddr) -> Result<TunnelTcp, ProxyError> {
        match &self.dialer {
            Dialer::User(stack) => {
                let stream = stack.dial_tcp(target).await.map_err(io::Error::other)?;
                let local = stream.local_addr();
                Ok(TunnelTcp {
                    inner: Box::new(stream),
                    local,
                    target,
                })
            }
            #[cfg(target_os = "linux")]
            Dialer::Kernel(name) => {
                let source = self
                    .config
                    .source_for(target.ip())
                    .map_err(io::Error::other)?;
                let stream = super::kernel::dial_tcp(name, source, target).await?;
                let local = stream.local_addr()?;
                Ok(TunnelTcp {
                    inner: Box::new(stream),
                    local,
                    target,
                })
            }
        }
    }

    pub(super) async fn dial_udp(
        &self,
        target: SocketAddr,
    ) -> Result<Box<dyn UdpSession>, ProxyError> {
        // Establish the peer first so a fragmented initial datagram does not
        // rely on the WireGuard staging queue.
        self.wait_ready(target.ip()).await?;
        match &self.dialer {
            Dialer::User(stack) => {
                let socket = stack.dial_udp().await.map_err(io::Error::other)?;
                socket.connect(target).map_err(io::Error::other)?;
                Ok(Box::new(ClientUdp { socket, target }))
            }
            #[cfg(target_os = "linux")]
            Dialer::Kernel(name) => {
                let source = self
                    .config
                    .source_for(target.ip())
                    .map_err(io::Error::other)?;
                Ok(Box::new(
                    super::kernel::dial_udp(name, source, target).await?,
                ))
            }
        }
    }
}

// Keep the runtime dispatcher interface uniform across both TCP/IP backends.
pub(crate) struct TunnelTcp {
    inner: Box<dyn tunnel_io::Io>,
    local: SocketAddr,
    target: SocketAddr,
}

mod tunnel_io {
    pub(super) trait Io:
        tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin
    {
    }
    impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Io for T {}
}

impl TunnelTcp {
    pub(super) fn with_policy(mut self, policy: PolicyTimeouts) -> Self {
        self.inner = Box::new(xrustcore_proxy::PolicyTimeoutStream::new(
            self.inner, policy,
        ));
        self
    }

    pub(crate) fn remote_addr(&self) -> SocketAddr {
        self.target
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

impl AsyncRead for TunnelTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}
