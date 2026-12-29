use std::{future::Future, io, net::SocketAddr};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

use crate::{
    Destination, Network, SocketError, TcpKeepAliveConfig,
    socket::{resolve, try_addresses},
};

const TCP_BACKLOG: i32 = 1024;

/// Bind options applied before opening a listener.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ListenOptions {
    /// For IPv6 sockets, set `IPV6_V6ONLY`. Defaults to false, so an `[::]`
    /// bind accepts both families on platforms that support dual stack.
    /// Ignored on IPv4 sockets.
    pub ipv6_only: bool,
}

/// Binds a TCP listener. A zero port requests an ephemeral port.
pub async fn listen_tcp(bind: &Destination) -> Result<TcpListener, SocketError> {
    ListenOptions::default().listen_tcp(bind).await
}

/// Binds an unconnected UDP socket. A zero port requests an ephemeral port.
pub async fn listen_udp(bind: &Destination) -> Result<UdpSocket, SocketError> {
    ListenOptions::default().listen_udp(bind).await
}

impl ListenOptions {
    /// Binds a TCP listener, using `SO_REUSEADDR` on Unix.
    pub async fn listen_tcp(&self, bind: &Destination) -> Result<TcpListener, SocketError> {
        self.listen_tcp_with_keepalive(bind, TcpKeepAliveConfig::default())
            .await
    }

    /// Sets the TCP keepalive policy on the listening socket for inheritance
    /// by accepted connections on platforms that support it.
    pub async fn listen_tcp_with_keepalive(
        &self,
        bind: &Destination,
        keepalive: TcpKeepAliveConfig,
    ) -> Result<TcpListener, SocketError> {
        self.listen(bind, Network::Tcp, |address| async move {
            let socket = self.socket(address, Type::STREAM, Protocol::TCP)?;
            keepalive.apply(&SockRef::from(&socket))?;
            // Windows SO_REUSEADDR may allow another listener to take over the port.
            #[cfg(unix)]
            socket.set_reuse_address(true)?;
            socket.bind(&address.into())?;
            socket.listen(TCP_BACKLOG)?;
            TcpListener::from_std(socket.into())
        })
        .await
    }

    /// Binds an unconnected UDP socket for `send_to`/`recv_from`.
    pub async fn listen_udp(&self, bind: &Destination) -> Result<UdpSocket, SocketError> {
        self.listen(bind, Network::Udp, |address| async move {
            let socket = self.socket(address, Type::DGRAM, Protocol::UDP)?;
            socket.bind(&address.into())?;
            UdpSocket::from_std(socket.into())
        })
        .await
    }

    async fn listen<T, F: Future<Output = io::Result<T>>>(
        &self,
        bind: &Destination,
        network: Network,
        attempt: impl FnMut(SocketAddr) -> F,
    ) -> Result<T, SocketError> {
        let addresses = resolve(bind, network, false).await?;
        if addresses.is_empty() {
            return Err(SocketError::NoAddresses(bind.clone()));
        }
        try_addresses(addresses, attempt)
            .await
            .map_err(|attempts| SocketError::AttemptsFailed {
                operation: "bind",
                destination: bind.clone(),
                attempts,
            })
    }

    fn socket(&self, address: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
        if address.is_ipv6() {
            socket.set_only_v6(self.ipv6_only)?;
        }
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}
