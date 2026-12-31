use std::{future::Future, io, net::SocketAddr};

#[cfg(unix)]
use std::os::fd::AsRawFd;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

use crate::{
    Destination, Network, SocketError, SocketOptions, TcpKeepAliveConfig,
    socket::{resolve, try_addresses, with_tcp_socket},
};

const TCP_BACKLOG: i32 = 1024;

/// Bind options applied before opening a listener.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ListenOptions {
    /// For IPv6 sockets, set `IPV6_V6ONLY`. Defaults to false, so an `[::]`
    /// bind accepts both families on platforms that support dual stack.
    /// Ignored on IPv4 sockets.
    pub ipv6_only: bool,
    /// Socket options from `streamSettings.sockopt`.
    pub socket: SocketOptions,
    /// Wrap the accepted TCP stream in a PROXY protocol reader (handled by
    /// the transport listener because it needs the byte stream).
    pub accept_proxy_protocol: bool,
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
        self.listen_tcp_with_keepalive_override(bind, None).await
    }

    /// Sets the TCP keepalive policy on the listening socket for inheritance
    /// by accepted connections on platforms that support it.
    pub async fn listen_tcp_with_keepalive(
        &self,
        bind: &Destination,
        keepalive: TcpKeepAliveConfig,
    ) -> Result<TcpListener, SocketError> {
        self.listen_tcp_with_keepalive_override(bind, Some(keepalive))
            .await
    }

    async fn listen_tcp_with_keepalive_override(
        &self,
        bind: &Destination,
        keepalive: Option<TcpKeepAliveConfig>,
    ) -> Result<TcpListener, SocketError> {
        self.socket.validate(Network::Tcp, true, false)?;
        self.listen(bind, Network::Tcp, |address| async move {
            with_tcp_socket(address, self.socket.tcp_mptcp, |socket| async move {
                self.configure(&socket, address)?;
                // Windows SO_REUSEADDR may allow another listener to take over the port.
                #[cfg(unix)]
                socket.set_reuse_address(true)?;
                #[cfg(unix)]
                crate::controller::check_listener(socket.as_raw_fd(), Network::Tcp, address)?;
                let reference = SockRef::from(&socket);
                self.socket.apply_inbound(
                    &reference,
                    Network::Tcp,
                    address.is_ipv6(),
                    keepalive,
                )?;
                #[cfg(all(unix, not(target_os = "solaris")))]
                if self.socket.tproxy.is_enabled() || self.socket.receive_original_destination {
                    let _ = socket.set_reuse_port(true);
                }
                self.bind(&socket, address)?;
                socket.listen(TCP_BACKLOG)?;
                TcpListener::from_std(socket.into())
            })
            .await
        })
        .await
    }

    /// Binds an unconnected UDP socket for `send_to`/`recv_from`.
    pub async fn listen_udp(&self, bind: &Destination) -> Result<UdpSocket, SocketError> {
        self.socket.validate(Network::Udp, true, false)?;
        self.listen(bind, Network::Udp, |address| async move {
            let socket = Socket::new(
                Domain::for_address(address),
                Type::DGRAM,
                Some(Protocol::UDP),
            )?;
            self.configure(&socket, address)?;
            #[cfg(unix)]
            crate::controller::check_listener(socket.as_raw_fd(), Network::Udp, address)?;
            {
                let reference = SockRef::from(&socket);
                self.socket
                    .apply_inbound(&reference, Network::Udp, address.is_ipv6(), None)?;
            }
            #[cfg(all(unix, not(target_os = "solaris")))]
            if self.socket.tproxy.is_enabled() || self.socket.receive_original_destination {
                let _ = socket.set_reuse_port(true);
            }
            self.bind(&socket, address)?;
            UdpSocket::from_std(socket.into())
        })
        .await
    }

    async fn listen<T, F: Future<Output = io::Result<T>>>(
        &self,
        bind: &Destination,
        network: Network,
        mut attempt: impl FnMut(SocketAddr) -> F,
    ) -> Result<T, SocketError> {
        let addresses = resolve(bind, network, false).await?;
        if addresses.is_empty() {
            return Err(SocketError::NoAddresses(bind.clone()));
        }
        if let [address] = addresses.as_slice() {
            self.socket
                .validate_custom_family(network, address.is_ipv6())?;
        }
        try_addresses(addresses, |address| {
            let result = self
                .socket
                .validate_custom_family(network, address.is_ipv6());
            let attempt = &mut attempt;
            let operation = result.map(|()| attempt(address));
            async move { operation.map_err(io::Error::other)?.await }
        })
        .await
        .map_err(|attempts| SocketError::AttemptsFailed {
            operation: "bind",
            destination: bind.clone(),
            attempts,
        })
    }

    fn configure(&self, socket: &Socket, address: SocketAddr) -> io::Result<()> {
        if address.is_ipv6()
            && !(cfg!(any(target_os = "linux", target_os = "android")) && self.ipv6_only)
        {
            socket.set_only_v6(self.ipv6_only)?;
        }
        socket.set_nonblocking(true)
    }

    fn bind(&self, socket: &Socket, address: SocketAddr) -> io::Result<()> {
        // On Linux an explicitly requested v6only takes precedence over custom
        // options. Honor it even if the best-effort option callback failed.
        if cfg!(any(target_os = "linux", target_os = "android"))
            && address.is_ipv6()
            && self.ipv6_only
        {
            socket.set_only_v6(true)?;
        }
        socket.bind(&address.into())
    }
}
