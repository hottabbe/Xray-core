//! SOCKS5 UDP ASSOCIATE client over an already opened TCP control stream.
//!
//! [`connect_socks5_udp`] performs the SOCKS5 greeting/authentication and
//! sends a UDP ASSOCIATE request (`CMD=0x03`, wildcard IPv4 `0.0.0.0:0` like
//! Go's `ClientHandshake`), parses the bound relay address and binds a local
//! wildcard UDP socket matching its address family. The returned
//! [`Socks5UdpClient`] owns both the UDP socket and the TCP control connection:
//! dropping or closing it closes the association.
//!
//! Datagrams follow RFC 1928: `RSV(2)=0, FRAG=0, ATYP, ADDR, PORT, payload`.
//! The existing SOCKS5 codecs are used for encoding and decoding; replies with
//! `FRAG != 0` are rejected as unsupported, malformed headers produce typed
//! [`SocksError`] errors without panicking, and UDP packets that do not come
//! from the relay endpoint returned by the server are ignored.

use std::{
    borrow::Borrow,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    sync::Mutex,
};
use xrustcore_net::{Address, AddressError, Destination, Network, Port};

use super::{
    MAX_UDP_PACKET_SIZE, Socks5ClientConfig, SocksCommand, SocksError, SocksReply, SocksRequest,
    client::{encode_socks5_handshake, perform_socks5_handshake},
    decode_udp_packet, encode_udp_packet,
};
use crate::{ProxyError, timed, udp::PacketSocket};
use xrustcore_transport::finalmask::PacketIo;

/// SOCKS5 UDP ASSOCIATE client owning the UDP relay socket and TCP control
/// connection.
///
/// `send_to` and `recv_from*` take `&self` and can be used concurrently for
/// example with `tokio::join!` or by sharing the client; the type is `Send +
/// Sync` when the control stream `S` is `Send` (because the control stream is
/// kept behind an async mutex). There are no background tasks: the TCP control
/// connection is only held open and dropped/closed by [`Self::close`],
/// [`Self::shutdown`] or `Drop`.
pub struct Socks5UdpClient<S> {
    socket: Option<PacketSocket>,
    control: Mutex<Option<S>>,
    relay_addr: SocketAddr,
}

impl<S> Socks5UdpClient<S> {
    /// Returns the resolved UDP relay endpoint (`BND.ADDR`/`BND.PORT`) to which
    /// request datagrams are sent and from which replies are accepted.
    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    /// Returns the local UDP socket address bound for this association, or
    /// `ErrorKind::NotConnected` after [`Self::close`]/[`Self::shutdown`].
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket()?.local_addr()
    }

    /// Reports whether the client has been closed.
    pub fn is_closed(&self) -> bool {
        self.socket.is_none()
    }

    fn socket(&self) -> io::Result<&PacketSocket> {
        self.socket.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "SOCKS5 UDP client is closed")
        })
    }

    /// Encodes one SOCKS5 UDP request datagram for `target` and sends it to the
    /// relay endpoint.
    ///
    /// Targets must use [`Network::Udp`] and may be IPv4, IPv6 or a domain.
    /// The total encoded datagram (header and payload) is limited to
    /// [`MAX_UDP_PACKET_SIZE`] (8192 bytes, matching Xray's `buf.Size`);
    /// larger packets fail with [`SocksError::UdpPacketTooLarge`] before any
    /// I/O happens.
    pub async fn send_to(
        &self,
        target: impl Borrow<Destination>,
        payload: &[u8],
    ) -> Result<(), ProxyError> {
        let mut wire = Vec::new();
        {
            let target = target.borrow();
            if target.network != Network::Udp {
                return Err(SocksError::NetworkMismatch(target.network).into());
            }
            encode_udp_packet(target, payload, &mut wire)?;
        }
        let socket = self.socket()?;
        let sent = socket.send_to(&wire, self.relay_addr).await?;
        if sent != wire.len() {
            return Err(ProxyError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial SOCKS5 UDP datagram send",
            )));
        }
        Ok(())
    }

    /// Receives one datagram from the relay into `buffer`.
    ///
    /// Returns the payload length and the source destination embedded in the
    /// SOCKS5 UDP header. Datagrams from any address other than the relay
    /// endpoint are ignored. Malformed or fragmented datagrams are consumed and
    /// reported as errors; callers may continue receiving subsequent datagrams.
    /// If `buffer` is smaller than the payload, the datagram is consumed and
    /// [`ProxyError::InvalidMessage`] is returned.
    pub async fn recv_from_buf(
        &self,
        buffer: &mut [u8],
    ) -> Result<(usize, Destination), ProxyError> {
        let socket = self.socket()?;
        let mut wire = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
        loop {
            let (size, source) = socket.recv_from(&mut wire).await?;
            if !same_endpoint(source, self.relay_addr) {
                continue;
            }
            if size > MAX_UDP_PACKET_SIZE {
                return Err(SocksError::UdpPacketTooLarge(size).into());
            }
            let packet = wire
                .get(..size)
                .ok_or(SocksError::UdpHeader("invalid datagram length"))?;
            let (destination, payload) = decode_udp_datagram(packet)?;
            let length = payload.len();
            let output = buffer.get_mut(..length).ok_or(ProxyError::InvalidMessage(
                "SOCKS5 UDP response exceeds receive buffer",
            ))?;
            output.copy_from_slice(payload);
            return Ok((length, destination));
        }
    }

    /// Receives one datagram from the relay into a fresh [`Vec`].
    ///
    /// Returns `(source destination, payload)`. Source filtering, malformed
    /// packet errors and continuation semantics match [`Self::recv_from_buf`].
    pub async fn recv_from(&self) -> Result<(Destination, Vec<u8>), ProxyError> {
        let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE];
        let (length, destination) = self.recv_from_buf(&mut buffer).await?;
        buffer.truncate(length);
        Ok((destination, buffer))
    }

    /// Closes the UDP socket and drops the TCP control connection immediately.
    pub fn close(&mut self) {
        self.socket.take();
        self.control.get_mut().take();
    }
}

impl<S: AsyncWrite + Unpin> Socks5UdpClient<S> {
    /// Shuts down the TCP control connection and closes the UDP socket.
    ///
    /// The control stream's write half is shut down (best-effort FIN) before it
    /// is dropped, which terminates the SOCKS5 association on the server.
    pub async fn shutdown(mut self) -> io::Result<()> {
        let control = self.control.get_mut().take();
        let result = match control {
            Some(mut control) => control.shutdown().await,
            None => Ok(()),
        };
        self.socket = None;
        result
    }
}

impl<S> Drop for Socks5UdpClient<S> {
    fn drop(&mut self) {
        // Close the UDP socket and release the TCP control stream; dropping the
        // control stream terminates the association per RFC 1928.
        self.socket.take();
        self.control.get_mut().take();
    }
}

impl<S> std::fmt::Debug for Socks5UdpClient<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5UdpClient")
            .field("relay_addr", &self.relay_addr)
            .field("closed", &self.is_closed())
            .finish()
    }
}

fn same_endpoint(left: SocketAddr, right: SocketAddr) -> bool {
    left.port() == right.port() && left.ip().to_canonical() == right.ip().to_canonical()
}

fn decode_udp_datagram(packet: &[u8]) -> Result<(Destination, &[u8]), SocksError> {
    let Some(prefix) = packet.get(..3) else {
        return Err(SocksError::UdpHeader("truncated header"));
    };
    if prefix[0] != 0 || prefix[1] != 0 {
        return Err(SocksError::UdpHeader("reserved bytes must be zero"));
    }
    if prefix[2] != 0 {
        return Err(SocksError::UdpFragmentUnsupported(prefix[2]));
    }
    match decode_udp_packet(packet) {
        Ok(decoded) => Ok(decoded),
        Err(SocksError::Truncated) | Err(SocksError::Address(AddressError::Truncated)) => {
            Err(SocksError::UdpHeader("truncated address"))
        }
        Err(SocksError::Address(AddressError::Type(_))) => {
            Err(SocksError::UdpHeader("unsupported address type"))
        }
        Err(SocksError::Address(_)) => Err(SocksError::UdpHeader("invalid address")),
        Err(error) => Err(error),
    }
}

async fn resolve_relay_addr(
    reply: &SocksReply,
    proxy_addr: SocketAddr,
) -> Result<SocketAddr, ProxyError> {
    let port = reply.port.get();
    if port == 0 {
        return Err(SocksError::UdpReply("bound port is zero").into());
    }
    let ip = match &reply.address {
        Address::Ipv4(ip) if ip.is_unspecified() => proxy_addr.ip().to_canonical(),
        Address::Ipv6(ip) if ip.is_unspecified() => proxy_addr.ip().to_canonical(),
        Address::Ipv4(ip) => IpAddr::V4(*ip),
        Address::Ipv6(ip) => IpAddr::V6(*ip).to_canonical(),
        Address::Domain(domain) => resolve_domain(domain, port).await?,
        Address::Unix(_) => {
            return Err(SocksError::UdpReply("unsupported address family").into());
        }
    };
    Ok(SocketAddr::new(ip, port))
}

async fn resolve_domain(domain: &str, port: u16) -> Result<IpAddr, ProxyError> {
    let resolved = xrustcore_net::system_lookup(domain, port)
        .await
        .map_err(ProxyError::Io)?;
    let address = resolved
        .into_iter()
        .next()
        .ok_or(SocksError::UdpReply("BND domain resolved to no addresses"))?;
    Ok(address.ip().to_canonical())
}

async fn bind_wildcard(relay_addr: SocketAddr) -> io::Result<UdpSocket> {
    let bind_addr = match relay_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    UdpSocket::bind(bind_addr).await
}

/// Establishes a SOCKS5 UDP ASSOCIATE session over an already opened TCP
/// control stream.
///
/// Runs the no-auth or RFC 1929 greeting/authentication sequence, sends
/// `UDP ASSOCIATE` with the Go-compatible wildcard request address
/// `0.0.0.0:0`, parses `BND.ADDR`/`BND.PORT` and binds a wildcard UDP socket
/// matching the relay address family. Unspecified bound addresses
/// (`0.0.0.0`/`::`) are replaced with `proxy_addr.ip()` while keeping the bound
/// port; domain bound addresses are resolved through the system resolver;
/// IPv4-mapped IPv6 addresses are normalized to IPv4. A zero bound port or an
/// unresolvable/malformed reply fails with [`SocksError::UdpReply`].
///
/// The complete handshake (including BND resolution and UDP bind) is bounded
/// by [`Socks5ClientConfig::timeout`]. Dropping the future cancels the
/// handshake and closes the control stream; no background tasks are spawned.
pub async fn connect_socks5_udp<S>(
    stream: S,
    config: &Socks5ClientConfig,
    proxy_addr: SocketAddr,
) -> Result<Socks5UdpClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    connect_socks5_udp_with_timeout(stream, config, proxy_addr, config.timeout).await
}

/// Alias for [`connect_socks5_udp`] emphasizing that the TCP control stream is
/// caller-provided and may be any async stream (including `BoxStream`).
pub async fn connect_socks5_udp_with_stream<S>(
    stream: S,
    config: &Socks5ClientConfig,
    proxy_addr: SocketAddr,
) -> Result<Socks5UdpClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    connect_socks5_udp(stream, config, proxy_addr).await
}

/// Same as [`connect_socks5_udp`] with an explicit overall handshake timeout.
pub async fn connect_socks5_udp_with_timeout<S>(
    stream: S,
    config: &Socks5ClientConfig,
    proxy_addr: SocketAddr,
    timeout: Duration,
) -> Result<Socks5UdpClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    connect_with_socket(stream, config, proxy_addr, timeout, |relay| async move {
        Ok(PacketSocket::Plain(bind_wildcard(relay).await?))
    })
    .await
}

/// Establish an association using the runtime's source-bound packet dialer.
pub async fn connect_socks5_udp_with_packet<S, F>(
    stream: S,
    config: &Socks5ClientConfig,
    proxy_addr: SocketAddr,
    dial: impl FnOnce(SocketAddr) -> F,
) -> Result<Socks5UdpClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = Result<PacketIo, ProxyError>>,
{
    connect_with_socket(
        stream,
        config,
        proxy_addr,
        config.timeout,
        |relay| async move { Ok(PacketSocket::Masked(dial(relay).await?)) },
    )
    .await
}

async fn connect_with_socket<S, F>(
    mut stream: S,
    config: &Socks5ClientConfig,
    proxy_addr: SocketAddr,
    timeout: Duration,
    dial: impl FnOnce(SocketAddr) -> F,
) -> Result<Socks5UdpClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = Result<PacketSocket, ProxyError>>,
{
    let (socket, relay_addr) = timed(timeout, "SOCKS5 handshake", async {
        let reply = associate(&mut stream, config).await?;
        let relay_addr = resolve_relay_addr(&reply, proxy_addr).await?;
        let socket = dial(relay_addr).await?;
        Ok((socket, relay_addr))
    })
    .await?;

    Ok(Socks5UdpClient {
        socket: Some(socket),
        control: Mutex::new(Some(stream)),
        relay_addr,
    })
}

/// Dial the relay through the outbound's own UDP FinalMask and socket
/// settings. Keep the logical server address for wildcard BND replies.
pub async fn connect_socks5_udp_with_dialer<S, F>(
    mut stream: S,
    config: &Socks5ClientConfig,
    server: &Destination,
    dial: impl FnOnce(Destination) -> F,
) -> Result<Socks5UdpClient<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = Result<PacketIo, ProxyError>>,
{
    let socket = timed(config.timeout, "SOCKS5 handshake", async {
        let reply = associate(&mut stream, config).await?;
        if reply.port.get() == 0 {
            return Err(SocksError::UdpReply("bound port is zero").into());
        }
        let address = match reply.address {
            Address::Ipv4(ip) if ip.is_unspecified() => server.address.clone(),
            Address::Ipv6(ip) if ip.is_unspecified() => server.address.clone(),
            addr => addr,
        };
        dial(Destination::new(Network::Udp, address, reply.port).map_err(SocksError::from)?).await
    })
    .await?;
    Ok(Socks5UdpClient {
        relay_addr: socket.peer_addr()?,
        socket: Some(PacketSocket::Masked(socket)),
        control: Mutex::new(Some(stream)),
    })
}

async fn associate<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut S,
    config: &Socks5ClientConfig,
) -> Result<SocksReply, ProxyError> {
    let wildcard = Destination::new(
        Network::Udp,
        Address::Ipv4(Ipv4Addr::UNSPECIFIED),
        Port::new(0),
    )
    .map_err(SocksError::from)?;
    let request = SocksRequest {
        command: SocksCommand::UdpAssociate,
        destination: wildcard,
    };
    let handshake = encode_socks5_handshake(config, &request)?;

    perform_socks5_handshake(stream, &handshake).await
}
