//! The Go HandleDial mask is client-only and must be nearest the socket.
//! Selection is random with replacement, including the first datagram.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{net::UdpSocket, sync::watch, time::Instant};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_util::fill_random;

use super::{
    BaseDialer, InvalidMask, TransportError, base::BaseUdp, proto::udphop::Config, range,
    udp::Receive,
};

struct Prefix {
    ip: IpAddr,
    bits: u32,
}

impl Prefix {
    fn parse(s: &str) -> Result<Self, TransportError> {
        const BAD: TransportError = InvalidMask("invalid udphop remote prefix");
        let (ip, bits) = s.split_once('/').ok_or(BAD)?;
        let ip: IpAddr = ip.parse().map_err(|_| BAD)?;
        let bits = bits.parse().map_err(|_| BAD)?;
        if bits > if ip.is_ipv4() { 32 } else { 128 } {
            return Err(BAD);
        }
        Ok(Self { ip, bits })
    }

    fn sample(&self) -> io::Result<IpAddr> {
        let mut bytes = [0; 16];
        fill_random(&mut bytes)?;
        let random = u128::from_be_bytes(bytes);
        let mask = u128::MAX.checked_shr(self.bits).unwrap_or(0);
        Ok(match self.ip {
            IpAddr::V6(v) => Ipv6Addr::from_bits((v.to_bits() & !mask) | (random & mask)).into(),
            IpAddr::V4(v) => {
                let mask = (mask >> 96) as u32;
                Ipv4Addr::from_bits((v.to_bits() & !mask) | (random as u32 & mask)).into()
            }
        })
    }
}

pub(super) struct Hop {
    ips: Vec<Prefix>,
    ports: Vec<u16>,
    min: u64,
    max: u64,
    remote: bool,
    pub(super) local: bool,
}

impl Hop {
    pub(super) fn new(config: Config) -> Result<Self, TransportError> {
        range(config.interval_min, config.interval_max, i32::MAX.into())?;
        if config.interval_min < 5 || !(config.local || config.remote || config.remote_once) {
            return Err(InvalidMask(
                "invalid udphop mode or interval below 5 seconds",
            ));
        }
        let ips: Vec<Prefix> = config
            .remote_i_ps
            .iter()
            .map(|s| Prefix::parse(s))
            .collect::<Result<_, _>>()?;
        if config.remote
            && !config.local
            && ips
                .windows(2)
                .any(|p| p[0].ip.is_ipv4() != p[1].ip.is_ipv4())
        {
            return Err(InvalidMask("switching IP family requires intervalLocal"));
        }
        let ports = config
            .remote_ports
            .into_iter()
            .map(|p| {
                u16::try_from(p)
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or(InvalidMask("invalid udphop port"))
            })
            .collect::<Result<_, _>>()?;
        let select = config.remote || config.remote_once;
        Ok(Self {
            ips: if select { ips } else { Vec::new() },
            ports: if select { ports } else { Vec::new() },
            min: config.interval_min as u64,
            max: config.interval_max as u64,
            remote: config.remote,
            local: config.local,
        })
    }

    fn choose(&self) -> io::Result<(Option<IpAddr>, Option<u16>)> {
        let ip = fastrand::choice(self.ips.iter())
            .map(Prefix::sample)
            .transpose()?;
        Ok((ip, fastrand::choice(self.ports.iter()).copied()))
    }

    pub(super) fn initial(&self, dest: &mut Destination) -> io::Result<()> {
        let (ip, port) = self.choose()?;
        if let Some(ip) = ip {
            dest.address = ip.into();
        }
        if let Some(port) = port {
            dest.port = Port::new(port);
        }
        Ok(())
    }

    pub(super) fn initial_addr(&self, mut addr: SocketAddr) -> io::Result<SocketAddr> {
        let (ip, port) = self.choose()?;
        if let Some(ip) = ip {
            addr.set_ip(ip);
        }
        if let Some(port) = port {
            addr.set_port(port);
        }
        Ok(addr)
    }

    pub(super) fn next(&self, addr: SocketAddr) -> io::Result<SocketAddr> {
        if self.remote {
            self.initial_addr(addr)
        } else {
            Ok(addr)
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        (self.remote || self.local)
            .then(|| Instant::now() + Duration::from_secs(fastrand::u64(self.min..=self.max)))
    }

    // Apply an elapsed interval at the next write, so idle connections need
    // no background tasks. Never discard an existing socket if rebind fails.
    pub(super) async fn update(
        &self,
        socket: &Socket,
        next: &mut Option<Instant>,
    ) -> io::Result<()> {
        if next.is_some_and(|t| t <= Instant::now()) {
            if let Socket::Packet(s) = socket {
                *next = self.deadline();
                if let Err(error) = s.rotate(self) {
                    tracing::warn!(%error, "UDP hop failed; retaining previous socket");
                }
                return Ok(());
            }
            let mut dest = match socket {
                Socket::Fixed(s) => endpoint(s.peer_addr()?)?,
                Socket::Rotating(pair, _) => match pair.borrow().0.as_ref() {
                    BaseUdp::Direct(s) => endpoint(s.peer_addr()?)?,
                    BaseUdp::Proxy(_, dest) => dest.clone(),
                },
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            };
            if self.remote {
                self.initial(&mut dest)?;
            }
            match socket {
                Socket::Fixed(s) => {
                    let ip = match dest.address {
                        xrustcore_net::Address::Ipv4(ip) => ip.into(),
                        xrustcore_net::Address::Ipv6(ip) => ip.into(),
                        _ => return Err(io::ErrorKind::InvalidInput.into()),
                    };
                    s.connect(SocketAddr::new(ip, dest.port.get())).await?;
                }
                Socket::Rotating(pair, options) => {
                    let new = options.dial_udp(&dest).await.map_err(io::Error::other)?;
                    pair.send_modify(|(cur, prev)| {
                        *prev = Some(std::mem::replace(cur, Arc::new(new)))
                    });
                }
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            }
            *next = self.deadline();
        }
        Ok(())
    }
}

pub(super) fn endpoint(peer: SocketAddr) -> io::Result<Destination> {
    Destination::new(Network::Udp, peer.ip().into(), Port::new(peer.port()))
        .map_err(io::Error::other)
}

// A reader already waiting on the old port must also start polling the new
// one. As in Go, keep the previous port until the next local rotation.
type Pair = (Arc<BaseUdp>, Option<Arc<BaseUdp>>);

pub(super) enum Socket {
    Fixed(UdpSocket),
    Packet(Box<super::packet::Direct>),
    Punched(UdpSocket, SocketAddr),
    Rotating(watch::Sender<Pair>, Box<BaseDialer>),
    Turn(super::turn::Conn),
    Realm(super::realm::Listener),
    Tunnel(super::udp::Tunnel),
    StandaloneClient(Arc<super::udp::PacketIo>, super::udp::Tunnel),
    StandaloneServer(Box<super::udp::PacketIo>, super::custom::Standalone),
}

impl Socket {
    pub(super) fn client(socket: BaseUdp, hop: Option<&Hop>, options: BaseDialer) -> Self {
        if hop.is_some_and(|h| h.local || (h.remote && matches!(socket, BaseUdp::Proxy(..)))) {
            Self::Rotating(
                watch::Sender::new((Arc::new(socket), None)),
                Box::new(options),
            )
        } else {
            match socket {
                BaseUdp::Direct(s) => Self::Fixed(s),
                BaseUdp::Proxy(t, _) => Self::Tunnel(t),
            }
        }
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Fixed(s) | Self::Punched(s, _) => s.local_addr(),
            Self::Packet(s) => s.local_addr(None),
            Self::Rotating(pair, _) => pair.borrow().0.local_addr(),
            Self::Turn(c) => Ok(c.local_addr()),
            Self::Realm(c) => c.socket.local_addr(),
            Self::Tunnel(c) => Ok(c.local),
            Self::StandaloneClient(io, _) => io.local_addr(),
            Self::StandaloneServer(io, _) => io.local_addr(),
        }
    }

    pub(super) fn physical(&self) -> io::Result<&UdpSocket> {
        match self {
            Self::Fixed(s) => Ok(s),
            Self::Realm(c) => Ok(&c.socket),
            Self::Packet(_)
            | Self::Punched(..)
            | Self::Rotating(..)
            | Self::Tunnel(_)
            | Self::Turn(_)
            | Self::StandaloneClient(..)
            | Self::StandaloneServer(..) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    pub(super) async fn write(&self, data: &[u8], peer: Option<SocketAddr>) -> io::Result<usize> {
        match (self, peer) {
            (Self::Fixed(s), Some(addr)) => s.send_to(data, addr).await,
            (Self::Fixed(s), None) => s.send(data).await,
            (Self::Packet(s), Some(addr)) => s.write(data, addr).await,
            (Self::Packet(_), None) => Err(io::ErrorKind::NotConnected.into()),
            (Self::Punched(s, addr), _) => s.send_to(data, addr).await,
            (Self::Realm(c), Some(addr)) => c.socket.send_to(data, addr).await,
            (Self::Realm(_), None) => Err(io::ErrorKind::NotConnected.into()),
            (Self::Tunnel(c) | Self::StandaloneClient(_, c), _) => c.send(data, peer).await,
            (Self::Turn(c), _) => c.send(data).await,
            (Self::StandaloneServer(io, _), Some(addr)) => Box::pin(io.send_to(data, addr)).await,
            (Self::StandaloneServer(..), None) => Err(io::ErrorKind::NotConnected.into()),
            (Self::Rotating(pair, _), _) => {
                let s = pair.borrow().0.clone();
                s.send(data).await
            }
        }
    }

    pub(super) async fn recv_from(
        &self,
        data: &mut [u8],
        mode: Receive,
    ) -> io::Result<(usize, SocketAddr, Option<Destination>)> {
        let (n, peer) = match self {
            Self::Fixed(s) if !matches!(mode, Receive::Plain) => {
                return xrustcore_net::recv_udp_with_original(s, data).await;
            }
            Self::Fixed(s) | Self::Punched(s, _) => s.recv_from(data).await?,
            Self::Packet(s) => s.read(data).await?,
            Self::Turn(c) => std::future::poll_fn(|cx| c.inbox.poll_recv(cx, data)).await?,
            Self::Realm(c) => std::future::poll_fn(|cx| c.inbox.poll_recv(cx, data)).await?,
            Self::Tunnel(c) | Self::StandaloneClient(_, c) => {
                std::future::poll_fn(|cx| c.inbox.poll_recv(cx, data)).await?
            }
            Self::StandaloneServer(io, plan) => loop {
                let (n, from, original) = Box::pin(io.recv_with(data, mode)).await?;
                let mut endpoints = io.endpoints(from);
                let transparent = match (mode, original.as_ref().and_then(Destination::socket_addr))
                {
                    (Receive::Transparent(mark), Some(dst)) => {
                        endpoints.local = Some(dst);
                        Some((dst, mark))
                    }
                    _ => None,
                };
                if let Some(response) = plan
                    .response(endpoints, &data[..n])
                    .map_err(io::Error::other)?
                {
                    if let Some((dst, mark)) = transparent {
                        match xrustcore_net::bind_transparent_udp(dst, mark).await {
                            Ok(socket) => {
                                Box::pin(io.send_transparent(&response, from, &socket)).await?;
                            }
                            Err(error) => {
                                tracing::debug!(%error, %dst, "standalone transparent reply bind failed")
                            }
                        }
                    } else {
                        Box::pin(io.send_to(&response, from)).await?;
                    }
                } else {
                    return Ok((n, from, original));
                }
            },
            Self::Rotating(pair, _) => Self::recv_rotating(pair.subscribe(), data).await?,
        };
        Ok((n, peer, None))
    }

    async fn recv_rotating(
        mut sockets: watch::Receiver<Pair>,
        data: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        loop {
            let (cur, prev) = sockets.borrow_and_update().clone();
            tokio::select! {
                _ = sockets.changed() => continue,
                result = std::future::poll_fn(|cx| {
                    for socket in std::iter::once(&cur).chain(prev.as_ref()) {
                        if let std::task::Poll::Ready(result) = socket.poll_recv_from(cx, data) {
                            return std::task::Poll::Ready(result);
                        }
                    }
                    std::task::Poll::Pending
                }) => return result,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_bounds() {
        assert!(Prefix::parse("::1/129").is_err());
        assert!(Prefix::parse("127.0.0.1/33").is_err());
        assert!(Prefix::parse("example.org").is_err());
        for s in ["127.0.0.1/32", "2001:db8::1/128"] {
            let p = Prefix::parse(s).unwrap();
            assert_eq!(p.sample().unwrap(), p.ip);
        }
        for _ in 0..64 {
            let p = Prefix::parse("127.0.0.0/25").unwrap();
            let IpAddr::V4(ip) = p.sample().unwrap() else {
                panic!()
            };
            assert_eq!(ip.to_bits() & !127, 0x7f000000);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rotation_uses_interval_not_packet_count() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = first.local_addr().unwrap();
        let b = second.local_addr().unwrap();
        socket.connect(a).await.unwrap();
        let socket = Socket::Fixed(socket);
        let local = socket.local_addr().unwrap();
        let hop = Hop::new(Config {
            remote: true,
            interval_min: 5,
            interval_max: 5,
            remote_ports: vec![b.port().into()],
            ..Default::default()
        })
        .unwrap();
        let mut next = hop.deadline();
        tokio::time::advance(Duration::from_secs(4)).await;
        hop.update(&socket, &mut next).await.unwrap();
        socket.write(b"1", None).await.unwrap();
        assert_eq!(first.recv_from(&mut [0]).await.unwrap().1, local);
        tokio::time::advance(Duration::from_secs(1)).await;
        hop.update(&socket, &mut next).await.unwrap();
        socket.write(b"2", None).await.unwrap();
        assert_eq!(second.recv_from(&mut [0]).await.unwrap().1, local);
        assert_eq!(socket.local_addr().unwrap(), local);
    }
}
