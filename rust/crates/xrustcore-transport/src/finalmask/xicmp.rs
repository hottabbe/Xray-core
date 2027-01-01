//! Echo-based FinalMask. Requests carry the stable client ID; replies carry
//! only application data, using the most recently observed echo ID and seq.
//! The kernel's automatic reply still contains the client ID and is ignored.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{sync::mpsc, time::Instant};
use xrustcore_net::{Address, Destination};
use xrustcore_util::fill_random;

use super::{
    InvalidMask, TransportError, UDP_SIZE, XicmpConfig,
    udp::{Packet, Tunnel, client_addr},
};

const IDLE: Duration = Duration::from_secs(60);
const MAX_PEERS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Echo {
    pub id: u16,
    pub sequence: u16,
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([
            pair[0],
            pair.get(1).copied().unwrap_or(0),
        ]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn kind(v6: bool, reply: bool) -> u8 {
    match (v6, reply) {
        (false, false) => 8,
        (false, true) => 0,
        (true, false) => 128,
        (true, true) => 129,
    }
}

impl Echo {
    /// IPv6 checksum is filled by the socket, including the pseudo-header.
    pub fn encode(self, v6: bool, reply: bool, data: &[u8]) -> io::Result<Vec<u8>> {
        if data.len() > UDP_SIZE - 8 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut b = Vec::with_capacity(data.len() + 8);
        b.extend_from_slice(&[kind(v6, reply), 0, 0, 0]);
        b.extend_from_slice(&self.id.to_be_bytes());
        b.extend_from_slice(&self.sequence.to_be_bytes());
        b.extend_from_slice(data);
        if !v6 {
            let check = checksum(&b);
            b[2..4].copy_from_slice(&check.to_be_bytes());
        }
        Ok(b)
    }

    pub fn decode(v6: bool, reply: bool, b: &[u8]) -> Option<(Self, &[u8])> {
        if !(8..=UDP_SIZE).contains(&b.len())
            || b[0] != kind(v6, reply)
            || b[1] != 0
            || (!v6 && checksum(b) != 0)
        {
            return None;
        }
        Some((
            Self {
                id: u16::from_be_bytes([b[4], b[5]]),
                sequence: u16::from_be_bytes([b[6], b[7]]),
            },
            &b[8..],
        ))
    }
}

pub(super) struct Plan {
    ips: Vec<IpAddr>,
    dgram: bool,
    mtu: usize,
}

impl Plan {
    pub(super) fn new(c: XicmpConfig, mtu: usize) -> Result<Self, TransportError> {
        if mtu > UDP_SIZE - 8 || c.i_ps.len() > MAX_PEERS {
            return Err(InvalidMask("XICMP packet or IP list too large"));
        }
        let ips = c
            .i_ps
            .iter()
            .map(|s| {
                s.parse::<IpAddr>()
                    .map(|ip| ip.to_canonical())
                    .map_err(|_| InvalidMask("invalid XICMP IP"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            ips,
            dgram: c.dgram,
            mtu,
        })
    }

    pub(super) fn dial(
        mut self,
        dest: &Destination,
        packet: bool,
    ) -> Result<Tunnel, TransportError> {
        if self.mtu > UDP_SIZE - 16 {
            return Err(InvalidMask("XICMP client MTU exceeds 4080"));
        }
        if self.ips.is_empty() {
            self.ips.push(match dest.address {
                Address::Ipv4(ip) => ip.into(),
                Address::Ipv6(ip) => ip.into(),
                _ => return Err(InvalidMask("XICMP domain destination requires ips")),
            });
        }
        let peer = SocketAddr::new(self.ips[0], dest.port.get());
        let state = State::client(self.ips, self.dgram, (!packet).then_some(peer))?;
        open(state, Some(peer), self.dgram)
    }

    pub(super) fn listen(self) -> Result<Tunnel, TransportError> {
        open(
            State::Server {
                allowed: self.ips,
                routes: HashMap::new(),
            },
            None,
            false,
        )
    }
}

struct Route {
    echo: Echo,
    path: Path,
    last: Instant,
}

// Linux IP_PKTINFO/IPV6_PKTINFO reports the local address the client
// actually contacted. Use that address as the source of the echo reply.
#[derive(Clone, Copy)]
struct Path {
    remote: IpAddr,
    local: Option<IpAddr>,
}

impl From<IpAddr> for Path {
    fn from(remote: IpAddr) -> Self {
        Self {
            remote,
            local: None,
        }
    }
}

enum State {
    Client {
        ips: Vec<IpAddr>,
        peer: Option<SocketAddr>,
        client: [u8; 8],
        echo: Echo,
        dgram: bool,
    },
    Server {
        allowed: Vec<IpAddr>,
        routes: HashMap<SocketAddr, Route>,
    },
}

impl State {
    fn client(ips: Vec<IpAddr>, dgram: bool, peer: Option<SocketAddr>) -> io::Result<Self> {
        let mut client = [0; 8];
        let mut echo_id = [0; 2];
        fill_random(&mut client)?;
        fill_random(&mut echo_id)?;
        Ok(Self::Client {
            ips,
            peer,
            client,
            echo: Echo {
                id: u16::from_ne_bytes(echo_id),
                sequence: 1,
            },
            dgram,
        })
    }

    fn outbound(&mut self, data: &[u8], addr: SocketAddr) -> Option<(Path, Vec<u8>)> {
        match self {
            Self::Client {
                ips, client, echo, ..
            } => {
                let ip = *fastrand::choice(ips.iter())?;
                let frame = echo
                    .encode(ip.is_ipv6(), false, &[client.as_slice(), data].concat())
                    .ok()?;
                echo.sequence = echo.sequence.wrapping_add(1);
                Some((ip.into(), frame))
            }
            Self::Server { routes, .. } => {
                let route = routes.get_mut(&addr)?;
                if route.last.elapsed() > IDLE {
                    return None;
                }
                route.last = Instant::now();
                Some((
                    route.path,
                    route
                        .echo
                        .encode(route.path.remote.is_ipv6(), true, data)
                        .ok()?,
                ))
            }
        }
    }

    fn inbound(&mut self, path: Path, frame: &[u8]) -> Option<Packet> {
        let ip = path.remote;
        let (header, data) =
            Echo::decode(ip.is_ipv6(), matches!(self, Self::Client { .. }), frame)?;
        match self {
            Self::Client {
                ips,
                peer,
                client,
                echo,
                dgram,
            } => {
                if !ips.contains(&ip)
                    || (!*dgram && header.id != echo.id)
                    || (data.len() > 8 && data.starts_with(client))
                    || data.is_empty()
                {
                    return None;
                }
                // ICMP has no UDP port. PacketConn reports the responding
                // IP; connected users keep the stable logical endpoint.
                Some((data.to_vec().into(), peer.unwrap_or(SocketAddr::new(ip, 0))))
            }
            Self::Server { allowed, routes } => {
                if data.len() <= 8 || !allowed.is_empty() && !allowed.contains(&ip) {
                    return None;
                }
                let addr = client_addr(data[..8].try_into().ok()?);
                if routes.len() >= MAX_PEERS && !routes.contains_key(&addr) {
                    return None;
                }
                routes.insert(
                    addr,
                    Route {
                        echo: header,
                        path,
                        last: Instant::now(),
                    },
                );
                Some((data[8..].to_vec().into(), addr))
            }
        }
    }
}

// Keep the socket interface independent of privileges and the OS IP header.
trait EchoSocket: Send + Sync + 'static {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<(usize, Path)>> + Send;
    fn send(&self, path: Path, frame: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

async fn run(
    socket: impl EchoSocket,
    mut state: State,
    mut rx: mpsc::Receiver<Packet>,
    out: mpsc::Sender<Packet>,
) {
    let mut buf = vec![0; UDP_SIZE + 61];
    let mut gc = tokio::time::interval(IDLE / 2);
    loop {
        tokio::select! {
            packet = rx.recv() => {
                let Some((data, addr)) = packet else { return };
                if let Some((path, frame)) = state.outbound(&data, addr) {
                    let _ = tokio::time::timeout(Duration::from_secs(1), socket.send(path, &frame)).await;
                }
            }
            packet = socket.recv(&mut buf) => {
                let Ok((len, path)) = packet else { return };
                if let Some(p) = state.inbound(path, &buf[..len]) { let _ = out.try_send(p); }
            }
            _ = gc.tick() => if let State::Server { routes, .. } = &mut state {
                routes.retain(|_, r| r.last.elapsed() <= IDLE);
            }
        }
    }
}

fn local(peer: Option<SocketAddr>) -> SocketAddr {
    if peer.is_some_and(|p| p.is_ipv4()) {
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
    } else {
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
use linux::Pair;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod bsd;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use bsd::Pair;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
))]
fn open(state: State, peer: Option<SocketAddr>, dgram: bool) -> Result<Tunnel, TransportError> {
    let pair = Pair::open(dgram, peer.is_none())?;
    let limit = UDP_SIZE - if peer.is_some() { 16 } else { 8 };
    Ok(Tunnel::spawn(
        local(peer),
        peer,
        1..=limit,
        move |rx, out| run(pair, state, rx, out),
    ))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
)))]
fn open(_: State, _: Option<SocketAddr>, _: bool) -> Result<Tunnel, TransportError> {
    Err(super::UnsupportedSetting(
        "XICMP sockets require Linux, Android, macOS or FreeBSD",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_echo_vectors_and_truncations() {
        let echo = Echo {
            id: 65535,
            sequence: 1,
        };
        for (v6, reply, expected) in [
            (false, false, [8, 0, 247, 254, 255, 255, 0, 1]),
            (false, true, [0, 0, 255, 254, 255, 255, 0, 1]),
            (true, false, [128, 0, 0, 0, 255, 255, 0, 1]),
            (true, true, [129, 0, 0, 0, 255, 255, 0, 1]),
        ] {
            assert_eq!(echo.encode(v6, reply, &[]).unwrap(), expected);
            assert_eq!(Echo::decode(v6, reply, &expected), Some((echo, &[][..])));
            for n in 0..8 {
                assert!(Echo::decode(v6, reply, &expected[..n]).is_none());
            }
        }
        let mut frame = echo.encode(false, false, b"odd").unwrap();
        assert_eq!(checksum(&frame), 0);
        frame[8] ^= 0x10;
        assert!(Echo::decode(false, false, &frame).is_none());
        assert!(echo.encode(true, false, &[0; 4089]).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn last_sequence_routes_and_kernel_replies() {
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let peer = SocketAddr::new(ip, 1234);
            let mut client = State::Client {
                ips: vec![ip],
                peer: Some(peer),
                client: [7; 8],
                echo: Echo {
                    id: 42,
                    sequence: 65535,
                },
                dgram: false,
            };
            let mut server = State::Server {
                allowed: vec![ip],
                routes: HashMap::new(),
            };
            let addr = client_addr([7; 8]);
            for seq in [65535, 0, 1] {
                let (_, frame) = client.outbound(b"ping", peer).unwrap();
                let (echo, payload) = Echo::decode(ip.is_ipv6(), false, &frame).unwrap();
                assert_eq!(echo.sequence, seq);
                let auto = echo.encode(ip.is_ipv6(), true, payload).unwrap();
                assert!(client.inbound(ip.into(), &auto).is_none());
                assert!(
                    server
                        .inbound("192.0.2.1".parse::<IpAddr>().unwrap().into(), &frame)
                        .is_none()
                );
                assert_eq!(
                    server.inbound(ip.into(), &frame),
                    Some((Bytes::from_static(b"ping"), addr))
                );
            }
            let (_, reply) = server.outbound(b"pong", addr).unwrap();
            assert_eq!(
                Echo::decode(ip.is_ipv6(), true, &reply).unwrap().0.sequence,
                1
            );
            assert_eq!(
                client.inbound(ip.into(), &reply),
                Some((Bytes::from_static(b"pong"), peer))
            );
            tokio::time::advance(IDLE + Duration::from_secs(1)).await;
            assert!(server.outbound(b"pong", addr).is_none());
        }
    }

    use bytes::Bytes;
    struct Mock(
        mpsc::Sender<Vec<u8>>,
        tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    );
    impl EchoSocket for Mock {
        async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Path)> {
            let frame = self
                .1
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::BrokenPipe)?;
            buf[..frame.len()].copy_from_slice(&frame);
            Ok((frame.len(), IpAddr::V4(Ipv4Addr::LOCALHOST).into()))
        }
        async fn send(&self, _: Path, frame: &[u8]) -> io::Result<()> {
            self.0.send(frame.to_vec()).await.map_err(io::Error::other)
        }
    }
    #[tokio::test]
    async fn mock_socket_dgram_rewritten_identifier_and_drop() {
        let (tx, mut requests) = mpsc::channel(2);
        let (responses, rx) = mpsc::channel(2);
        let mock = Mock(tx, tokio::sync::Mutex::new(rx));
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let state = State::client(vec![peer.ip()], true, Some(peer)).unwrap();
        let sock = Tunnel::spawn(local(Some(peer)), Some(peer), 1..=4080, |q, out| {
            run(mock, state, q, out)
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            sock.send(b"ping", None).await.unwrap();
            let frame = requests.recv().await.unwrap();
            let (mut h, data) = Echo::decode(false, false, &frame).unwrap();
            assert_eq!(&data[8..], b"ping");
            h.id ^= 1;
            responses
                .send(h.encode(false, true, data).unwrap())
                .await
                .unwrap();
            responses
                .send(h.encode(false, true, b"reply").unwrap())
                .await
                .unwrap();
            let mut b = [0; 16];
            let (n, src) = std::future::poll_fn(|cx| sock.inbox.poll_recv(cx, &mut b))
                .await
                .unwrap();
            assert_eq!(src, peer);
            assert_eq!(&b[..n], b"reply");
            drop(sock);
            responses.closed().await;
        })
        .await
        .unwrap();
    }
}
