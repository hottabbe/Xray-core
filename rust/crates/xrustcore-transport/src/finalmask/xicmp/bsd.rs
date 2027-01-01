//! BSD echo sockets. As in Go's non-Linux server, route replies using the
//! peer address and the OS-selected source.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use super::{EchoSocket, Path};

pub(super) struct Pair {
    v4: UdpSocket,
    v6: UdpSocket,
}

impl Pair {
    pub(super) fn open(dgram: bool, _server: bool) -> io::Result<Self> {
        if dgram && !cfg!(target_os = "macos") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ICMP datagram sockets require Linux, Android or macOS",
            ));
        }
        let kind = if dgram { Type::DGRAM } else { Type::RAW };
        let open = |ip, protocol| -> io::Result<UdpSocket> {
            let addr = SocketAddr::new(ip, 0);
            let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
            socket.set_nonblocking(true)?;
            socket.bind(&addr.into())?;
            UdpSocket::from_std(socket.into())
        };
        Ok(Self {
            v4: open(Ipv4Addr::UNSPECIFIED.into(), Protocol::ICMPV4)?,
            v6: open(Ipv6Addr::UNSPECIFIED.into(), Protocol::ICMPV6)?,
        })
    }
}

impl EchoSocket for Pair {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Path)> {
        loop {
            let socket = tokio::select! {
                ready = self.v4.readable() => { ready?; &self.v4 }
                ready = self.v6.readable() => { ready?; &self.v6 }
            };
            let (mut n, addr) = match socket.try_recv_from(buf) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => result?,
            };
            // A raw IPv4 receive can include the IP header. Echo types 0
            // and 8 cannot be confused with the IPv4 version nibble.
            if addr.is_ipv4() && n != 0 && buf[0] >> 4 == 4 {
                let skip = usize::from(buf[0] & 15) * 4;
                if !(20..=n).contains(&skip) {
                    continue;
                }
                buf.copy_within(skip..n, 0);
                n -= skip;
            }
            return Ok((
                n,
                Path {
                    remote: addr.ip(),
                    local: None,
                },
            ));
        }
    }

    async fn send(&self, path: Path, frame: &[u8]) -> io::Result<()> {
        let socket = if path.remote.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        socket
            .send_to(frame, SocketAddr::new(path.remote, 0))
            .await
            .map(drop)
    }
}
