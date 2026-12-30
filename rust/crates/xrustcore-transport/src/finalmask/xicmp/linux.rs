//! Safe recvmsg/sendmsg bindings for both Linux echo socket families.

use std::{
    io::{self, IoSlice, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
};

use nix::{
    libc::{in_addr, in_pktinfo, in6_addr, in6_pktinfo},
    sys::socket::{
        AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockProtocol,
        SockType, SockaddrStorage, bind, recvmsg, sendmsg, setsockopt, socket, sockopt,
    },
};
use tokio::{io::Interest, net::UdpSocket};

use super::{EchoSocket, Path};

pub(super) struct Pair {
    v4: UdpSocket,
    v6: UdpSocket,
    raw: bool,
}

impl Pair {
    pub(super) fn open(dgram: bool, server: bool) -> io::Result<Self> {
        let open = |family, protocol, ip| -> io::Result<UdpSocket> {
            let kind = if dgram {
                SockType::Datagram
            } else {
                SockType::Raw
            };
            let fd = socket(
                family,
                kind,
                SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
                protocol,
            )?;
            if server {
                if family == AddressFamily::Inet {
                    setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)?;
                } else {
                    setsockopt(&fd, sockopt::Ipv6RecvPacketInfo, &true)?;
                }
            }
            bind(
                fd.as_raw_fd(),
                &SockaddrStorage::from(SocketAddr::new(ip, 0)),
            )?;
            UdpSocket::from_std(fd.into())
        };
        Ok(Self {
            v4: open(
                AddressFamily::Inet,
                SockProtocol::Icmp,
                Ipv4Addr::UNSPECIFIED.into(),
            )?,
            v6: open(
                AddressFamily::Inet6,
                SockProtocol::IcmpV6,
                Ipv6Addr::UNSPECIFIED.into(),
            )?,
            raw: !dgram,
        })
    }
}

fn receive(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Path)> {
    let mut ancillary = nix::cmsg_space!(in_pktinfo, in6_pktinfo);
    let mut iov = [IoSliceMut::new(buf)];
    let msg = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut ancillary),
        MsgFlags::empty(),
    )?;
    let addr = msg.address.ok_or(io::ErrorKind::InvalidData)?;
    let remote = if let Some(addr) = addr.as_sockaddr_in() {
        IpAddr::V4(addr.ip())
    } else {
        IpAddr::V6(
            addr.as_sockaddr_in6()
                .ok_or(io::ErrorKind::InvalidData)?
                .ip(),
        )
    };
    let local = msg.cmsgs()?.find_map(|c| match c {
        ControlMessageOwned::Ipv4PacketInfo(info) => {
            Some(IpAddr::V4(info.ipi_addr.s_addr.to_ne_bytes().into()))
        }
        ControlMessageOwned::Ipv6PacketInfo(info) => {
            Some(IpAddr::V6(info.ipi6_addr.s6_addr.into()))
        }
        _ => None,
    });
    Ok((msg.bytes, Path { remote, local }))
}

impl EchoSocket for Pair {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Path)> {
        loop {
            let socket = tokio::select! {
                ready = self.v4.readable() => { ready?; &self.v4 }
                ready = self.v6.readable() => { ready?; &self.v6 }
            };
            let (n, path) = match socket.try_io(Interest::READABLE, || receive(socket, buf)) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                other => other?,
            };
            // Linux includes the IPv4 header only on SOCK_RAW v4.
            if self.raw && path.remote.is_ipv4() {
                if n < 20 || buf[0] >> 4 != 4 {
                    continue;
                }
                let skip = usize::from(buf[0] & 15) * 4;
                if !(20..=n).contains(&skip) {
                    continue;
                }
                buf.copy_within(skip..n, 0);
                return Ok((n - skip, path));
            }
            return Ok((n, path));
        }
    }

    async fn send(&self, path: Path, frame: &[u8]) -> io::Result<()> {
        let socket = if path.remote.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        let addr = SocketAddr::new(path.remote, 0);
        let Some(local) = path.local else {
            return socket.send_to(frame, addr).await.map(drop);
        };
        socket
            .async_io(Interest::WRITABLE, || {
                let v4;
                let v6;
                let src = match local {
                    IpAddr::V4(ip) => {
                        v4 = in_pktinfo {
                            ipi_ifindex: 0,
                            ipi_spec_dst: in_addr {
                                s_addr: u32::from_ne_bytes(ip.octets()),
                            },
                            ipi_addr: in_addr { s_addr: 0 },
                        };
                        ControlMessage::Ipv4PacketInfo(&v4)
                    }
                    IpAddr::V6(ip) => {
                        v6 = in6_pktinfo {
                            ipi6_ifindex: 0,
                            ipi6_addr: in6_addr {
                                s6_addr: ip.octets(),
                            },
                        };
                        ControlMessage::Ipv6PacketInfo(&v6)
                    }
                };
                sendmsg(
                    socket.as_raw_fd(),
                    &[IoSlice::new(frame)],
                    &[src],
                    MsgFlags::empty(),
                    Some(&SockaddrStorage::from(addr)),
                )?;
                Ok(())
            })
            .await
    }
}
