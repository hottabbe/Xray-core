//! Direct client PacketConn. Bind on the first real destination in each
//! family, including families added by DNS refresh. A TUN controller exempts
//! loopback; never use an exempt socket for a non-loopback destination.

use std::{future::poll_fn, io, net::SocketAddr, sync::Arc, task::Poll};

use tokio::{io::ReadBuf, net::UdpSocket, sync::watch};
use xrustcore_net::{DialOptions, outbound_interface};

use super::hop::Hop;

#[derive(Clone)]
struct Binding {
    socket: Arc<UdpSocket>,
    target: SocketAddr,
}

pub(super) struct Direct {
    options: DialOptions,
    interface: Option<Option<String>>,
    // Direct: one per (family, exemption). Mask-owned: current and
    // previous local port. Updates must wake an already pending read.
    bindings: watch::Sender<Vec<Binding>>,
    pinned: bool,
}

impl Direct {
    pub(super) fn new(options: DialOptions, peer: SocketAddr, pinned: bool) -> io::Result<Self> {
        let interface = outbound_interface();
        let socket = options.bind_udp_for_peer(peer)?;
        Ok(Self {
            options,
            interface,
            bindings: watch::Sender::new(vec![Binding {
                socket: Arc::new(socket),
                target: peer,
            }]),
            pinned,
        })
    }

    fn check(&self, dst: SocketAddr) -> io::Result<()> {
        if !dst.ip().is_loopback() && self.interface != outbound_interface() {
            return Err(io::Error::other(
                "outbound interface changed after UDP bind",
            ));
        }
        Ok(())
    }

    fn matches(&self, a: SocketAddr, b: SocketAddr) -> bool {
        a.is_ipv4() == b.is_ipv4()
            && (self.interface.is_none() || a.ip().is_loopback() == b.ip().is_loopback())
    }

    pub(super) fn local_addr(&self, peer: Option<SocketAddr>) -> io::Result<SocketAddr> {
        let bindings = self.bindings.borrow();
        let binding = if let Some(peer) = peer
            && !self.pinned
        {
            bindings
                .iter()
                .find(|b| self.matches(b.target, peer))
                .ok_or(io::ErrorKind::AddrNotAvailable)?
        } else {
            &bindings[0]
        };
        binding.socket.local_addr()
    }

    pub(super) fn prepare(&self, dst: SocketAddr) -> io::Result<()> {
        if self.pinned {
            return Ok(());
        }
        self.check(dst)?;
        if self
            .bindings
            .borrow()
            .iter()
            .any(|b| self.matches(b.target, dst))
        {
            return Ok(());
        }
        let socket = Arc::new(self.options.bind_udp_for_peer(dst)?);
        self.bindings.send_if_modified(|bindings| {
            if bindings.iter().any(|b| self.matches(b.target, dst)) {
                return false;
            }
            bindings.push(Binding {
                socket,
                target: dst,
            });
            true
        });
        Ok(())
    }

    pub(super) fn rotate(&self, hop: &Hop) -> io::Result<()> {
        let current = self.bindings.borrow()[0].clone();
        let target = hop.next(current.target)?;
        self.check(target)?;
        let socket = if hop.local {
            Arc::new(self.options.bind_udp_for_peer(target)?)
        } else if self.matches(current.target, target) {
            current.socket.clone()
        } else {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        };
        self.bindings.send_modify(|bindings| {
            bindings.clear();
            bindings.push(Binding { socket, target });
            if hop.local {
                bindings.push(current);
            }
        });
        Ok(())
    }

    pub(super) async fn write(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        let (socket, dst) = {
            let bindings = self.bindings.borrow();
            if self.pinned {
                (bindings[0].socket.clone(), bindings[0].target)
            } else {
                let binding = bindings
                    .iter()
                    .find(|b| self.matches(b.target, peer))
                    .ok_or(io::ErrorKind::AddrNotAvailable)?;
                (binding.socket.clone(), peer)
            }
        };
        self.check(dst)?;
        socket.send_to(data, dst).await
    }

    pub(super) async fn read(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut sockets = self.bindings.subscribe();
        loop {
            tokio::select! {
                _ = sockets.changed() => continue,
                result = poll_fn(|cx| {
                    let mut buf = ReadBuf::new(data);
                    for binding in self.bindings.borrow().iter() {
                        if let Poll::Ready(addr) = binding.socket.poll_recv_from(cx, &mut buf) {
                            return Poll::Ready(addr.map(|a| (buf.filled().len(), a)));
                        }
                    }
                    Poll::Pending
                }) => return result,
            }
        }
    }
}
