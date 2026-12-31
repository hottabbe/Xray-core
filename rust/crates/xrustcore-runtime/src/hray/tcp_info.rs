//! Linux exposes the same `struct tcp_info` through INET_DIAG_INFO as
//! through getsockopt(TCP_INFO). rustix supports the former safely without
//! a new FFI wrapper. Query a single socket, not a connection table dump.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType,
    netlink::{INET_DIAG, SocketAddrNetlink},
    recvfrom, sendto, socket_with,
    sockopt::socket_cookie,
};
use tokio::net::TcpStream;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_INFO: u16 = 2;
const NETLINK_HEADER: usize = 16;
const DIAG_MESSAGE: usize = 72;

pub(super) struct Socket {
    cookie: u64,
    local: SocketAddr,
    peer: SocketAddr,
    last: Option<Info>,
}

impl Socket {
    pub(super) fn new(tcp: &TcpStream) -> Option<Self> {
        let mut socket = Self {
            cookie: socket_cookie(tcp).ok()?,
            local: tcp.local_addr().ok()?,
            peer: tcp.peer_addr().ok()?,
            last: None,
        };
        socket.sample();
        Some(socket)
    }

    pub(super) fn sample(&mut self) {
        // INET_DIAG can lose the full socket at TIME_WAIT even while the
        // process still owns its fd. Keep the last available sample.
        if let Some(info) = self.query() {
            self.last = Some(info);
        }
    }

    fn query(&self) -> Option<Info> {
        let socket = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            Some(INET_DIAG),
        )
        .ok()?;
        let kernel = SocketAddrNetlink::new(0, 0);
        let family = if self.local.is_ipv4() {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        let mut req = [0; 72];
        req[..4].copy_from_slice(&72u32.to_ne_bytes());
        req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        req[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
        req[16] = family.as_raw() as u8;
        req[17] = 6; // IPPROTO_TCP
        req[18] = 1 << (INET_DIAG_INFO - 1);
        req[24..26].copy_from_slice(&self.local.port().to_be_bytes());
        req[26..28].copy_from_slice(&self.peer.port().to_be_bytes());
        write_ip(&mut req[28..44], self.local.ip());
        write_ip(&mut req[44..60], self.peer.ip());
        if let SocketAddr::V6(peer) = self.peer {
            req[60..64].copy_from_slice(&peer.scope_id().to_ne_bytes());
        }
        // idiag_cookie is two native-endian u32 words, low word first.
        req[64..68].copy_from_slice(&(self.cookie as u32).to_ne_bytes());
        req[68..72].copy_from_slice(&((self.cookie >> 32) as u32).to_ne_bytes());
        sendto(&socket, &req, SendFlags::empty(), &kernel).ok()?;
        let mut response = [0; 4096];
        let (received, _, sender) =
            recvfrom(&socket, response.as_mut_slice(), RecvFlags::empty()).ok()?;
        let bytes = response.get(..received)?;
        if SocketAddrNetlink::try_from(sender?).ok()? != kernel
            || u16_at(bytes, 4)? != SOCK_DIAG_BY_FAMILY
        {
            return None;
        }
        let message = bytes.get(NETLINK_HEADER..u32_at(bytes, 0)? as usize)?;
        if message.first() != Some(&req[16])
            || message.get(4..40)? != &req[24..60]
            || message.get(44..52)? != &req[64..72]
        {
            return None;
        }
        let mut attrs = message.get(DIAG_MESSAGE..)?;
        while !attrs.is_empty() {
            let len = usize::from(u16_at(attrs, 0)?);
            let value = attrs.get(4..len)?;
            if u16_at(attrs, 2)? == INET_DIAG_INFO {
                return Info::decode(value);
            }
            attrs = attrs.get(len.next_multiple_of(4)..)?;
        }
        None
    }
}

pub(super) struct Display<'a>(pub(super) Option<&'a Socket>);

impl fmt::Display for Display<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(socket) = self.0 {
            if let Some(info) = socket.query() {
                info.fmt(out)?;
            } else if let Some(info) = &socket.last {
                info.fmt(out)?;
            }
        }
        Ok(())
    }
}

fn write_ip(out: &mut [u8], ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => out[..4].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => out.copy_from_slice(&ip.octets()),
    }
}

fn u16_at(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(buf.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

fn u64_at(buf: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(buf.get(off..off + 8)?.try_into().ok()?))
}

struct Info {
    rtt: u32,
    rttvar: u32,
    min_rtt: u32,
    retrans: u32,
    retrans_bytes: u64,
    lost: u32,
    cwnd: u32,
    mss: u32,
    delivery: u64,
}

impl Info {
    fn decode(bytes: &[u8]) -> Option<Self> {
        // Stable Linux UAPI offsets. Older kernels append fewer fields;
        // match a zero-initialized getsockopt buffer for the absent tail.
        Some(Self {
            rtt: u32_at(bytes, 68)?,
            rttvar: u32_at(bytes, 72)?,
            min_rtt: u32_at(bytes, 148).unwrap_or_default(),
            retrans: u32_at(bytes, 100)?,
            retrans_bytes: u64_at(bytes, 208).unwrap_or_default(),
            lost: u32_at(bytes, 32)?,
            cwnd: u32_at(bytes, 80)?,
            mss: u32_at(bytes, 16)?,
            delivery: u64_at(bytes, 160).unwrap_or_default(),
        })
    }
}

impl fmt::Display for Info {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            " rtt_us={} rttvar_us={} min_rtt_us={} retrans={} retrans_bytes={} lost={} cwnd={} mss={} delivery_bps={}",
            self.rtt,
            self.rttvar,
            self.min_rtt,
            self.retrans,
            self.retrans_bytes,
            self.lost,
            self.cwnd,
            self.mss,
            self.delivery,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn queries_only_the_requested_loopback_tcp_socket() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(bind).await.unwrap();
            let tcp = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (peer, _) = listener.accept().await.unwrap();
            let mut socket = Socket::new(&tcp).unwrap();
            let info = socket.query().expect("INET_DIAG_INFO");
            assert!(info.rtt > 0 && info.cwnd > 0 && info.mss > 0);
            socket.cookie = socket_cookie(&peer).unwrap();
            assert!(socket.query().is_none(), "must reject a different cookie");
        }
    }
}
