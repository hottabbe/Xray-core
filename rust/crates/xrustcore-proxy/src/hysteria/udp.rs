//! One UDPMessage per QUIC DATAGRAM. The transport replaces the leading
//! session ID on write and includes it on read, just like Go's InterConn.

use std::{
    borrow::Cow,
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Mutex, MutexGuard},
};

use async_trait::async_trait;
use tokio::{io::ReadBuf, sync::Mutex as AsyncMutex};
use xrustcore_net::{Address, Destination, Network};

use super::{HysteriaError, net_addr, parse_target, protocol::Field};
use crate::{BoxStream, ProxyError, udp::UdpSession};

/// Go `UDPReader.ReadMultiBuffer` and `Server.Process` use `buf.Size`.
pub const MAX_UDP_PAYLOAD: usize = 8192;
const PACKET_SIZE: usize = 1500;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpMessage<'a> {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: &'a str,
    pub data: &'a [u8],
}

impl<'a> UdpMessage<'a> {
    /// Decode exactly one datagram. Both address and payload borrow the input.
    pub fn decode(packet: &'a [u8]) -> Result<Self, HysteriaError> {
        let Some((header, mut rest)) = packet.split_at_checked(8) else {
            return Err(HysteriaError::NeedMore);
        };
        let addr = Field::Address.take(&mut rest)?;
        let msg = Self {
            session_id: u32::from_be_bytes([header[0], header[1], header[2], header[3]]),
            packet_id: u16::from_be_bytes([header[4], header[5]]),
            frag_id: header[6],
            frag_count: header[7],
            addr: str::from_utf8(addr).map_err(|_| HysteriaError::AddressEncoding)?,
            data: rest,
        };
        msg.validate()?;
        Ok(msg)
    }

    fn validate(&self) -> Result<(), HysteriaError> {
        if !(1..=super::protocol::MAX_ADDRESS_LENGTH).contains(&self.addr.len()) {
            return Err(HysteriaError::AddressLength);
        }
        if self.data.is_empty() || self.data.len() > MAX_UDP_PAYLOAD {
            return Err(HysteriaError::MessageLength);
        }
        // Go treats counts 0 and 1 as unfragmented.
        if self.frag_id >= self.frag_count.max(1) {
            return Err(HysteriaError::InvalidFragment);
        }
        Ok(())
    }

    /// Serialize a single fragment, reusing the packet buffer.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), HysteriaError> {
        self.validate()?;
        out.clear();
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.extend_from_slice(&[self.frag_id, self.frag_count]);
        Field::Address.append(self.addr.as_bytes(), out)?;
        out.extend_from_slice(self.data);
        Ok(())
    }

    /// Fragment a whole message. The limit includes the repeated header.
    /// Assign a nonzero packet ID only if fragmentation is needed.
    /// Returns `InvalidFragment` if the OS cannot supply the packet ID.
    pub fn fragments(
        mut self,
        max_payload: usize,
    ) -> Result<impl ExactSizeIterator<Item = Self>, HysteriaError> {
        self.validate()?;
        if self.frag_count > 1 {
            return Err(HysteriaError::InvalidFragment);
        }
        let len = self.addr.len();
        let header = 8 + if len < 64 { 1 } else { 2 } + len;
        let chunk = max_payload.saturating_sub(header);
        if chunk == 0 {
            return Err(HysteriaError::DatagramTooLarge);
        }
        self.frag_count = u8::try_from(self.data.len().div_ceil(chunk))
            .map_err(|_| HysteriaError::DatagramTooLarge)?;
        if self.frag_count > 1 && self.packet_id == 0 {
            self.packet_id =
                xrustcore_util::random_nonzero_u16().map_err(|_| HysteriaError::InvalidFragment)?;
        }
        Ok(self
            .data
            .chunks(chunk)
            .enumerate()
            .map(move |(i, data)| Self {
                frag_id: i as u8,
                data,
                ..self
            }))
    }
}

struct PartialPacket {
    session_id: u32,
    packet_id: u16,
    addr: String,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    size: usize,
}

/// Bounded to a single in-flight fragmented packet per session, as in Go.
#[derive(Default)]
pub struct Defragger {
    pending: Option<PartialPacket>,
}

impl Defragger {
    /// Returns the complete payload for `msg.addr`. Ignore duplicates and
    /// discard incomplete packets when a different fragment series starts.
    pub fn feed<'a>(&mut self, msg: UdpMessage<'a>) -> Option<Cow<'a, [u8]>> {
        msg.validate().ok()?;
        if msg.frag_count <= 1 {
            return Some(Cow::Borrowed(msg.data));
        }
        let count = usize::from(msg.frag_count);
        if self.pending.as_ref().is_none_or(|packet| {
            packet.packet_id != msg.packet_id
                || packet.session_id != msg.session_id
                || packet.parts.len() != count
        }) {
            self.pending = Some(PartialPacket {
                session_id: msg.session_id,
                packet_id: msg.packet_id,
                addr: msg.addr.to_owned(),
                parts: vec![None; count],
                received: 0,
                size: 0,
            });
        }
        let packet = self.pending.as_mut()?;
        let part = packet.parts.get_mut(usize::from(msg.frag_id))?;
        if part.is_some() || packet.addr != msg.addr {
            return None;
        }
        packet.size += msg.data.len();
        if packet.size > MAX_UDP_PAYLOAD {
            self.pending = None;
            return None;
        }
        *part = Some(msg.data.to_vec());
        packet.received += 1;
        if packet.received != count {
            return None;
        }
        let packet = self.pending.take()?;
        let mut data = Vec::with_capacity(packet.size);
        for part in packet.parts {
            data.extend_from_slice(&part?);
        }
        Some(Cow::Owned(data))
    }
}

// Keep access to the stream's current MTU (lost after tokio::io::split).
// Hold the stream lock for a single poll, never across an await. Serialize
// writers per *message* so two fragment series cannot interleave.
pub(super) struct Datagrams {
    stream: Mutex<BoxStream>,
    session_id: u32,
    reader: AsyncMutex<Defragger>,
    writer: AsyncMutex<Vec<u8>>,
}

impl Datagrams {
    pub(super) fn new(stream: BoxStream) -> Result<Self, ProxyError> {
        let meta = stream
            .hysteria_datagram()
            .ok_or(ProxyError::Unsupported("Hysteria DATAGRAM required"))?;
        Ok(Self {
            stream: Mutex::new(stream),
            session_id: meta.session_id,
            reader: AsyncMutex::default(),
            writer: AsyncMutex::default(),
        })
    }

    fn stream(&self) -> MutexGuard<'_, BoxStream> {
        self.stream.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) async fn send_to(
        &self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<(), ProxyError> {
        self.send(&net_addr(target, Network::Udp)?, payload).await
    }

    async fn send(&self, addr: &str, payload: &[u8]) -> Result<(), ProxyError> {
        let mut wire = self.writer.lock().await;
        let limit = self
            .stream()
            .hysteria_datagram()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?
            .max_payload;
        let message = UdpMessage {
            session_id: self.session_id,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr,
            data: payload,
        };
        for fragment in message.fragments(limit).map_err(io::Error::from)? {
            fragment.encode(&mut wire).map_err(io::Error::from)?;
            // A partial write must not become a second invalid datagram.
            let n = poll_fn(|cx| Pin::new(&mut **self.stream()).poll_write(cx, &wire)).await?;
            if n != wire.len() {
                return Err(io::Error::from(io::ErrorKind::WriteZero).into());
            }
        }
        Ok(())
    }

    pub(super) async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> Result<Option<(usize, Destination)>, ProxyError> {
        let mut reader = self.reader.lock().await;
        let mut wire = [0; PACKET_SIZE];
        loop {
            let mut packet = ReadBuf::new(&mut wire);
            poll_fn(|cx| Pin::new(&mut **self.stream()).poll_read(cx, &mut packet)).await?;
            if packet.filled().is_empty() {
                return Ok(None);
            }
            let Ok(msg) = UdpMessage::decode(packet.filled()) else {
                continue;
            };
            if msg.session_id == self.session_id
                && let Some(data) = reader.feed(msg)
                && let Some(dst) = buf.get_mut(..data.len())
                && let Some(addr) = parse_target(msg.addr, Network::Udp)
            {
                dst.copy_from_slice(&data);
                return Ok(Some((data.len(), addr)));
            }
        }
    }
}

/// A client-side UDP association. `UdpSession::send` uses the default
/// target; `send_to` can override it for each packet.
pub struct HysteriaUdpSession {
    packets: Datagrams,
    default_addr: String,
}

impl HysteriaUdpSession {
    pub(super) fn new(stream: BoxStream, target: Destination) -> Result<Self, ProxyError> {
        Ok(Self {
            default_addr: net_addr(&target, Network::Udp)?,
            packets: Datagrams::new(stream)?,
        })
    }

    pub async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        self.packets.send_to(target, payload).await
    }
}

#[async_trait]
impl UdpSession for HysteriaUdpSession {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        // A local packet outside the wire limits must not close the association.
        if !(1..=MAX_UDP_PAYLOAD).contains(&payload.len()) {
            return Ok(());
        }
        self.packets.send(&self.default_addr, payload).await
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let (size, from) = self.recv_from(buffer).await?;
        let ip = match from.address {
            Address::Ipv4(ip) => ip.into(),
            Address::Ipv6(ip) => ip.into(),
            _ => return Err(ProxyError::Unsupported("Hysteria UDP source is not an IP")),
        };
        Ok((size, SocketAddr::new(ip, from.port.get())))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        self.packets
            .recv_from(buffer)
            .await?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof).into())
    }
}
