use std::{io, net::SocketAddr};

use tokio::{net::UdpSocket, sync::Mutex, time::Instant};
use xrustcore_net::{Address, Destination, DialOptions, Network};
use xrustcore_proto::Name;

use super::{
    FinalMask, InvalidMask, TransportError, UDP_READ_SIZE, UDP_SIZE, UnsupportedSetting,
    check_chain,
    custom::Prefix,
    delay,
    filter::Filter,
    header::Headers,
    hop::{Hop, Socket},
    noise::Noise,
    proto,
    salamander::Gecko,
    unpack,
};
use crate::{DialContext, raw};

enum Stage {
    Filter(Filter),
    Headers(Headers),
    Custom(Prefix),
    Gecko(Gecko),
    Noise(Noise),
}

/// A stateful mask chain for one UDP socket, including any per-peer state.
pub struct UdpChain {
    stages: Vec<Stage>,
    hop: Option<Hop>,
    burst: bool,
    limited: bool,
}

impl FinalMask {
    pub fn udp_chain(&self) -> Result<UdpChain, TransportError> {
        self.udp_chain_for(0)
    }

    pub(crate) fn udp_chain_for(&self, mtu: usize) -> Result<UdpChain, TransportError> {
        check_chain(&self.udp)?;
        let mut stages = Vec::new();
        let mut hop = None;
        let mut burst = false;
        let mut gecko = false;
        let mut limited = false;
        let mut size = mtu;
        let mut messages = self.udp.as_slice();
        while let Some((m, rest)) = messages.split_first() {
            let name = &m.r#type;
            if Headers::supports(m) {
                let count = messages.iter().take_while(|m| Headers::supports(m)).count();
                let headers = Headers::parse(&messages[..count])?;
                limited = true;
                size += headers.overhead;
                stages.push(Stage::Headers(headers));
                messages = &messages[count..];
                continue;
            }
            if name == &proto::filter::Config::full_name() {
                stages.push(Stage::Filter(Filter::new(unpack(m)?)?));
            } else if name == &proto::header::custom::UdpConfig::full_name() {
                let prefix = Prefix::new(unpack(m)?)?;
                limited |= prefix.overhead() != 0;
                size += prefix.overhead();
                stages.push(Stage::Custom(prefix));
            } else if name == &proto::salamander::GeckoConfig::full_name() {
                if gecko {
                    return Err(UnsupportedSetting("nested Gecko masks"));
                }
                gecko = true;
                let g = Gecko::new(unpack(m)?)?;
                size = (size + 8).max(g.max);
                stages.push(Stage::Gecko(g));
            } else if name == &proto::noise::Config::full_name() {
                if burst {
                    return Err(UnsupportedSetting("multiple noise masks"));
                }
                burst = true;
                let noise = Noise::new(unpack(m)?)?;
                size = size.max(noise.max_size);
                stages.push(Stage::Noise(noise));
            } else if name == &proto::udphop::Config::full_name() {
                if !rest.is_empty() {
                    return Err(InvalidMask("udphop must be last in config order"));
                }
                hop = Some(Hop::new(unpack(m)?)?);
            } else {
                return Err(UnsupportedSetting("finalmask UDP type"));
            }
            messages = rest;
        }
        limited |= gecko || hop.is_some();
        if limited && size > UDP_SIZE {
            return Err(InvalidMask("masked datagram exceeds 4096 bytes"));
        }
        Ok(UdpChain {
            stages,
            hop,
            burst,
            limited,
        })
    }
}

// Extra datagrams emitted *before* the original, in order, and the delay
// after each one. The one-to-one fast path never allocates this vector.
pub(crate) type Prelude = Vec<(Vec<u8>, u64)>;

fn packets<'a>(
    extra: &'a mut Prelude,
    packet: &'a mut Vec<u8>,
) -> impl Iterator<Item = &'a mut Vec<u8>> {
    extra
        .iter_mut()
        .map(|(p, _)| p)
        .chain(std::iter::once(packet))
}

impl UdpChain {
    pub fn is_empty(&self) -> bool {
        self.stages.is_empty() && self.hop.is_none()
    }

    /// Validate masks that require a client dial before binding a listener.
    pub fn validate_server(&self) -> Result<(), TransportError> {
        if self.hop.is_some() {
            return Err(UnsupportedSetting("udphop is client only"));
        }
        Ok(())
    }

    pub(crate) fn validate_quic(&self) -> Result<(), TransportError> {
        if self.hop.is_some()
            || self
                .stages
                .iter()
                .any(|s| matches!(s,Stage::Noise(n) if n.delayed()))
        {
            return Err(UnsupportedSetting("QUIC udphop or delayed noise"));
        }
        Ok(())
    }

    pub(crate) fn encode(
        &self,
        client: bool,
        peer: SocketAddr,
        packet: &mut Vec<u8>,
    ) -> io::Result<Prelude> {
        if self.limited && packet.len() > UDP_SIZE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut extra = Prelude::new();
        for stage in &self.stages {
            match stage {
                Stage::Noise(noise) => {
                    let mut burst = noise.before(peer)?;
                    burst.append(&mut extra);
                    extra = burst;
                }
                Stage::Gecko(gecko) => {
                    let mut frames = Vec::new();
                    for (data, ms) in extra {
                        let parts = gecko.encode(&data)?;
                        let count = parts.len();
                        for (i, p) in parts.into_iter().enumerate() {
                            frames.push((p, if i + 1 == count { ms } else { 0 }));
                        }
                    }
                    let mut parts = gecko.encode(packet)?;
                    *packet = parts.pop().ok_or(io::ErrorKind::InvalidInput)?;
                    frames.extend(parts.into_iter().map(|p| (p, 0)));
                    extra = frames;
                }
                Stage::Filter(_) => {}
                Stage::Headers(headers) => {
                    for data in packets(&mut extra, packet) {
                        headers.seal(data)?;
                    }
                }
                Stage::Custom(prefix) => {
                    for data in packets(&mut extra, packet) {
                        prefix
                            .prepend(client, peer, data)
                            .map_err(io::Error::other)?;
                    }
                }
            }
        }
        if self.limited && packets(&mut extra, packet).any(|p| p.len() > UDP_SIZE) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(extra)
    }

    pub(crate) fn sent(&self, peer: SocketAddr) {
        if self.burst {
            for stage in &self.stages {
                if let Stage::Noise(plan) = stage {
                    plan.sent(peer);
                }
            }
        }
    }

    pub(crate) fn decode(
        &self,
        client: bool,
        peer: SocketAddr,
        buf: &mut [u8],
        mut n: usize,
    ) -> Option<usize> {
        if n > buf.len() || (self.limited && n > UDP_SIZE) {
            return None;
        }
        for stage in self.stages.iter().rev() {
            match stage {
                Stage::Filter(f) if !client && !f.allows(Some(peer.ip())) => return None,
                Stage::Headers(h) => {
                    n = h.open(&mut buf[..n])?.len();
                    buf.copy_within(h.prefix..h.prefix + n, 0);
                }
                Stage::Custom(p) => {
                    let offset = p.strip(client, peer, &buf[..n])?;
                    buf.copy_within(offset..n, 0);
                    n -= offset;
                }
                Stage::Gecko(g) => n = g.decode(peer, buf, n)?,
                _ => {}
            }
        }
        Some(n)
    }

    /// Open a connected UDP client, resolving the configured endpoint only
    /// after a possible per-connection hop has selected its address.
    /// The caller sets the cancellation and timeout budget for this operation.
    pub async fn dial(
        self,
        ctx: &DialContext,
        mut dest: Destination,
    ) -> Result<PacketIo, TransportError> {
        if dest.network != Network::Udp {
            return Err(TransportError::UnsupportedNetwork(dest.network));
        }
        if let Some(tag) = ctx
            .dialer_proxy
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| ctx.stream_config.dialer_proxy())
        {
            return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
        }
        raw::socket_options(ctx.stream_config.sockopt.as_ref(), false)?;
        if let Some(ip) = ctx.resolved_addr {
            if !matches!(dest.address, Address::Domain(_)) {
                return Err(TransportError::InvalidConfig(
                    "resolved_addr requires a domain destination",
                ));
            }
            dest.address = ip.into();
        }
        if let Some(hop) = &self.hop {
            hop.initial(&mut dest)?;
        }
        let options = DialOptions {
            connect_timeout: ctx.timeout,
            address_family: ctx.address_family,
            domain_strategy: ctx.resolve_strategy,
            ..DialOptions::default()
        };
        let socket = options.dial_udp(&dest).await?;
        let peer = socket.peer_addr()?;
        let socket = Socket::client(socket, self.hop.as_ref(), options);
        Ok(self.attach(socket, Some(peer)))
    }

    /// Wrap an existing connected socket. Masks which own dial require
    /// [`crate::raw::dial_udp`] instead.
    pub fn wrap_client(self, socket: UdpSocket) -> Result<PacketIo, TransportError> {
        if self.hop.is_some() {
            return Err(UnsupportedSetting("udphop requires dial_udp"));
        }
        let peer = socket.peer_addr()?;
        Ok(self.attach(Socket::Fixed(socket), Some(peer)))
    }

    pub fn wrap_server(self, socket: UdpSocket) -> Result<PacketIo, TransportError> {
        self.validate_server()?;
        Ok(self.attach(Socket::Fixed(socket), None))
    }

    fn attach(self, socket: Socket, peer: Option<SocketAddr>) -> PacketIo {
        let next = self.hop.as_ref().and_then(Hop::deadline);
        PacketIo {
            socket,
            peer,
            masks: self,
            write: Mutex::new(next),
        }
    }
}

/// Tokio packet socket with one mask chain. `recv_from` skips rejected or
/// malformed packets. Noise is ordinary wire data, not a receive-side filter.
pub struct PacketIo {
    socket: Socket,
    peer: Option<SocketAddr>,
    masks: UdpChain,
    write: Mutex<Option<Instant>>,
}

impl PacketIo {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Logical peer of a dialled socket (stable across remote hops).
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.peer.ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.send_to(data, self.peer_addr()?).await
    }

    pub async fn send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        if self.peer.is_some_and(|addr| addr != peer) || data.len() > u16::MAX as usize {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.masks.is_empty() {
            self.write_packet(data, peer).await?;
        } else {
            self.send_buf(&mut data.to_vec(), peer).await?;
        }
        Ok(data.len())
    }

    pub(crate) async fn send_buf(&self, data: &mut Vec<u8>, peer: SocketAddr) -> io::Result<()> {
        let _guard = if self.masks.burst || self.masks.hop.is_some() {
            let mut next = self.write.lock().await;
            if let Some(hop) = &self.masks.hop {
                hop.update(&self.socket, &mut next).await?;
            }
            Some(next)
        } else {
            None
        };
        let extra = self.masks.encode(self.peer.is_some(), peer, data)?;
        for (frame, ms) in extra {
            self.write_packet(&frame, peer).await?;
            delay(ms).await;
        }
        self.write_packet(data, peer).await?;
        self.masks.sent(peer);
        Ok(())
    }

    async fn write_packet(&self, data: &[u8], peer: SocketAddr) -> io::Result<()> {
        let n = self
            .socket
            .write(data, self.peer.is_none().then_some(peer))
            .await?;
        if n != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    pub async fn recv_from(&self, out: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if self.masks.limited && out.len() < UDP_READ_SIZE {
            let mut scratch = vec![0; UDP_READ_SIZE];
            let (n, peer) = self.receive(&mut scratch).await?;
            let n = n.min(out.len());
            out[..n].copy_from_slice(&scratch[..n]);
            return Ok((n, peer));
        }
        self.receive(out).await
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let (n, peer) = self.socket.recv_from(buf).await?;
            if let Some(n) =
                self.masks
                    .decode(self.peer.is_some(), self.peer.unwrap_or(peer), buf, n)
            {
                return Ok((n, peer));
            }
        }
    }
}
