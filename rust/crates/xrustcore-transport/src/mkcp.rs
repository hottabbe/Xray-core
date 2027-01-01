//! Xray mKCP over UDP. The socket applies UDP masks, ARQ provides an ordered
//! byte stream, and optional TLS wraps that stream (not individual packets).

mod arq;
mod listener;
mod session;
#[cfg(test)]
mod tests;
mod wire;

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
};

use tokio::sync::Semaphore;
use xrustcore_core::async_trait;
use xrustcore_net::{Destination, Network};
use xrustcore_proto::xray::transport::internet::kcp::Config;

use crate::{
    BoxStream, DialContext, MemoryStreamConfig, SecurityType, StreamDialer, TransportError,
    TransportSettings,
    finalmask::{PacketIo, UdpChain},
    raw,
    stream::with_budget,
    tls, unified_protocol_name,
};
use session::Driver;
use wire::Segment;

// Xray's kcp listener reads common/buf.Size bytes, or 4096 with HeaderConn.
const MAX_PACKET: usize = 8192;
// Detect truncation instead of accepting a valid prefix of an oversized UDP
// packet. Winsock reports WSAEMSGSIZE instead of returning a truncated slice.
const READ_SIZE: usize = if cfg!(windows) {
    65_536
} else {
    MAX_PACKET + 1
};
const RECEIVE_BUDGET: usize = 64 * 1024 * 1024;
const MAX_WINDOW_BYTES: usize = 8 * 1024 * 1024;
const MAX_SEGMENTS: usize = 16_384;

pub(crate) struct Mkcp(AtomicU16);

impl Default for Mkcp {
    fn default() -> Self {
        Self(AtomicU16::new(fastrand::u16(..)))
    }
}

#[derive(Clone, Copy)]
struct Settings {
    mtu: usize,
    tti: u32,
    uplink: usize,
    downlink: u32,
    multiplier: usize,
    send_buffer: usize,
}

impl MemoryStreamConfig {
    /// Validate the selected mKCP settings and UDP masks without opening a socket.
    pub fn validate_kcp_settings(&self) -> Result<(), TransportError> {
        if unified_protocol_name(&self.protocol_name) != "mkcp" {
            return Err(TransportError::UnsupportedTransport(
                self.protocol_name.clone(),
            ));
        }
        Settings::parse(self).map(|_| ())
    }
}

impl Settings {
    fn parse(config: &MemoryStreamConfig) -> Result<(Self, UdpChain), TransportError> {
        use TransportError::InvalidConfig;
        raw::validate_security(config)?;
        config.finalmask.tcp_chain()?;
        // Go calls kcp.NewConfig only if there is no selected TransportConfig.
        // Explicit zero capacities are valid (the minimum window is 8).
        let c: Config = match &config.transport_settings {
            None => Config {
                mtu: 1350,
                tti: 50,
                uplink_capacity: 5,
                downlink_capacity: 20,
                cwnd_multiplier: 1,
                max_sending_window: 2 * 1024 * 1024,
            },
            Some(TransportSettings::Typed(message)) => message.unpack()?,
            _ => return Err(InvalidConfig("expected mKCP settings")),
        };
        if c.mtu < 21 {
            return Err(InvalidConfig("mKCP MTU must be at least 21"));
        }
        if !(10..=1000).contains(&c.tti) {
            return Err(InvalidConfig("mKCP TTI must be between 10 and 1000"));
        }
        if c.cwnd_multiplier == 0 {
            return Err(InvalidConfig("mKCP cwndMultiplier must be at least 1"));
        }
        if c.max_sending_window < c.mtu {
            return Err(InvalidConfig("mKCP maxSendingWindow must be at least MTU"));
        }
        // Go accepts larger configured MTUs, but its fixed-size receive and
        // segment serialization buffers cannot carry packets above this size.
        // Keep the configured MTU for window calculations, segment safely on wire.
        let mtu = (c.mtu as usize).min(MAX_PACKET);
        let limit = MAX_SEGMENTS.min(MAX_WINDOW_BYTES / mtu);
        let in_flight = |capacity: u32| {
            let size =
                u64::from(capacity) * 1024 * 1024 / u64::from(c.mtu) / u64::from(1000 / c.tti);
            size.clamp(8, limit as u64) as usize
        };
        let settings = Self {
            mtu,
            tti: c.tti,
            uplink: in_flight(c.uplink_capacity),
            downlink: in_flight(c.downlink_capacity) as u32,
            multiplier: c.cwnd_multiplier as usize,
            send_buffer: ((c.max_sending_window / c.mtu) as usize).min(limit),
        };
        Ok((settings, config.finalmask.udp_chain_for(mtu)?))
    }
}

fn udp(dest: &Destination) -> Result<Destination, TransportError> {
    if !matches!(dest.network, Network::Tcp | Network::Udp) {
        return Err(TransportError::UnsupportedNetwork(dest.network));
    }
    Ok(Destination::new(
        Network::Udp,
        dest.address.clone(),
        dest.port,
    )?)
}

struct Endpoint {
    socket: PacketIo,
    local: SocketAddr,
    settings: Settings,
    memory: Arc<Semaphore>,
}

impl Endpoint {
    fn new(socket: PacketIo, settings: Settings) -> io::Result<Self> {
        Ok(Self {
            local: socket.local_addr()?,
            socket,
            settings,
            memory: Arc::new(Semaphore::new(RECEIVE_BUDGET)),
        })
    }

    async fn send(
        &self,
        peer: SocketAddr,
        conv: u16,
        segment: &Segment,
        buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        buf.clear();
        segment.encode(conv, buf);
        self.socket.send_buf(buf, peer).await
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(SocketAddr, u16, Vec<Segment>)> {
        loop {
            let (n, peer) = self.socket.recv_from(buf).await?;
            if n <= MAX_PACKET
                && let Some((conv, segments)) = wire::decode(&buf[..n])
            {
                return Ok((peer, conv, segments));
            }
        }
    }

    async fn client(&self, conv: u16, driver: Driver) {
        let session = driver.session.clone();
        let mut buf = vec![0; READ_SIZE];
        tokio::select! {
            () = driver.run(self) => {}
            () = async {
                loop {
                    match self.receive(&mut buf).await {
                        // The connected UDP socket enforces the current peer, which
                        // may have changed since dial when udphop is configured.
                        Ok((_, id, segments)) if id == conv => session.input(segments),
                        Ok(_) => {}
                        Err(error) => {
                            session.fail(error.kind());
                            break;
                        }
                    }
                }
            } => {}
        }
    }
}

#[async_trait]
impl StreamDialer for Mkcp {
    async fn dial(&self, ctx: DialContext) -> Result<BoxStream, TransportError> {
        with_budget(&ctx.cancel, ctx.timeout, async {
            let (settings, masks) = Settings::parse(&ctx.stream_config)?;
            let dest = udp(&ctx.destination)?;
            let client = if ctx.stream_config.security_type == SecurityType::Tls {
                Some(tls::Client::prepare(&ctx).await?)
            } else {
                None
            };
            let socket = masks.dial(&ctx, dest).await?;
            let peer = socket.peer_addr()?;
            let endpoint = Endpoint::new(socket, settings)?;
            let conv = self.0.fetch_add(1, Ordering::Relaxed);
            let (driver, stream) = Driver::open(&endpoint, peer, conv);
            // No separate handshake in mKCP. An initial PING also opens the
            // conversation for protocols where the server speaks first.
            let ping = Segment::Command {
                terminate: false,
                close: false,
                sending_next: 0,
                next: 0,
                rto: 100,
            };
            endpoint.send(peer, conv, &ping, &mut Vec::new()).await?;
            let cancel = ctx.cancel.child_token();
            let handshake = cancel.clone().drop_guard();
            tokio::spawn(async move {
                tokio::select! {
                    () = cancel.cancelled() => {}
                    () = endpoint.client(conv, driver) => {}
                }
            });
            let result = match client {
                Some(client) => client.connect(stream).await,
                None => Ok(stream),
            };
            handshake.disarm();
            result
        })
        .await
    }
}
