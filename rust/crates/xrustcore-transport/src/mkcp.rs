//! Xray mKCP over UDP. The socket applies UDP masks, ARQ provides an ordered
//! byte stream, and optional TLS wraps that stream (not individual packets).

mod arq;
mod listener;
mod mask;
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

use tokio::{net::UdpSocket, sync::Semaphore};
use xrustcore_core::async_trait;
use xrustcore_net::{Address, Destination, DialOptions, Network};
use xrustcore_proto::xray::transport::internet::kcp::Config;

use crate::{
    BoxStream, DialContext, MemoryStreamConfig, SecurityType, StreamDialer, TransportError,
    TransportSettings, raw, stream::with_budget, tls, unified_protocol_name,
};
use mask::Masks;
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
    fn parse(config: &MemoryStreamConfig) -> Result<(Self, Masks), TransportError> {
        use TransportError::{InvalidConfig, UnsupportedSetting};
        raw::validate_security(config)?;
        if !config.finalmask.tcp.is_empty() {
            return Err(UnsupportedSetting("mKCP TCP masks"));
        }
        if config.quic_params.is_some() {
            return Err(UnsupportedSetting("mKCP quicParams"));
        }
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
        let mtu = c.mtu as usize;
        if !(21..=MAX_PACKET).contains(&mtu) {
            return Err(InvalidConfig("mKCP MTU must be between 21 and 8192"));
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
            send_buffer: (c.max_sending_window as usize / mtu).min(limit),
        };
        Ok((settings, Masks::parse(&config.finalmask.udp, mtu)?))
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
    socket: UdpSocket,
    local: SocketAddr,
    settings: Settings,
    masks: Masks,
    memory: Arc<Semaphore>,
    connected: bool,
}

impl Endpoint {
    fn new(
        socket: UdpSocket,
        settings: Settings,
        masks: Masks,
        connected: bool,
    ) -> io::Result<Self> {
        Ok(Self {
            local: socket.local_addr()?,
            socket,
            masks,
            settings,
            memory: Arc::new(Semaphore::new(RECEIVE_BUDGET)),
            connected,
        })
    }

    async fn send(
        &self,
        peer: SocketAddr,
        conv: u16,
        segment: &Segment,
        buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        self.masks.begin(buf);
        segment.encode(conv, buf);
        self.masks.seal(buf)?;
        if self.connected {
            self.socket.send(buf).await?;
        } else {
            self.socket.send_to(buf, peer).await?;
        }
        Ok(())
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(SocketAddr, u16, Vec<Segment>)> {
        loop {
            let (n, peer) = self.socket.recv_from(buf).await?;
            if n <= MAX_PACKET
                && let Some(data) = self.masks.open(&mut buf[..n])
                && let Some((conv, segments)) = wire::decode(data)
            {
                return Ok((peer, conv, segments));
            }
        }
    }

    async fn client(&self, peer: SocketAddr, conv: u16, driver: Driver) {
        let session = driver.session.clone();
        let mut buf = vec![0; READ_SIZE];
        tokio::select! {
            () = driver.run(self) => {}
            () = async {
                loop {
                    match self.receive(&mut buf).await {
                        Ok((src, id, segments)) if src == peer && id == conv => session.input(segments),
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
            if let Some(tag) = ctx
                .dialer_proxy
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| ctx.stream_config.dialer_proxy())
            {
                return Err(TransportError::UnsupportedDialerProxy(tag.to_owned()));
            }
            raw::socket_options(ctx.stream_config.sockopt.as_ref(), false)?;
            let mut dest = udp(&ctx.destination)?;
            if let Some(ip) = ctx.resolved_addr {
                if !matches!(dest.address, Address::Domain(_)) {
                    return Err(TransportError::InvalidConfig(
                        "resolved_addr requires a domain destination",
                    ));
                }
                dest.address = ip.into();
            }
            let client = if ctx.stream_config.security_type == SecurityType::Tls {
                Some(tls::Client::prepare(&ctx).await?)
            } else {
                None
            };
            let socket = DialOptions {
                connect_timeout: ctx.timeout,
                address_family: ctx.address_family,
                domain_strategy: ctx.resolve_strategy,
                ..DialOptions::default()
            }
            .dial_udp(&dest)
            .await?;
            let peer = socket.peer_addr()?;
            let endpoint = Endpoint::new(socket, settings, masks, true)?;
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
                    () = endpoint.client(peer, conv, driver) => {}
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
