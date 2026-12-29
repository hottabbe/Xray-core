//! Hysteria v2 transport. HTTP/3 authenticates a QUIC connection once;
//! TCP streams and UDP sessions then share that connection. Destination,
//! packet ID and fragmentation fields belong to the Hysteria proxy.

mod client;
mod congestion;
mod datagram;
mod masquerade;
mod parameters;
mod server;
mod socket;
mod stream;

use std::{sync::Arc, time::Duration};

use http::{HeaderMap, HeaderValue};
use quinn::{TransportConfig, VarInt};
use xrustcore_net::{Destination, Network};
use xrustcore_proto::xray::transport::internet::{
    QuicParams, hysteria::Config, tls::Config as TlsConfig,
};

use crate::{
    MemoryStreamConfig, TransportError, TransportSettings, http_common::Endpoints, raw, tls,
};
use congestion::Rate;
pub use datagram::HysteriaDatagram;
use masquerade::Masquerade;

/// Identity returned by the proxy's validator after HTTP/3 authentication.
#[derive(Clone, Debug)]
pub struct HysteriaIdentity {
    pub email: Option<String>,
    pub level: u32,
    pub vless_route: u16,
}

/// Authorize an incoming token without retaining it in stream metadata.
pub type HysteriaValidator = Arc<dyn Fn(&str) -> Option<HysteriaIdentity> + Send + Sync>;

const AUTH: &str = "hysteria-auth";
const UDP: &str = "hysteria-udp";
const RX: &str = "hysteria-cc-rx";
const PADDING: &str = "hysteria-padding";
const AUTH_OK: u16 = 233;
const MAX_HEADERS: u64 = 16 * 1024;
const MAX_FRAME: u16 = 1200;
const TCP_REQUEST: u64 = 0x401;
const CLOSE_OK: VarInt = VarInt::from_u32(0x100);
const CLOSE_ERROR: VarInt = VarInt::from_u32(0x101);

#[derive(Default)]
pub(crate) struct Hysteria(Endpoints<Option<Arc<client::Client>>>);

impl MemoryStreamConfig {
    /// Validate Hysteria, QUIC parameters and TLS selection without I/O.
    /// Server identities, users and file roots are checked before binding.
    pub fn validate_hysteria_settings(&self) -> Result<(), TransportError> {
        Settings::parse(self).map(|_| ())
    }
}

struct Settings {
    auth: HeaderValue,
    idle: Duration,
    masq: Masquerade,
    quic: QuicParams,
    stream_window: VarInt,
    initial_window: VarInt,
    window: VarInt,
}

fn window(n: u64, default: u64) -> Result<VarInt, TransportError> {
    // Keep an explicit ceiling on per-connection memory advertised to peers.
    match n {
        0 => VarInt::from_u64(default),
        16_384..=1_073_741_824 => VarInt::from_u64(n),
        _ => {
            return Err(TransportError::InvalidConfig(
                "QUIC receive window outside 16 KiB..=1 GiB",
            ));
        }
    }
    .map_err(|_| TransportError::InvalidConfig("invalid QUIC window"))
}

fn token(value: &str) -> Result<HeaderValue, TransportError> {
    if value.len() > 8192 || value.trim() != value {
        return Err(TransportError::InvalidConfig("invalid Hysteria auth"));
    }
    let mut value = HeaderValue::from_bytes(value.as_bytes())
        .map_err(|_| TransportError::InvalidConfig("invalid Hysteria auth"))?;
    value.set_sensitive(true);
    Ok(value)
}

impl Settings {
    fn parse(
        memory: &MemoryStreamConfig,
    ) -> Result<(Self, TlsConfig, crate::finalmask::UdpChain), TransportError> {
        use TransportError::{InvalidConfig, UnsupportedSetting};
        if memory.protocol_name != "hysteria" {
            return Err(TransportError::UnsupportedTransport(
                memory.protocol_name.clone(),
            ));
        }
        raw::validate_security(memory)?;
        memory.finalmask.tcp_chain()?;
        let masks = memory.finalmask.udp_chain_for(1452)?;
        masks.validate_quic()?;
        let tls = tls::h3_settings(memory)?;
        let config: Config = match &memory.transport_settings {
            Some(TransportSettings::Typed(t)) => t.unpack()?,
            None => Config::default(),
            _ => return Err(InvalidConfig("expected Hysteria settings")),
        };
        let idle = match config.udp_idle_timeout {
            0 => 60,
            n @ 2..=600 => n as u64,
            _ => return Err(InvalidConfig("invalid Hysteria udpIdleTimeout")),
        };
        let mut q = memory.quic_params.clone().unwrap_or_default();
        q.disable_gso |= !masks.is_empty();
        congestion::validate(&q)?;
        if q.disable_stateless_reset {
            return Err(UnsupportedSetting("QUIC disableStatelessReset"));
        }
        if !matches!(q.max_idle_timeout, 0 | 4..=120)
            || !matches!(q.keep_alive_period, 0 | 2..=60)
            || !matches!(q.max_incoming_streams, 0 | 8..=65536)
        {
            return Err(InvalidConfig(
                "invalid QUIC timeout, keepalive or incoming stream limit",
            ));
        }
        if q.max_idle_timeout == 0 {
            q.max_idle_timeout = 30;
        }
        if q.max_incoming_streams == 0 {
            q.max_incoming_streams = 1024;
        }
        // Quinn only has a fixed stream window. Accept either knob alone,
        // but never silently ignore a request for stream auto-tuning.
        let stream_window = window(
            q.init_stream_receive_window
                .max(q.max_stream_receive_window),
            8 << 20,
        )?;
        if q.init_stream_receive_window != 0
            && q.max_stream_receive_window != 0
            && q.init_stream_receive_window != q.max_stream_receive_window
        {
            return Err(UnsupportedSetting("QUIC variable stream window"));
        }
        let window_max = window(q.max_conn_receive_window, 20 << 20)?;
        let initial_window = window(
            q.init_conn_receive_window,
            window_max.into_inner().min(20 << 20),
        )?;
        if q.max_conn_receive_window != 0 && initial_window > window_max {
            return Err(InvalidConfig(
                "QUIC initial connection window exceeds maximum",
            ));
        }
        Ok((
            Self {
                auth: token(&config.auth)?,
                idle: Duration::from_secs(idle),
                masq: Masquerade::parse(config)?,
                stream_window,
                initial_window,
                window: window_max.max(initial_window),
                quic: q,
            },
            tls,
            masks,
        ))
    }

    fn transport(&self, server: bool, rate: &Arc<Rate>) -> Arc<TransportConfig> {
        let q = &self.quic;
        let mut t = TransportConfig::default();
        t.stream_receive_window(self.stream_window)
            .receive_window(self.initial_window)
            .max_idle_timeout(Some(
                VarInt::from_u32(q.max_idle_timeout as u32 * 1000).into(),
            ))
            .initial_mtu(1252)
            .enable_segmentation_offload(!q.disable_gso)
            .datagram_receive_buffer_size(Some(256 * 1024))
            .datagram_send_buffer_size(256 * 1024);
        if server {
            t.max_concurrent_bidi_streams((q.max_incoming_streams as u32).into());
        } else if q.keep_alive_period > 0 {
            let secs = q.keep_alive_period.min(q.max_idle_timeout / 2);
            t.keep_alive_interval(Some(Duration::from_secs(secs as u64)));
        }
        if q.disable_path_mtu_discovery
            || !cfg!(any(
                target_os = "linux",
                target_os = "windows",
                target_os = "macos"
            ))
        {
            t.mtu_discovery_config(None);
        }
        congestion::configure(&mut t, q, rate);
        Arc::new(t)
    }

    fn authenticated(&self, conn: &quinn::Connection, rate: &Rate, headers: &HeaderMap) {
        let remote_rx = headers
            .get(RX)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_default();
        rate.negotiate(&self.quic, conn.side().is_server(), remote_rx);
        if self.window > self.initial_window {
            conn.set_receive_window(self.window);
        }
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

fn padding() -> String {
    (0..fastrand::usize(256..2048))
        .map(|_| fastrand::alphanumeric())
        .collect()
}
