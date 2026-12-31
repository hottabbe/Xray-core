//! Hysteria v2 transport. HTTP/3 authenticates a QUIC connection once;
//! TCP streams and UDP sessions then share that connection. Destination,
//! packet ID and fragmentation fields belong to the Hysteria proxy.

mod client;
mod datagram;
mod masquerade;
mod server;
mod stream;

use std::{io, sync::Arc, time::Duration};

use http::{HeaderMap, HeaderName, HeaderValue, header};
use quinn::VarInt;
use xrustcore_proto::xray::transport::internet::hysteria::Config;

use crate::{MemoryStreamConfig, TransportError, TransportSettings, http_common::Endpoints, quic};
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

/// Send a Hysteria HTTP reverse proxy error to the application's error log.
pub type HysteriaMasqueradeErrorHandler = Arc<dyn Fn(&io::Error) + Send + Sync>;

const AUTH: &str = "hysteria-auth";
const UDP: &str = "hysteria-udp";
const RX: &str = "hysteria-cc-rx";
const PADDING: &str = "hysteria-padding";
const AUTH_OK: u16 = 233;
const MAX_HEADERS: u64 = 16 * 1024;
const H3_CONNECTION_FIELDS: [HeaderName; 5] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];
const TCP_REQUEST: u64 = 0x401;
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
    fn parse(memory: &MemoryStreamConfig) -> Result<(Self, quic::Setup), TransportError> {
        use TransportError::InvalidConfig;
        if memory.protocol_name != "hysteria" {
            return Err(TransportError::UnsupportedTransport(
                memory.protocol_name.clone(),
            ));
        }
        let setup = quic::Setup::parse(memory, quic::Profile::Hysteria)?;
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
        Ok((
            Self {
                auth: token(&config.auth)?,
                idle: Duration::from_secs(idle),
                masq: Masquerade::parse(config)?,
            },
            setup,
        ))
    }
}

fn remote_rx(headers: &HeaderMap) -> u64 {
    headers
        .get(RX)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_default()
}

fn padding() -> String {
    (0..fastrand::usize(256..2048))
        .map(|_| fastrand::alphanumeric())
        .collect()
}
