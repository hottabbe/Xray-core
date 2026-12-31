//! Xray's two bidirectional streaming RPCs over a shared HTTP/2 connection.
//! The Go transport registers a dynamic service descriptor, not the static
//! GRPCService method names in stream_grpc.pb.go.

mod client;
mod codec;
mod connection;
mod server;
mod stream;

use http::{HeaderMap, HeaderValue, header::CONTENT_TYPE};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode, utf8_percent_encode};
use xrustcore_proto::xray::transport::internet::grpc::encoding::Config;

use xrustcore_util::browser::{chrome_user_agent, edge_user_agent, firefox_user_agent};

use crate::{MemoryStreamConfig, TransportError, TransportSettings, http_common::authority};

#[derive(Default)]
pub(crate) struct Grpc {
    clients: client::Pool,
}

const CONTENT: &str = "application/grpc";
const STATUS: &str = "grpc-status";
const MESSAGE: &str = "grpc-message";
const MAX_HEADERS: u32 = 16 * 1024;
const CONNECTION_WINDOW: u32 = 1024 * 1024;

// Go net/url.PathEscape escapes '/' even when it's embedded in a legacy
// service name. Only a leading slash opts in to parsing individual segments.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b':')
    .remove(b'=')
    .remove(b'@');

fn paths(name: &str) -> (String, String) {
    let escape = |s: &str| utf8_percent_encode(s, SEGMENT).to_string();
    if let Some(path) = name.strip_prefix('/') {
        let (service, methods) = path.rsplit_once('/').unwrap_or(("", path));
        let service = service.split('/').map(escape).collect::<Vec<_>>().join("/");
        let mut methods = methods.split('|');
        let tun = methods.next().unwrap_or_default();
        let multi = methods.next().unwrap_or(tun);
        (
            format!("/{service}/{}", escape(tun)),
            format!("/{service}/{}", escape(multi)),
        )
    } else {
        let service = escape(name);
        (format!("/{service}/Tun"), format!("/{service}/TunMulti"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Single,
    Multi,
    // Both handlers have the same custom path. A single bytes field is
    // valid in either format; accept repeated fields in the other direction.
    Shared,
}

struct Settings {
    config: Config,
    tun: String,
    multi: String,
    user_agent: HeaderValue,
}

impl MemoryStreamConfig {
    /// Validate the selected gRPC payload without dialing or binding.
    pub fn validate_grpc_settings(&self) -> Result<(), TransportError> {
        if self.protocol_name != "grpc" {
            return Err(TransportError::UnsupportedTransport(
                self.protocol_name.clone(),
            ));
        }
        Settings::parse(self).map(|_| ())
    }
}

impl Settings {
    fn parse(config: &MemoryStreamConfig) -> Result<Self, TransportError> {
        let config: Config = match &config.transport_settings {
            None => Config::default(),
            Some(TransportSettings::Typed(message)) => message.unpack()?,
            _ => return Err(TransportError::InvalidConfig("expected gRPC settings")),
        };
        if config.service_name.len() > MAX_HEADERS as usize {
            return Err(TransportError::InvalidConfig("gRPC service name too large"));
        }
        if !config.authority.is_empty() && authority(&config.authority).is_none() {
            return Err(TransportError::InvalidConfig("invalid gRPC authority"));
        }
        let ua = match config.user_agent.as_str() {
            "" | "chrome" => chrome_user_agent().to_owned(),
            "edge" => edge_user_agent().to_owned(),
            "firefox" => firefox_user_agent().to_owned(),
            "golang" => String::new(),
            other => other.to_owned(),
        };
        let user_agent = HeaderValue::from_str(&ua)
            .map_err(|_| TransportError::InvalidConfig("invalid gRPC user-agent"))?;
        let (tun, multi) = paths(&config.service_name);
        if tun.len().max(multi.len()) + ua.len() + config.authority.len()
            > MAX_HEADERS as usize - 512
        {
            return Err(TransportError::InvalidConfig("gRPC headers too large"));
        }
        Ok(Self {
            config,
            tun,
            multi,
            user_agent,
        })
    }

    fn mode(&self, path: &str) -> Option<Mode> {
        if path == self.tun {
            Some(if self.tun == self.multi {
                Mode::Shared
            } else {
                Mode::Single
            })
        } else if path == self.multi {
            Some(Mode::Multi)
        } else {
            None
        }
    }
}

fn valid_content(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mime = value.split(';').next().unwrap_or_default().trim();
    values.next().is_none()
        && (mime.eq_ignore_ascii_case(CONTENT)
            || mime.eq_ignore_ascii_case("application/grpc+proto"))
}

fn identity(headers: &HeaderMap) -> bool {
    headers
        .get_all("grpc-encoding")
        .iter()
        .all(|v| v == "identity")
}

fn status(headers: &HeaderMap) -> Result<(), TransportError> {
    let mut values = headers.get_all(STATUS).iter();
    let code = values
        .next()
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()) && values.next().is_none())
        .and_then(|s| s.parse().ok())
        .ok_or(TransportError::Grpc("missing or invalid grpc-status"))?;
    if code == 0 {
        return Ok(());
    }
    let message = headers
        .get(MESSAGE)
        .map(|v| {
            percent_decode(v.as_bytes())
                .decode_utf8_lossy()
                .into_owned()
        })
        .unwrap_or_default();
    Err(TransportError::GrpcStatus { code, message })
}
