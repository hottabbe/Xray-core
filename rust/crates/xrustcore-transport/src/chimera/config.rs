use std::time::Duration;

use http::{HeaderMap, HeaderValue, uri::Authority};
use xrustcore_net::{Destination, Network};
use xrustcore_proto::xray::transport::internet::{chimera::Config, tls};
use zeroize::Zeroizing;

use super::{Route12Config, TrafficProfile, headers, route12::Direct};
use crate::{
    MemoryStreamConfig, SecurityType, TransportError,
    TransportError::InvalidConfig,
    TransportSettings, raw,
    tls::{PeerVerification, TlsVersion},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    StreamOne,
    Breaker,
}

/// Validated protobuf fields. Deliberately no Debug: headers, Bearer and
/// Route12 keys are subscription credentials.
pub struct ChimeraConfig {
    pub host: String,
    pub path: String,
    pub query: String,
    pub mode: Mode,
    pub traffic: TrafficProfile,
    pub route12: Option<Route12Config>,
    pub tls13_tunnel: bool,
    pub open_timeout: Option<Duration>,
    pub reuse_timeout: Option<Duration>,
    pub tcp_not_sent_lowat: u32,
    pub breaker_pipeline: bool,
    pub client_header_limit: u32,
    pub server_header_limit: u32,
    pub(super) headers: HeaderMap,
    pub(super) token: Zeroizing<String>,
    pub(super) web_root: String,
    pub(super) index: String,
    pub(super) not_found: String,
    pub(super) server_header: Option<HeaderValue>,
    pub(super) redirect: Option<HeaderValue>,
}

fn file_name(value: String, default: &str) -> Result<String, TransportError> {
    if value.len() > 255
        || value.contains(['/', '\\', '\0', '\r', '\n'])
        || matches!(value.as_str(), "." | "..")
    {
        return Err(InvalidConfig("chimera: invalid static file name"));
    }
    Ok(if value.is_empty() {
        default.into()
    } else {
        value
    })
}

fn redirect(url: &str) -> Result<Option<HeaderValue>, TransportError> {
    if url.is_empty() {
        return Ok(None);
    }
    let bad = || InvalidConfig("chimera: invalid redirectUrl");
    let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if url.len() > 2048
        || url.contains('\t')
        || !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || headers::authority(host).is_none()
        || !headers::valid_escapes(rest.split('?').next().unwrap_or_default())
    {
        return Err(bad());
    }
    HeaderValue::from_str(url).map(Some).map_err(|_| bad())
}

impl TryFrom<Config> for ChimeraConfig {
    type Error = TransportError;

    fn try_from(c: Config) -> Result<Self, Self::Error> {
        if c.path.len() > 2048 || c.path.contains(['\r', '\n', '\0']) {
            return Err(InvalidConfig("chimera: invalid path"));
        }
        let (raw, query) = c.path.split_once('?').unwrap_or((&c.path, ""));
        let path = if raw.starts_with('/') {
            raw.to_owned()
        } else {
            format!("/{raw}")
        };
        let mode = match c.mode.as_str() {
            "" | "stream-one" => Mode::StreamOne,
            "chimera-16kb" => Mode::Breaker,
            _ => return Err(InvalidConfig("chimera: unsupported mode")),
        };
        let traffic = match c.traffic_profile.as_str() {
            "" | "standard" => TrafficProfile::Standard,
            "max-chat" => TrafficProfile::MaxChat,
            "max-feed" => TrafficProfile::MaxFeed,
            _ => return Err(InvalidConfig("chimera: unsupported trafficProfile")),
        };
        if c.web_root.len() > 4096 || c.web_root.contains(['\r', '\n', '\0']) {
            return Err(InvalidConfig("chimera: invalid webRoot"));
        }
        let server_header = match c.server_header.as_str() {
            "" => None,
            s if s.len() <= 128 => Some(
                HeaderValue::from_str(s)
                    .map_err(|_| InvalidConfig("chimera: invalid serverHeader"))?,
            ),
            _ => return Err(InvalidConfig("chimera: invalid serverHeader")),
        };
        if !(0..=1_048_576).contains(&c.max_header_bytes) {
            return Err(InvalidConfig("chimera: invalid maxHeaderBytes"));
        }
        if !matches!(c.open_timeout_ms, 0 | 1000..=120000) {
            return Err(InvalidConfig("chimera: invalid openTimeoutMs"));
        }
        if !matches!(c.reuse_timeout_ms, 0 | 500..=60000)
            || (c.open_timeout_ms != 0 && c.reuse_timeout_ms >= c.open_timeout_ms)
        {
            return Err(InvalidConfig("chimera: invalid reuseTimeoutMs"));
        }
        if !matches!(c.tcp_not_sent_lowat, 0 | 4096..=262144) {
            return Err(InvalidConfig("chimera: invalid tcpNotSentLowat"));
        }
        let token = Zeroizing::new(c.token);
        let prefix = token.trim_end_matches('=');
        if token.len() > 512
            || token.len() - prefix.len() > 2
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~+/-".contains(&b))
        {
            return Err(InvalidConfig("chimera: invalid bearer token"));
        }
        let route12 = c.route12.map(Route12Config::try_from).transpose()?;
        if c.tls13_tunnel && (route12.is_some() || token.is_empty() || !headers::dns_name(&c.host))
        {
            return Err(InvalidConfig(
                "chimera: tls13Tunnel requires DNS host, token and no route12",
            ));
        }
        if route12
            .as_ref()
            .is_some_and(|r| r.direct == Direct::Tls13Full)
            && token.is_empty()
        {
            return Err(InvalidConfig("chimera: tls13-full requires a token"));
        }
        let limit = |default| {
            if c.max_header_bytes == 0 {
                default
            } else {
                c.max_header_bytes as u32
            }
        };
        let timeout = |ms: u32| (ms != 0).then(|| Duration::from_millis(ms.into()));
        Ok(Self {
            host: c.host,
            path,
            query: query.to_owned(),
            mode,
            traffic,
            route12,
            tls13_tunnel: c.tls13_tunnel,
            open_timeout: timeout(c.open_timeout_ms),
            reuse_timeout: timeout(c.reuse_timeout_ms),
            tcp_not_sent_lowat: c.tcp_not_sent_lowat,
            breaker_pipeline: c.breaker_pipeline,
            client_header_limit: limit(256 << 10),
            server_header_limit: limit(8192),
            headers: headers::parse(c.headers, &token)?,
            token,
            web_root: c.web_root,
            index: file_name(c.index_file, "index.html")?,
            not_found: file_name(c.not_found_file, "404.html")?,
            server_header,
            redirect: redirect(&c.redirect_url)?,
        })
    }
}

impl MemoryStreamConfig {
    /// Validate the listener/outbound distinction at runtime configuration
    /// time, including protobufs that bypassed the text schema.
    pub fn validate_chimera_role(&self, inbound: bool) -> Result<(), TransportError> {
        let (cfg, tls) = ChimeraConfig::parse(self)?;
        if inbound {
            if cfg.route12.is_some() {
                return Err(InvalidConfig("chimera: route12 is a client setting"));
            }
            if tls.is_some_and(|t| {
                !t.certificate.iter().any(|c| {
                    c.usage == i32::from(tls::certificate::Usage::Encipherment)
                        && (!c.key.is_empty() || !c.key_path.is_empty())
                        && (!c.certificate.is_empty() || !c.certificate_path.is_empty())
                })
            }) {
                return Err(InvalidConfig("chimera: missing TLS server identity"));
            }
        } else {
            cfg.client_tls(tls.as_ref(), false)?;
        }
        Ok(())
    }

    /// Validate destination-dependent Route12 settings during handler construction.
    pub fn validate_chimera_destination(&self, dest: &Destination) -> Result<(), TransportError> {
        let (config, _) = ChimeraConfig::parse(self)?;
        config.check_destination(dest)
    }

    /// Validate common Chimera settings (including role-specific Route12
    /// and tls13Tunnel). Use `ClientPlan::new` for destination-dependent
    /// checks and strict outbound TLS, also for standalone HTTPS.
    pub fn validate_chimera_settings(&self) -> Result<(), TransportError> {
        let (cfg, tls) = ChimeraConfig::parse(self)?;
        if cfg.route12.is_some() {
            cfg.client_tls(tls.as_ref(), true)?;
        }
        Ok(())
    }
}

impl ChimeraConfig {
    pub fn breaker_path(&self) -> String {
        self.subpath("16kb/")
    }

    pub(super) fn subpath(&self, tail: &str) -> String {
        format!(
            "{}/{tail}",
            self.path.strip_suffix('/').unwrap_or(&self.path)
        )
    }

    pub(super) fn tls13_full(&self) -> bool {
        self.route12
            .as_ref()
            .is_some_and(|r| r.direct == Direct::Tls13Full)
    }

    pub(super) fn settings(memory: &MemoryStreamConfig) -> Result<Config, TransportError> {
        match &memory.transport_settings {
            Some(TransportSettings::Typed(message)) => Ok(message.unpack()?),
            None => Ok(Config::default()),
            _ => Err(InvalidConfig("expected chimera settings")),
        }
    }

    pub(super) fn parse(
        memory: &MemoryStreamConfig,
    ) -> Result<(Self, Option<tls::Config>), TransportError> {
        if memory.protocol_name != "chimera" {
            return Err(TransportError::UnsupportedTransport(
                memory.protocol_name.clone(),
            ));
        }
        raw::validate_base(memory)?;
        let cfg = Self::try_from(Self::settings(memory)?)?;
        let tls = memory
            .security_settings
            .as_ref()
            .map(|m| m.unpack::<tls::Config>())
            .transpose()?;
        if memory.security_type == SecurityType::Tls && tls.is_none() {
            return Err(InvalidConfig("chimera: missing TLS settings"));
        }
        if let Some(t) = &tls {
            if memory.tls.verification == PeerVerification::AllowInsecure {
                return Err(InvalidConfig(
                    "chimera: standard certificate verification required",
                ));
            }
            if t.max_version == "1.2" && t.min_version == "1.2" && !t.ech_config_list.is_empty() {
                return Err(InvalidConfig("ECH requires TLS 1.3"));
            }
            let dedicated = cfg.tls13_tunnel || cfg.tls13_full();
            if dedicated && (!t.ech_config_list.is_empty() || !t.ech_server_keys.is_empty()) {
                return Err(TransportError::UnsupportedSecurity(SecurityType::Ech));
            }
            let same_name = cfg
                .route12
                .as_ref()
                .is_some_and(|r| r.require_same_name || r.direct == Direct::ResumeOnly);
            if (dedicated || same_name) && (custom_verification(t) || key_logging(t)) {
                return Err(InvalidConfig(
                    "chimera: standard certificate verification without key logging required",
                ));
            }
        }
        if cfg.tls13_tunnel || cfg.tls13_full() {
            let t = tls.as_ref().ok_or(InvalidConfig("chimera: TLS required"))?;
            if t.min_version != "1.3"
                || t.max_version != "1.3"
                || t.enable_session_resumption
                || !t.next_protocol.is_empty()
                || !t.fingerprint.is_empty()
            {
                return Err(InvalidConfig(
                    "chimera: expected full TLS 1.3 without ALPN or fingerprint",
                ));
            }
            if cfg.tls13_tunnel && t.certificate.is_empty() {
                return Err(InvalidConfig("chimera: tls13Tunnel requires a certificate"));
            }
        }
        Ok((cfg, tls))
    }

    fn check_destination(&self, dest: &Destination) -> Result<(), TransportError> {
        if self
            .route12
            .as_ref()
            .is_some_and(|r| r.bootstrap_port == Some(dest.port.get()))
        {
            return Err(InvalidConfig(
                "chimera: bootstrapPort must differ from destination port",
            ));
        }
        Ok(())
    }

    fn client_tls(&self, tls: Option<&tls::Config>, dialing: bool) -> Result<(), TransportError> {
        let t = tls.ok_or(InvalidConfig("chimera requires TLS security"))?;
        if self.tls13_tunnel {
            return Err(InvalidConfig("chimera: tls13Tunnel is a listener setting"));
        }
        if !self.tls13_full() {
            if t.fingerprint != "yandex" || t.next_protocol != ["h2"] {
                return Err(InvalidConfig(
                    "chimera requires fingerprint yandex and ALPN h2",
                ));
            }
            // Go's Chimera dialer requires explicit versions, but omitted
            // bounds are valid at core.New time.
            let check_versions = dialing || !t.min_version.is_empty() || !t.max_version.is_empty();
            if check_versions
                && !matches!(
                    (t.min_version.as_str(), t.max_version.as_str()),
                    ("1.2", "1.2" | "1.3") | ("1.3", "1.3")
                )
            {
                return Err(InvalidConfig("chimera requires TLS 1.2 or TLS 1.3"));
            }
            if check_versions && self.route12.is_some() && t.max_version != "1.2" {
                return Err(InvalidConfig("chimera: route12 requires TLS 1.2 only"));
            }
        }
        if let Some(route) = &self.route12 {
            route.check_identity(&t.server_name, &self.host, t.enable_session_resumption)?;
        }
        Ok(())
    }
}

fn custom_verification(tls: &tls::Config) -> bool {
    !tls.verify_peer_cert_by_name.is_empty() || !tls.pinned_peer_cert_sha256.is_empty()
}

pub(super) fn key_logging(tls: &tls::Config) -> bool {
    !matches!(tls.master_key_log.as_str(), "" | "none")
}

/// Verified name and HTTP authority are independent of the clear Route12 SNI.
pub struct ClientPlan {
    pub(super) config: ChimeraConfig,
    pub(super) authority: Authority,
    pub(super) verify_name: String,
    pub(super) versions: (TlsVersion, TlsVersion),
    pub(super) resumption: bool,
}

impl ClientPlan {
    pub fn new(memory: &MemoryStreamConfig, dest: &Destination) -> Result<Self, TransportError> {
        if dest.network != Network::Tcp {
            return Err(TransportError::UnsupportedNetwork(dest.network));
        }
        let (config, tls) = ChimeraConfig::parse(memory)?;
        config.client_tls(tls.as_ref(), true)?;
        let tls = tls.ok_or(InvalidConfig("chimera requires TLS security"))?;
        // Go's strict authority check runs at dial time. On a listener the
        // same settings never turn on client authentication.
        if custom_verification(&tls) {
            return Err(InvalidConfig(
                "chimera: standard certificate verification required",
            ));
        }
        config.check_destination(dest)?;
        let name = if tls.server_name.is_empty() {
            dest.address.to_string()
        } else {
            tls.server_name
        };
        let authority = headers::request_authority(&config.host, &name, dest.port.get())?;
        let verify_name = headers::host_name(&name).to_owned();
        let version = |s: &str| {
            if s == "1.2" {
                TlsVersion::Tls12
            } else {
                TlsVersion::Tls13
            }
        };
        let versions = (version(&tls.min_version), version(&tls.max_version));
        Ok(Self {
            config,
            authority,
            verify_name,
            versions,
            resumption: tls.enable_session_resumption,
        })
    }

    pub fn config(&self) -> &ChimeraConfig {
        &self.config
    }
    pub fn authority(&self) -> &Authority {
        &self.authority
    }
    pub fn verify_name(&self) -> &str {
        &self.verify_name
    }
    pub fn versions(&self) -> (TlsVersion, TlsVersion) {
        self.versions
    }
    pub fn resumption(&self) -> bool {
        self.resumption
    }

    /// Best effort, as in queue_linux.go. Call on the shared stream-one TCP
    /// socket only, never on a bootstrap, probe or breaker socket.
    pub fn tune_stream_socket(&self, socket: &tokio::net::TcpStream) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.config.mode == Mode::StreamOne && self.config.tcp_not_sent_lowat != 0 {
            let _ = socket2::SockRef::from(socket)
                .set_tcp_notsent_lowat(self.config.tcp_not_sent_lowat);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = socket;
    }
}
