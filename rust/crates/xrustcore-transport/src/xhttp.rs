//! SplitHTTP: one byte stream over a duplex HTTP request, or a GET paired
//! with an upload stream / sequence of independently acknowledged packets.

mod ciphers;
mod client;
mod download;
mod h2_params;
mod http3;
mod server;
mod session;
mod stream;
mod wire;
mod write_timeout;

use std::{sync::Arc, time::Duration};

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use xrustcore_proto::TypedMessage;
use xrustcore_proto::xray::transport::internet::{
    StreamConfig, reality,
    splithttp::{Config, RangeConfig, XmuxConfig},
    tls,
};
use xrustcore_utls::ClientHelloSpec;

use crate::{
    MemoryStreamConfig, SecurityType, TransportError, TransportSettings,
    browser_dialer::BrowserDialer,
    http_common::{Endpoints, authority, headers},
    quic, raw, unified_protocol_name,
};
use TransportError::{InvalidConfig, UnsupportedSetting};
use download::Download;

pub(crate) struct Xhttp {
    browser: Arc<BrowserDialer>,
    clients: Endpoints<client::Pool>,
    // Keep an independent, stable TLS profile for each nested StreamConfig.
    // The outer profile is a weak key, just as it is for the main xmux pool.
    downloads: Endpoints<Option<Arc<Download>>>,
}

impl Xhttp {
    pub(crate) fn new(browser: Arc<BrowserDialer>) -> Self {
        Self {
            browser,
            clients: Endpoints::default(),
            downloads: Endpoints::default(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    One,
    Stream,
    Packet,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Range(usize, usize);

impl Range {
    fn parse(value: Option<RangeConfig>, default: Self) -> Result<Self, TransportError> {
        let RangeConfig { from, to } = value.unwrap_or_default();
        if from < 0 || from > to {
            return Err(InvalidConfig("invalid XHTTP range"));
        }
        Ok(if to == 0 {
            default
        } else {
            Self(from as usize, to as usize)
        })
    }

    fn timer(value: Option<RangeConfig>, default: Self) -> Result<Self, TransportError> {
        if value.is_some_and(|r| r.to < 0) {
            return Ok(Self::default());
        }
        Self::parse(value, default)
    }

    fn pick(self) -> usize {
        // common/crypto.RandBetween uses [from, to), or a fixed value.
        if self.0 == self.1 {
            self.0
        } else {
            fastrand::usize(self.0..self.1)
        }
    }
}

enum Location {
    Path,
    Header(HeaderName),
    Query(String),
    Cookie(String),
}

fn header_name(key: &str) -> Result<HeaderName, TransportError> {
    let name = HeaderName::from_bytes(key.as_bytes())
        .map_err(|_| InvalidConfig("invalid XHTTP header name"))?;
    if matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "expect"
    ) {
        return Err(InvalidConfig("reserved XHTTP header"));
    }
    Ok(name)
}

fn key_or(key: String, default: &str) -> Result<String, TransportError> {
    if key.is_empty() {
        return Ok(default.to_owned());
    }
    if !key.bytes().all(unreserved) || key.len() > 256 {
        return Err(InvalidConfig("invalid XHTTP key"));
    }
    Ok(key)
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}

impl Location {
    fn parse(place: &str, key: String, name: &str) -> Result<Self, TransportError> {
        Ok(match place {
            "" | "path" => Self::Path,
            "header" => Self::Header(header_name(&key_or(key, &format!("X-{name}"))?)?),
            "cookie" => Self::Cookie(key_or(key, &format!("x_{name}"))?),
            "query" => Self::Query(key_or(key, &format!("x_{name}"))?),
            _ => return Err(InvalidConfig("invalid XHTTP metadata placement")),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Padding {
    Legacy,
    Header,
    QueryInHeader,
    Cookie,
    Query,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Data {
    Auto,
    Body,
    Header,
    Cookie,
}

struct Xmux {
    concurrency: Range,
    connections: Range,
    uses: Range,
    requests: Range,
    seconds: Range,
    keep_alive: Option<Duration>,
}

impl Xmux {
    fn parse(x: XmuxConfig) -> Result<Self, TransportError> {
        let concurrency = Range::parse(x.max_concurrency, Range::default())?;
        let connections = Range::parse(x.max_connections, Range::default())?;
        if concurrency.1 > 0 && connections.1 > 0 {
            return Err(InvalidConfig(
                "XHTTP maxConnections conflicts with maxConcurrency",
            ));
        }
        // Hray removes both Chrome's and the TLS fingerprint's default PING.
        let keep_alive = match x.h_keep_alive_period {
            ..=0 => None,
            n if n <= i64::from(i32::MAX) => Some(Duration::from_secs(n as u64)),
            _ => return Err(InvalidConfig("XHTTP hKeepAlivePeriod too large")),
        };
        Ok(Self {
            concurrency,
            connections,
            keep_alive,
            uses: Range::parse(x.c_max_reuse_times, Range::default())?,
            requests: Range::parse(x.h_max_request_times, Range::default())?,
            seconds: Range::parse(x.h_max_reusable_secs, Range::default())?,
        })
    }
}

struct Settings {
    download: Option<Box<StreamConfig>>,
    h2: h2_params::Params,
    h3: bool,
    tcp_tls: Option<TypedMessage>,
    mode: Mode,
    host: String,
    server_name: String,
    path: String,
    query: String,
    headers: HeaderMap,
    method: Method,
    session: Location,
    seq: Location,
    table: String,
    id_length: Range,
    data: Data,
    data_key: String,
    chunk: Range,
    pad: Padding,
    pad_key: String,
    pad_header: HeaderName,
    tokenish: bool,
    padding: Range,
    no_grpc: bool,
    no_sse: bool,
    post: Range,
    interval: Range,
    buffered: usize,
    stream_secs: Range,
    max_headers: usize,
    xmux: Xmux,
}

impl MemoryStreamConfig {
    /// Validate the selected SplitHTTP payload without dialing or binding.
    pub fn validate_xhttp_settings(&self) -> Result<(), TransportError> {
        self.validate_xhttp_client_settings(false)
    }

    /// Preflight an outbound, using browser request settings on eligible legs.
    pub fn validate_xhttp_client_settings(
        &self,
        browser_enabled: bool,
    ) -> Result<(), TransportError> {
        let browser = browser_enabled && self.security_type != SecurityType::Reality;
        let mut settings = Settings::parse_client(self, browser)?;
        if let Some(stream) = settings.download.take() {
            Download::validate(self, *stream, browser_enabled)?;
        }
        if settings.h3 && !browser {
            settings.quic(self)?;
        }
        Ok(())
    }
}

impl Settings {
    // Both clients must be valid before a split dial sends the GET, even
    // when the first packet (and thus the upload socket) comes much later.
    fn validate_client(&self, memory: &MemoryStreamConfig) -> Result<(), TransportError> {
        if self.h3 {
            self.quic(memory)?;
        } else {
            if memory.security_type == SecurityType::Reality {
                memory.validate_reality_settings(false)?;
            }
            raw::validate_base(memory)?;
            memory.finalmask.tcp_chain()?;
        }
        Ok(())
    }

    fn quic(&self, memory: &MemoryStreamConfig) -> Result<quic::Setup, TransportError> {
        quic::Setup::parse(
            memory,
            quic::Profile::Xhttp {
                keep_alive: self.xmux.keep_alive,
            },
        )
    }

    fn parse(memory: &MemoryStreamConfig) -> Result<Self, TransportError> {
        Self::parse_client(memory, false)
    }

    fn parse_client(memory: &MemoryStreamConfig, browser: bool) -> Result<Self, TransportError> {
        if unified_protocol_name(&memory.protocol_name) != "xhttp" {
            return Err(TransportError::UnsupportedTransport(
                memory.protocol_name.clone(),
            ));
        }
        let mut c: Config = match &memory.transport_settings {
            Some(TransportSettings::Typed(message)) => message.unpack()?,
            None => Config::default(),
            _ => return Err(InvalidConfig("expected XHTTP settings")),
        };
        raw::validate_tcp_security(memory)?;
        let mut h3 = false;
        let mut tcp_tls = None;
        let (server_name, fingerprint) = if memory.security_type == SecurityType::Tls {
            let mut tls: tls::Config = memory
                .security_settings
                .as_ref()
                .ok_or(InvalidConfig("missing XHTTP TLS settings"))?
                .unpack()?;
            // Go's decideHTTPVersion and ListenXH both require exactly ["h3"].
            // A mixed list selects TCP; never negotiate h3 on a TCP socket.
            h3 = tls.next_protocol == ["h3"];
            if !browser && tls.next_protocol.iter().any(|s| s.starts_with("h3-")) {
                return Err(UnsupportedSetting("XHTTP HTTP/3 draft ALPN"));
            }
            if !browser && !h3 && tls.next_protocol.iter().any(|s| s == "h3") {
                tls.next_protocol.retain(|s| s != "h3");
                if !tls
                    .next_protocol
                    .iter()
                    .any(|s| s == "h2" || s == "http/1.1")
                {
                    return Err(InvalidConfig("mixed XHTTP ALPN requires h2 or http/1.1"));
                }
                tcp_tls = Some(TypedMessage::pack(&tls));
            }
            (tls.server_name, tls.fingerprint)
        } else if memory.security_type == SecurityType::Reality {
            let reality: reality::Config = memory
                .security_settings
                .as_ref()
                .ok_or(InvalidConfig("missing XHTTP REALITY settings"))?
                .unpack()?;
            (reality.server_name, reality.fingerprint)
        } else {
            Default::default()
        };
        if !browser && !h3 && memory.quic_params.is_some() {
            return Err(UnsupportedSetting(
                "XHTTP quicParams require TLS with ALPN [\"h3\"]",
            ));
        }
        let mode = match c.mode.as_str() {
            "" | "auto" => Mode::Auto,
            "stream-one" => Mode::One,
            "stream-up" => Mode::Stream,
            "packet-up" => Mode::Packet,
            _ => return Err(InvalidConfig("invalid XHTTP mode")),
        };
        if mode == Mode::One && c.download_settings.is_some() {
            return Err(InvalidConfig(
                "XHTTP downloadSettings cannot be used in stream-one mode",
            ));
        }
        let h2 = if h3 || browser {
            h2_params::Params::default()
        } else {
            h2_params::Params::parse(&c.h2_params)?
        };
        let method = if c.uplink_http_method.is_empty() {
            Method::POST
        } else {
            Method::from_bytes(c.uplink_http_method.to_ascii_uppercase().as_bytes())
                .map_err(|_| InvalidConfig("invalid XHTTP uplinkHTTPMethod"))?
        };
        if (method == Method::GET && mode != Mode::Packet)
            || matches!(method, Method::HEAD | Method::CONNECT)
        {
            return Err(InvalidConfig("incompatible XHTTP uplinkHTTPMethod"));
        }
        let session = Location::parse(&c.session_id_placement, c.session_id_key, "session")?;
        let seq = Location::parse(&c.seq_placement, c.seq_key, "seq")?;
        let (path, query) = c.path.split_once('?').unwrap_or((&c.path, ""));
        let mut path = path.to_owned();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if (matches!(session, Location::Path) || matches!(seq, Location::Path))
            && !path.ends_with('/')
        {
            path.push('/');
        }
        if (!c.host.is_empty() && authority(&c.host).is_none())
            || c.path.bytes().any(|b| b.is_ascii_control())
            || c.path.len() + c.host.len() > 64 * 1024
            || c.headers.len() > 96
            || c.headers
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
                > 1024 * 1024
        {
            return Err(InvalidConfig("invalid XHTTP host, path or headers"));
        }
        // createHTTPClient/withUserAgent selects the fetch profile per leg,
        // except for QUIC. An explicit User-Agent always wins.
        if !h3 && !browser {
            match ClientHelloSpec::from_fingerprint(&fingerprint) {
                Ok(ClientHelloSpec::Firefox148) => {
                    headers::insert(&mut c.headers, "User-Agent", "firefox")
                }
                Ok(ClientHelloSpec::Safari26_3) => {
                    headers::insert(&mut c.headers, "User-Agent", "safari")
                }
                _ => {}
            }
        }
        headers::defaults(
            &mut c.headers,
            if browser {
                headers::Profile::BrowserFetch
            } else {
                headers::Profile::Fetch
            },
        );
        let mut headers = HeaderMap::new();
        for (name, value) in c.headers {
            let value = HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_| InvalidConfig("invalid XHTTP header value"))?;
            if headers.insert(header_name(&name)?, value).is_some() {
                return Err(InvalidConfig("duplicate XHTTP header"));
            }
        }
        let data = match c.uplink_data_placement.as_str() {
            "" | "body" => Data::Body,
            "auto" => Data::Auto,
            "cookie" if mode == Mode::Packet => Data::Cookie,
            "header" if mode == Mode::Packet => Data::Header,
            _ => return Err(InvalidConfig("invalid XHTTP uplinkDataPlacement")),
        };
        let data_key = key_or(
            c.uplink_data_key,
            if data == Data::Cookie {
                "x_data"
            } else {
                "X-Data"
            },
        )?;
        let mut chunk = Range::parse(
            c.uplink_chunk_size,
            match data {
                Data::Cookie => Range(2048, 3072),
                _ => Range(3000, 4000),
            },
        )?;
        chunk = Range(chunk.0.max(64), chunk.1.max(64));
        let pad = match c.x_padding_placement.as_str() {
            "" | "queryInHeader" => Padding::QueryInHeader,
            "query" => Padding::Query,
            "cookie" => Padding::Cookie,
            "header" => Padding::Header,
            _ => return Err(InvalidConfig("invalid XHTTP xPaddingPlacement")),
        };
        let pad = if c.x_padding_obfs_mode {
            pad
        } else {
            Padding::Legacy
        };
        let tokenish = match c.x_padding_method.as_str() {
            "" | "repeat-x" => false,
            "tokenish" => true,
            _ => return Err(InvalidConfig("invalid XHTTP xPaddingMethod")),
        };
        let padding = Range::parse(c.x_padding_bytes, Range(100, 1000))?;
        // GetNormalizedScMaxEachPostBytes also uses the default when only
        // "from" is set in a raw protobuf.
        let post = Range::parse(
            c.sc_max_each_post_bytes.filter(|r| r.to != 0 || r.from < 0),
            Range(1_000_000, 1_000_000),
        )?;
        let buffered = match c.sc_max_buffered_posts {
            0 => 30,
            n @ 1..=4096 => n as usize,
            _ => return Err(InvalidConfig("invalid XHTTP scMaxBufferedPosts")),
        };
        let max_headers = match c.server_max_header_bytes {
            0 => 8192,
            n @ 1..=1_048_576 => n as usize,
            _ => return Err(InvalidConfig("invalid XHTTP serverMaxHeaderBytes")),
        };
        if padding.0 == 0 || padding.1 > 64 * 1024 || post.0 == 0 || post.1 > 16 * 1024 * 1024 {
            return Err(InvalidConfig("invalid XHTTP padding or POST size"));
        }
        let id_length = Range::parse(c.session_id_length, Range::default())?;
        let table = wire::session_table(&c.session_id_table);
        if !table.is_empty() {
            if id_length.0 == 0
                || id_length.1 > 1024
                || table.len() > 256
                || !table.bytes().all(unreserved)
                || table.len() < 2
            {
                return Err(InvalidConfig(
                    "invalid XHTTP sessionIDTable or sessionIDLength",
                ));
            }
            // Same minimum ID space as infra/conf, also for raw protobuf.
            if id_length.1 < 31
                && (id_length.0..=id_length.1).fold(0u64, |sum, n| {
                    sum.saturating_add((table.len() as u64).saturating_pow(n as u32))
                }) < 1 << 31
            {
                return Err(InvalidConfig(
                    "XHTTP sessionIDTable or sessionIDLength too small",
                ));
            }
        }
        Ok(Self {
            download: c.download_settings.map(Box::new),
            h2,
            h3,
            tcp_tls,
            mode,
            host: c.host,
            server_name,
            path,
            query: query.to_owned(),
            headers,
            method,
            session,
            seq,
            table: table.to_owned(),
            id_length,
            data,
            data_key,
            chunk,
            pad,
            pad_key: key_or(c.x_padding_key, "x_padding")?,
            pad_header: header_name(&key_or(c.x_padding_header, "X-Padding")?)?,
            tokenish,
            padding,
            no_grpc: c.no_grpc_header,
            no_sse: c.no_sse_header,
            post,
            buffered,
            max_headers,
            interval: Range::timer(c.sc_min_posts_interval_ms, Range(30, 30))?,
            stream_secs: Range::timer(c.sc_stream_up_server_secs, Range(20, 80))?,
            xmux: Xmux::parse(c.xmux.unwrap_or_default())?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrustcore_proto::TypedMessage;

    #[test]
    fn download_settings_inherit_platform_env_for_filter_geoip() {
        use xrustcore_geodata::{Cidr as GeoCidr, GeoIp, GeoIpList};
        use xrustcore_proto::{
            Message as _,
            xray::{
                common::geodata::{GeoIpRule, IpRule, ip_rule},
                common::net::{IpOrDomain, ip_or_domain},
                transport::internet::finalmask::filter,
            },
        };
        use xrustcore_util::PlatformEnv;

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("geoip.dat"),
            GeoIpList {
                entry: vec![GeoIp {
                    code: "CN".into(),
                    cidr: vec![GeoCidr {
                        ip: vec![127, 0, 0, 1],
                        prefix: 32,
                    }],
                    reverse_match: false,
                }],
            }
            .encode_to_vec(),
        )
        .unwrap();
        let nested = StreamConfig {
            protocol_name: "xhttp".into(),
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
            }),
            port: 80,
            tcpmasks: vec![TypedMessage::pack(&filter::Config {
                blocked_source_ips: vec![IpRule {
                    value: Some(ip_rule::Value::Geoip(GeoIpRule {
                        file: "geoip.dat".into(),
                        code: "CN".into(),
                        reverse_match: false,
                    })),
                }],
                ..Default::default()
            })],
            ..Default::default()
        };
        let mut parent = MemoryStreamConfig {
            protocol_name: "xhttp".into(),
            ..Default::default()
        };
        parent.finalmask.platform_env = Some(PlatformEnv::default());
        assert!(matches!(
            download::Download::validate(&parent, nested.clone(), false),
            Err(TransportError::GeoIpAsset(_))
        ));
        parent.finalmask.platform_env = Some(PlatformEnv::from_iter([(
            "xray.location.asset",
            dir.path(),
        )]));
        assert!(download::Download::validate(&parent, nested, false).is_ok());
    }

    fn parse(config: Config) -> Settings {
        Settings::parse(&MemoryStreamConfig {
            protocol_name: "xhttp".into(),
            transport_settings: Some(TransportSettings::Typed(TypedMessage::pack(&config))),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn client_fetch_headers_follow_the_tcp_profile_or_explicit_user_agent() {
        for (fingerprint, alpn, explicit, expected) in [
            ("firefox", "h2", None, "Firefox/"),
            ("safari", "http/1.1", None, "Safari/"),
            ("firefox", "h3", None, "Chrome/"),
            ("safari", "h2", Some("edge-client"), "edge-client"),
        ] {
            let mut cfg = Config::default();
            if let Some(ua) = explicit {
                cfg.headers.insert("user-agent".into(), ua.into());
            }
            let settings = Settings::parse(&MemoryStreamConfig {
                protocol_name: "xhttp".into(),
                transport_settings: Some(TransportSettings::Typed(TypedMessage::pack(&cfg))),
                security_type: SecurityType::Tls,
                security_settings: Some(TypedMessage::pack(&tls::Config {
                    fingerprint: fingerprint.into(),
                    next_protocol: vec![alpn.into()],
                    ..Default::default()
                })),
                ..Default::default()
            })
            .unwrap();
            assert!(
                settings.headers["user-agent"]
                    .to_str()
                    .unwrap()
                    .contains(expected)
            );
        }
    }

    #[test]
    fn split_http_defaults_and_hray_keepalive() {
        let s = parse(Config::default());
        assert!(s.mode == Mode::Auto);
        assert_eq!(s.method, Method::POST);
        assert_eq!(s.path, "/");
        assert_eq!(s.padding, Range(100, 1000));
        assert_eq!(s.post, Range(1_000_000, 1_000_000));
        assert_eq!(s.interval, Range(30, 30));
        assert_eq!(s.buffered, 30);
        assert_eq!(s.stream_secs, Range(20, 80));
        assert_eq!(s.max_headers, 8192);
        assert_eq!(s.xmux.keep_alive, None);
        for (h_keep_alive_period, expected) in
            [(-1, None), (0, None), (7, Some(Duration::from_secs(7)))]
        {
            let s = parse(Config {
                path: "file.bin?x=1".into(),
                session_id_placement: "query".into(),
                seq_placement: "header".into(),
                xmux: Some(XmuxConfig {
                    h_keep_alive_period,
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert_eq!(s.path, "/file.bin");
            assert_eq!(s.query, "x=1");
            assert_eq!(s.xmux.keep_alive, expected);
        }
    }
}
