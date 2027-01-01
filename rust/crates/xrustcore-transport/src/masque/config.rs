//! MASQUE transport configuration, path matching and request helpers.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use percent_encoding::percent_decode_str;
use xrustcore_proto::xray::transport::internet::{
    masque::{self, Config as MasqueProto},
    tls::Config as TlsConfig,
};

use xrustcore_util::browser::{
    chrome_user_agent, curl_user_agent, edge_user_agent, firefox_user_agent, safari_user_agent,
};

use crate::{
    MemoryStreamConfig, SecurityType, TransportError, TransportSettings,
    connectip::{DEFAULT_PATH, IpPrefix, MIN_PACKET_SIZE, WARP_HOST, WARP_PATH},
};
use TransportError::InvalidConfig;

/// Go `net.ChromeH2KeepAlivePeriod` default for HTTP/2 MASQUE connections.
pub(crate) const H2_DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(45);
/// Go `net.QuicgoH3KeepAlivePeriod` default for HTTP/3 MASQUE connections.
pub(crate) const H3_DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(10);
pub(crate) const H2_MAX_CONCURRENT_STREAMS: u32 = 100;
pub(crate) const H2_STREAM_WINDOW: u32 = 6 << 20;
pub(crate) const H2_CONNECTION_WINDOW: u32 = 15 << 20;
pub(crate) const H2_MAX_HEADER_LIST_SIZE: u32 = 256 << 10;
pub(super) const H2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct WarpSettings {
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
    pub prefixes: Vec<IpPrefix>,
    pub local_addrs: Vec<IpAddr>,
}

pub(crate) struct Settings {
    pub proto: MasqueProto,
    pub path: PathMatcher,
    pub headers: HeaderMap,
    pub warp: Option<WarpSettings>,
    pub uses_http2: bool,
    pub tls: TlsConfig,
    /// Client-side HTTP/2 keepalive; `None` disables it (negative config).
    pub h2_keep_alive: Option<Duration>,
    /// Client-side HTTP/3 keepalive; `None` disables it.
    pub h3_keep_alive: Option<Duration>,
    /// HTTP/3 QUIC connection ID length for WARP (20 bytes in Go).
    pub h3_cid_len: Option<usize>,
}

impl Settings {
    pub(crate) fn parse(memory: &MemoryStreamConfig) -> Result<Self, TransportError> {
        if memory.protocol_name != "masque" {
            return Err(TransportError::UnsupportedTransport(
                memory.protocol_name.clone(),
            ));
        }
        if memory.security_type != SecurityType::Tls {
            return Err(InvalidConfig("MASQUE requires TLS (tls config is nil)"));
        }
        let mut proto: MasqueProto = match &memory.transport_settings {
            Some(TransportSettings::Typed(message)) => message.unpack()?,
            None => MasqueProto {
                path: DEFAULT_PATH.into(),
                ..Default::default()
            },
            Some(_) => {
                return Err(InvalidConfig("expected MASQUE settings"));
            }
        };
        if proto.path.is_empty() {
            proto.path = effective_warp_path(&proto).into();
        }
        let path = PathMatcher::parse(&proto.path)?;
        let headers = parse_headers(&proto.headers)?;
        let warp = match &proto.warp {
            Some(warp)
                if !warp.private_key.is_empty()
                    || !warp.public_key.is_empty()
                    || !warp.address.is_empty() =>
            {
                Some(parse_warp(warp)?)
            }
            Some(_) => {
                return Err(InvalidConfig(
                    "WARP needs a private key, public key and an address",
                ));
            }
            None => None,
        };
        let tls = crate::tls::masque_tls_config(memory)?;
        let uses_http2 = uses_http2(&tls);
        let xmux_keep = proto
            .xmux
            .as_ref()
            .map(|x| x.h_keep_alive_period)
            .unwrap_or(0);
        let h2_keep_alive = if xmux_keep == 0 {
            Some(H2_DEFAULT_KEEP_ALIVE)
        } else if xmux_keep > 0 {
            Some(Duration::from_secs(xmux_keep as u64))
        } else {
            None
        };
        let h3_keep_alive = if xmux_keep == 0 {
            Some(H3_DEFAULT_KEEP_ALIVE)
        } else if xmux_keep > 0 {
            Some(Duration::from_secs(xmux_keep as u64))
        } else {
            None
        };
        let h3_cid_len = warp.as_ref().map(|_| 20);
        Ok(Self {
            proto,
            path,
            headers,
            warp,
            uses_http2,
            tls,
            h2_keep_alive,
            h3_keep_alive,
            h3_cid_len,
        })
    }

    pub(crate) fn validate_only(memory: &MemoryStreamConfig) -> Result<(), TransportError> {
        Self::parse(memory).map(|_| ())
    }
}

impl MemoryStreamConfig {
    /// Validate MASQUE settings, TLS selection and WARP keys without I/O.
    pub fn validate_masque_settings(&self) -> Result<(), TransportError> {
        Settings::validate_only(self)
    }
}

/// Go `usesHTTP2`: ALPN contains h2 and not h3. An empty ALPN means HTTP/3.
pub(crate) fn uses_http2(tls: &TlsConfig) -> bool {
    let has_h2 = tls.next_protocol.iter().any(|p| p == "h2");
    let has_h3 = tls.next_protocol.iter().any(|p| p == "h3");
    has_h2 && !has_h3
}

/// Server ALPN selection: h2 when listed, h3 when listed or h2 is absent.
pub(crate) fn server_versions(tls: &TlsConfig) -> (bool, bool) {
    let h2 = tls.next_protocol.iter().any(|p| p == "h2");
    let h3 = tls.next_protocol.iter().any(|p| p == "h3") || !h2;
    (h2, h3)
}

fn parse_headers(
    headers: &std::collections::HashMap<String, String>,
) -> Result<HeaderMap, TransportError> {
    let mut out = HeaderMap::new();
    for (key, value) in headers {
        let name = HeaderName::from_bytes(key.as_bytes())
            .map_err(|_| InvalidConfig("invalid MASQUE header name"))?;
        if matches!(name.as_str(), "host" | "capsule-protocol") {
            return Err(InvalidConfig("reserved MASQUE header"));
        }
        let value = HeaderValue::from_str(value)
            .map_err(|_| InvalidConfig("invalid MASQUE header value"))?;
        // Both Go request writers omit connection-specific headers and
        // calculate the body length themselves for CONNECT.
        if matches!(
            name.as_str(),
            "content-length"
                | "connection"
                | "transfer-encoding"
                | "keep-alive"
                | "proxy-connection"
                | "upgrade"
        ) {
            continue;
        }
        out.insert(name, value);
    }
    Ok(out)
}

fn parse_warp(warp: &masque::Warp) -> Result<WarpSettings, TransportError> {
    if warp.private_key.is_empty() {
        return Err(InvalidConfig("the WARP private key is missing"));
    }
    if warp.public_key.is_empty() {
        return Err(InvalidConfig("the WARP public key is missing"));
    }
    if warp.address.is_empty() {
        return Err(InvalidConfig("WARP needs an address"));
    }
    let mut prefixes = Vec::new();
    let mut local_addrs = Vec::new();
    for item in &warp.address {
        // netip.Prefix.Addr retains the host bits. Only the packet policy
        // should be masked, never the address bound by the client stack.
        let local: IpAddr = item
            .split_once('/')
            .map_or(item.as_str(), |(addr, _)| addr)
            .parse()
            .map_err(|_| InvalidConfig("invalid WARP address"))?;
        if local_addrs
            .iter()
            .any(|addr: &IpAddr| addr.is_ipv4() == local.is_ipv4())
        {
            return Err(InvalidConfig(
                "\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address",
            ));
        }
        let prefix =
            IpPrefix::parse_unmasked(item).ok_or_else(|| InvalidConfig("invalid WARP address"))?;
        local_addrs.push(local);
        prefixes.push(prefix);
    }
    Ok(WarpSettings {
        private_key: warp.private_key.clone(),
        public_key: warp.public_key.clone(),
        prefixes,
        local_addrs,
    })
}

/// Request path + query matcher, matching Go `pathMatcher` (decoded path and
/// order-independent query parameters).
#[derive(Clone, Debug)]
pub(crate) struct PathMatcher {
    path: String,
    query: BTreeMap<String, Vec<String>>,
}

impl PathMatcher {
    pub(crate) fn parse(path: &str) -> Result<Self, TransportError> {
        if !path.starts_with('/') || path.contains('#') {
            return Err(InvalidConfig("invalid MASQUE path"));
        }
        let (raw_path, raw_query) = match path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path, None),
        };
        let decoded_path = decode_component(raw_path, false)
            .ok_or_else(|| InvalidConfig("invalid MASQUE path"))?;
        let query = parse_query(raw_query.unwrap_or(""));
        Ok(Self {
            path: decoded_path,
            query,
        })
    }

    pub(crate) fn matches(&self, path: &str, query: Option<&str>) -> bool {
        let Some(decoded) = decode_component(path, false) else {
            return false;
        };
        if decoded != self.path {
            return false;
        }
        let Some(query) = query else {
            return self.query.is_empty();
        };
        parse_query(query) == self.query
    }
}

fn parse_query(raw: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pair in raw.split('&') {
        // net/url.URL.Query silently skips malformed pairs.
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if let (Some(key), Some(value)) =
            (decode_component(key, true), decode_component(value, true))
        {
            map.entry(key).or_default().push(value);
        }
    }
    map
}

fn decode_component(value: &str, plus_space: bool) -> Option<String> {
    let bytes = value.as_bytes();
    for (index, _) in value.match_indices('%') {
        if !bytes
            .get(index + 1..index + 3)?
            .iter()
            .all(u8::is_ascii_hexdigit)
        {
            return None;
        }
    }
    let value = if plus_space {
        value.replace('+', " ")
    } else {
        value.to_owned()
    };
    percent_decode_str(&value)
        .decode_utf8()
        .ok()
        .map(|v| v.into_owned())
}

/// Build the HTTP authority used in the CONNECT request (Go `authority`).
pub(crate) fn authority(host: &str, server_name: &str, port: u16) -> String {
    if !host.is_empty() {
        return host.to_owned();
    }
    let host = server_name.trim_matches(|c| c == '[' || c == ']');
    if port == 443 {
        if host.parse::<Ipv6Addr>().is_ok() {
            return format!("[{host}]");
        }
        return host.to_owned();
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Cloudflare WARP over HTTP/2 uses classic CONNECT; Go forces port 443 when
/// the authority lacks a port.
pub(crate) fn warp_h2_authority(host: &str) -> String {
    if let Some(rest) = host.strip_prefix('[')
        && let Some((inside, after)) = rest.split_once(']')
    {
        if let Some(port) = after.strip_prefix(':')
            && !port.is_empty()
            && port.parse::<u16>().is_ok()
        {
            return host.to_owned();
        }
        return format!("[{inside}]:443");
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        return format!("[{host}]:443");
    }
    match host.split_once(':') {
        Some((name, port))
            if !name.is_empty() && !port.is_empty() && port.parse::<u16>().is_ok() =>
        {
            host.to_owned()
        }
        Some(_) => host.to_owned(),
        None => format!("{host}:443"),
    }
}

pub(crate) fn effective_path(proto: &MasqueProto) -> &str {
    if proto.path.is_empty() {
        DEFAULT_PATH
    } else {
        &proto.path
    }
}

pub(crate) fn default_host_for_warp(proto: &MasqueProto) -> String {
    if proto.host.is_empty() && proto.warp.is_some() {
        WARP_HOST.into()
    } else {
        proto.host.clone()
    }
}

pub(crate) fn effective_warp_path(proto: &MasqueProto) -> &str {
    if proto.path.is_empty() && proto.warp.is_some() {
        WARP_PATH
    } else {
        effective_path(proto)
    }
}

/// Apply Go `masque.setUserAgent` semantics to request headers.
pub(crate) fn set_user_agent(headers: &mut HeaderMap) {
    if !headers.contains_key(http::header::USER_AGENT) {
        headers.insert(http::header::USER_AGENT, HeaderValue::from_static("chrome"));
    }
    let current = headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let replacement = match current {
        "" => {
            headers.remove(http::header::USER_AGENT);
            return;
        }
        "chrome" => Some(chrome_user_agent()),
        "firefox" => Some(firefox_user_agent()),
        "edge" => Some(edge_user_agent()),
        "safari" => Some(safari_user_agent()),
        "curl" => Some(curl_user_agent()),
        "golang" => {
            headers.remove(http::header::USER_AGENT);
            return;
        }
        _ => None,
    };
    if let Some(value) = replacement
        && let Ok(parsed) = HeaderValue::from_str(value)
    {
        headers.insert(http::header::USER_AGENT, parsed);
    }
}

/// Validate the Capsule-Protocol header exactly like Go
/// `isCapsuleProtocolEnabled`.
pub(crate) fn capsule_protocol_enabled(headers: &HeaderMap) -> bool {
    let values: Vec<&str> = headers
        .get_all("capsule-protocol")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if values.is_empty() {
        return false;
    }
    let joined = values.join(",");
    let v = joined.trim_matches(' ');
    v == "?1" || v.starts_with("?1;")
}

/// Validate MASQUE request headers from a peer and return whether this is a
/// Cloudflare WARP style request.
pub(crate) struct ValidatedRequest {
    pub warp: bool,
    pub protocol: String,
    pub path: String,
    pub authority: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reject {
    NotFound,
    MethodNotAllowed,
    NotImplemented,
    BadRequest,
}

impl Reject {
    pub(crate) fn status(self) -> http::StatusCode {
        http::StatusCode::from_u16(match self {
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::NotImplemented => 501,
            Self::BadRequest => 400,
        })
        .unwrap_or(http::StatusCode::BAD_REQUEST)
    }
}

/// Request head fields validated before creating a tunnel.
pub(crate) struct RequestHead<'a> {
    pub method: &'a Method,
    pub protocol: Option<&'a str>,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub authority: &'a str,
    pub headers: &'a HeaderMap,
    pub h3: bool,
}

/// Validate a request head before creating a tunnel. The path is matched
/// first, matching Go's `Listener.ServeHTTP`.
pub(crate) fn validate_request(
    settings: &Settings,
    head: RequestHead<'_>,
) -> Result<ValidatedRequest, Reject> {
    let RequestHead {
        method,
        protocol,
        path,
        query,
        authority,
        headers,
        h3,
    } = head;
    let match_path = if path.is_empty() && !h3 { "/" } else { path };
    if !settings.path.matches(match_path, query) {
        return Err(Reject::NotFound);
    }
    if *method != Method::CONNECT {
        return Err(Reject::MethodNotAllowed);
    }
    let cf_header = headers
        .get("cf-connect-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("cf-connect-ip"));
    let effective_protocol = match protocol {
        Some("connect-ip") => "connect-ip",
        Some("cf-connect-ip") => "cf-connect-ip",
        None if cf_header => "cf-connect-ip",
        _ => return Err(Reject::NotImplemented),
    };
    let warp = effective_protocol == "cf-connect-ip";
    if warp {
        if headers.contains_key("capsule-protocol") && !capsule_protocol_enabled(headers) {
            return Err(Reject::BadRequest);
        }
    } else if !capsule_protocol_enabled(headers) {
        return Err(Reject::BadRequest);
    }
    if !h3 && !warp && path.is_empty() {
        return Err(Reject::BadRequest);
    }
    Ok(ValidatedRequest {
        warp,
        protocol: effective_protocol.to_owned(),
        path: match_path.to_owned(),
        authority: authority.to_owned(),
    })
}

/// Build the HTTP/2 request headers and URI for a CONNECT-IP/WARP handshake.
pub(crate) struct ClientRequest {
    pub authority: String,
    pub h3_path: String,
    pub headers: HeaderMap,
    pub protocol: &'static str,
    pub warp: bool,
}

pub(crate) fn client_request(
    settings: &Settings,
    server_name: &str,
    port: u16,
) -> Result<ClientRequest, TransportError> {
    let host = default_host_for_warp(&settings.proto);
    let authority = authority(&host, server_name, port);
    let path = effective_warp_path(&settings.proto).to_owned();
    if path.contains(['{', '}']) {
        return Err(InvalidConfig(
            "IP flow forwarding not supported: URL contains a URI Template expression",
        ));
    }
    let warp = settings.warp.is_some();
    let protocol = if warp { "cf-connect-ip" } else { "connect-ip" };
    let mut headers = settings.headers.clone();
    if headers.get("user-agent").is_some_and(|ua| ua == "golang") {
        // setUserAgent deletes the header for "golang", causing the Go HTTP
        // writer to supply its default. An explicit empty string omits it.
        let default = if settings.uses_http2 {
            "Go-http-client/2.0"
        } else {
            "quic-go HTTP/3"
        };
        headers.insert("user-agent", HeaderValue::from_static(default));
    } else {
        set_user_agent(&mut headers);
    }
    if warp && settings.uses_http2 {
        // WARP over HTTP/2 uses classic CONNECT with Cf-Connect-Proto and no
        // Capsule-Protocol header.
        headers.insert(
            "cf-connect-proto",
            HeaderValue::from_static("cf-connect-ip"),
        );
        headers.insert("pq-enabled", HeaderValue::from_static("false"));
    } else {
        headers.insert("capsule-protocol", HeaderValue::from_static("?1"));
    }
    Ok(ClientRequest {
        authority: if warp && settings.uses_http2 {
            warp_h2_authority(&authority)
        } else {
            authority
        },
        h3_path: path,
        headers,
        protocol,
        warp,
    })
}

/// Go restricts the client private key to P-256, not the endpoint's SPKI.
/// Parse the full DER (including algorithm and trailing bytes); the actual
/// TLS handshake verifies possession of the exact pinned public key.
pub(crate) fn validate_warp_public_key(der: &[u8]) -> Result<(), TransportError> {
    use rcgen::PublicKeyData;
    let key = rcgen::SubjectPublicKeyInfo::from_der(der)
        .map_err(|_| InvalidConfig("invalid WARP public key"))?;
    let bytes = key.der_bytes();
    let valid = if key.algorithm() == &rcgen::PKCS_ECDSA_P256_SHA256 {
        bytes.len() == 65 && bytes[0] == 4 && bytes[1..].iter().any(|b| *b != 0)
    } else if key.algorithm() == &rcgen::PKCS_ECDSA_P384_SHA384 {
        bytes.len() == 97 && bytes[0] == 4 && bytes[1..].iter().any(|b| *b != 0)
    } else if key.algorithm() == &rcgen::PKCS_ED25519 {
        bytes.len() == 32
    } else {
        use rsa::pkcs1::DecodeRsaPublicKey;
        rsa::PublicKey::from_pkcs1_der(bytes).is_ok()
    };
    if !valid || key.subject_public_key_info() != der {
        return Err(InvalidConfig("invalid WARP public key"));
    }
    Ok(())
}

pub(crate) const _MIN_MTU: usize = MIN_PACKET_SIZE;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemoryStreamConfig, SecurityType, TransportSettings};
    use std::net::Ipv4Addr;
    use xrustcore_proto::TypedMessage;
    use xrustcore_proto::xray::transport::internet::masque;

    fn tls(alpn: &[&str]) -> TlsConfig {
        TlsConfig {
            next_protocol: alpn.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn uses_http2_and_server_versions_match_go() {
        for (alpn, want) in [
            (vec![], false),
            (vec!["h3"], false),
            (vec!["h2"], true),
            (vec!["h2", "http/1.1"], true),
            (vec!["h3", "h2"], false),
            (vec!["http/1.1"], false),
        ] {
            assert_eq!(uses_http2(&tls(&alpn)), want, "{alpn:?}");
        }
        for (alpn, h2, h3) in [
            (vec![], false, true),
            (vec!["h3"], false, true),
            (vec!["h2"], true, false),
            (vec!["h2", "http/1.1"], true, false),
            (vec!["h3", "h2"], true, true),
            (vec!["http/1.1"], false, true),
        ] {
            assert_eq!(server_versions(&tls(&alpn)), (h2, h3), "{alpn:?}");
        }
    }

    #[test]
    fn path_matcher_follows_go() {
        let m = PathMatcher::parse(DEFAULT_PATH).unwrap();
        assert!(m.matches("/.well-known/masque/ip/*/*/", None));
        assert!(m.matches("/.well-known/masque/ip/%2A/%2A/", None));
        assert!(!m.matches("/.well-known/masque/ip/*/*", None));
        assert!(!m.matches("/.well-known/masque/ip/*/*/", Some("x=1")));
        assert!(!m.matches("/.well-known/masque/ip/192.0.2.1/6/", None));
        let q = PathMatcher::parse("/masque?target=*&ipproto=*").unwrap();
        assert!(q.matches("/masque", Some("ipproto=*&target=*")));
        assert!(!q.matches("/masque", Some("target=*")));
        assert!(PathMatcher::parse("masque").is_err());
        assert!(PathMatcher::parse("/a#b").is_err());
        assert!(PathMatcher::parse("/broken%").is_err());
        let m = PathMatcher::parse("/ok?a=%ZZ&b=X&x=3;d=4").unwrap();
        assert!(m.matches("/ok", Some("b=X")));
        assert!(!m.matches("/ok", Some("b=%ZZ")));
        assert!(!m.matches("/ok%", Some("b=X")));
    }

    #[test]
    fn connect_headers_follow_go_writers() {
        let mut settings = dummy_settings("/");
        for h2 in [true, false] {
            settings.uses_http2 = h2;
            settings.headers = parse_headers(
                &[
                    ("User-Agent".into(), "golang".into()),
                    ("Content-Length".into(), "92".into()),
                    ("Connection".into(), "keep-alive".into()),
                    ("Proxy-Connection".into(), "close".into()),
                    ("Proxy-Authorization".into(), "Basic example".into()),
                ]
                .into(),
            )
            .unwrap();
            let request = client_request(&settings, "example.org", 443).unwrap();
            assert_eq!(request.headers.len(), 3);
            assert_eq!(request.headers["proxy-authorization"], "Basic example");
            assert_eq!(request.headers["capsule-protocol"], "?1");
            assert_eq!(
                request.headers["user-agent"],
                if h2 {
                    "Go-http-client/2.0"
                } else {
                    "quic-go HTTP/3"
                }
            );
            settings
                .headers
                .insert("user-agent", HeaderValue::from_static(""));
            assert!(
                !client_request(&settings, "example.org", 443)
                    .unwrap()
                    .headers
                    .contains_key("user-agent")
            );
        }
    }

    #[test]
    fn authority_and_warp_h2_authority_match_go() {
        for (host, server_name, port, want) in [
            ("", "example.com", 443, "example.com"),
            ("", "example.com", 8443, "example.com:8443"),
            ("", "127.0.0.1", 443, "127.0.0.1"),
            ("", "[2001:db8::1]", 443, "[2001:db8::1]"),
            ("", "[2001:db8::1]", 8443, "[2001:db8::1]:8443"),
            ("", "2001:db8::1", 8443, "[2001:db8::1]:8443"),
            ("proxy.example", "example.com", 8443, "proxy.example"),
        ] {
            assert_eq!(authority(host, server_name, port), want);
        }
        assert_eq!(
            warp_h2_authority("cloudflareaccess.com"),
            "cloudflareaccess.com:443"
        );
        assert_eq!(
            warp_h2_authority("cloudflareaccess.com:8443"),
            "cloudflareaccess.com:8443"
        );
        assert_eq!(warp_h2_authority("[2001:db8::1]"), "[2001:db8::1]:443");
        assert_eq!(
            warp_h2_authority("[2001:db8::1]:8443"),
            "[2001:db8::1]:8443"
        );
    }

    #[test]
    fn capsule_protocol_header_validation_matches_go() {
        let header = |values: &[&str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append("capsule-protocol", HeaderValue::from_str(v).unwrap());
            }
            h
        };
        for valid in [vec!["?1"], vec![" ?1 "], vec!["?1;a;b=?0;c=\"x\""]] {
            assert!(capsule_protocol_enabled(&header(&valid)), "{valid:?}");
        }
        for invalid in [
            vec!["?0"],
            vec!["1"],
            vec![""],
            vec!["?10"],
            vec!["?1 ;a"],
            vec!["?1, ?1"],
            vec!["?1", "?1"],
        ] {
            assert!(!capsule_protocol_enabled(&header(&invalid)), "{invalid:?}");
        }
    }

    #[test]
    fn user_agent_expansion_matches_go() {
        let mut h = HeaderMap::new();
        set_user_agent(&mut h);
        let ua = h.get("user-agent").unwrap().to_str().unwrap();
        assert!(ua.starts_with("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"));
        assert!(ua.contains("Chrome/"));

        let mut h = HeaderMap::new();
        h.insert("user-agent", HeaderValue::from_static(""));
        set_user_agent(&mut h);
        assert!(!h.contains_key("user-agent"));

        let mut h = HeaderMap::new();
        h.insert("user-agent", HeaderValue::from_static("golang"));
        set_user_agent(&mut h);
        assert!(!h.contains_key("user-agent"));

        let mut h = HeaderMap::new();
        h.insert("user-agent", HeaderValue::from_static("custom/1.0"));
        set_user_agent(&mut h);
        assert_eq!(h.get("user-agent").unwrap(), "custom/1.0");

        let mut h = HeaderMap::new();
        h.insert("user-agent", HeaderValue::from_static("firefox"));
        set_user_agent(&mut h);
        assert!(
            h.get("user-agent")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Firefox/")
        );
    }

    fn dummy_settings(path: &str) -> Settings {
        let proto = masque::Config {
            path: path.into(),
            ..Default::default()
        };
        let memory = MemoryStreamConfig {
            protocol_name: "masque".into(),
            transport_settings: Some(TransportSettings::Typed(TypedMessage::pack(&proto))),
            security_type: SecurityType::Tls,
            security_settings: Some(TypedMessage::pack(&tls(&["h2"]))),
            ..Default::default()
        };
        Settings::parse(&memory).unwrap()
    }

    #[test]
    fn request_validation_status_order_matches_go() {
        let settings = dummy_settings("/connect-ip");
        let headers = |capsule: bool| {
            let mut h = HeaderMap::new();
            if capsule {
                h.insert("capsule-protocol", HeaderValue::from_static("?1"));
            }
            h
        };
        let validate_request = |settings: &Settings,
                                method: &Method,
                                protocol: Option<&str>,
                                path: &str,
                                query: Option<&str>,
                                authority: &str,
                                headers: &HeaderMap,
                                h3: bool| {
            validate_request(
                settings,
                RequestHead {
                    method,
                    protocol,
                    path,
                    query,
                    authority,
                    headers,
                    h3,
                },
            )
        };
        assert_eq!(
            validate_request(
                &settings,
                &Method::GET,
                Some("connect-ip"),
                "/connect-ip",
                None,
                "host",
                &headers(true),
                false
            )
            .err(),
            Some(Reject::MethodNotAllowed)
        );
        assert_eq!(
            validate_request(
                &settings,
                &Method::CONNECT,
                Some("websocket"),
                "/connect-ip",
                None,
                "host",
                &headers(true),
                false
            )
            .err(),
            Some(Reject::NotImplemented)
        );
        assert_eq!(
            validate_request(
                &settings,
                &Method::CONNECT,
                Some("connect-ip"),
                "/connect-ip",
                None,
                "host",
                &headers(false),
                false
            )
            .err(),
            Some(Reject::BadRequest)
        );
        assert_eq!(
            validate_request(
                &settings,
                &Method::CONNECT,
                Some("connect-ip"),
                "/other",
                None,
                "host",
                &headers(true),
                false
            )
            .err(),
            Some(Reject::NotFound)
        );
        let ok = validate_request(
            &settings,
            &Method::CONNECT,
            Some("connect-ip"),
            "/connect-ip",
            None,
            "host",
            &headers(true),
            false,
        )
        .unwrap();
        assert!(!ok.warp);
        // WARP classic CONNECT has no :protocol and uses Cf-Connect-Proto.
        let mut warp_headers = HeaderMap::new();
        warp_headers.insert(
            "cf-connect-proto",
            HeaderValue::from_static("cf-connect-ip"),
        );
        let warp_settings = dummy_settings("/");
        let ok = validate_request(
            &warp_settings,
            &Method::CONNECT,
            None,
            "",
            None,
            "cloudflareaccess.com:443",
            &warp_headers,
            false,
        )
        .unwrap();
        assert!(ok.warp);
        assert_eq!(ok.protocol, "cf-connect-ip");
        assert!(PathMatcher::parse("").is_err());
        let _ = IpPrefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32);
    }
}
