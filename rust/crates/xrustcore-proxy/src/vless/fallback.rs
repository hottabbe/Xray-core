//! VLESS inbound fallback configuration, selection and relay support.
//!
//! The model mirrors Go `proxy/vless/inbound`:
//!
//! * fallback entries are keyed by TLS/REALITY server name (`name`), negotiated
//!   ALPN and HTTP request path (`path`);
//! * empty keys act as defaults and are inherited between names, ALPNs and
//!   paths during table construction;
//! * the destination is either a TCP endpoint or a Unix-domain socket;
//! * optional PROXY protocol v1/v2 headers are prepended when `xver` is 1 or 2.
//!
//! The handler integration lives in [`super::server`]: a stream that fails the
//! early VLESS version/UUID check is forwarded to the selected fallback target
//! together with every byte already read from the client.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::proxy::vless::inbound as proto_inbound;
use xrustcore_transport::PrefixedStream;

use crate::{BoxStream, Connector, ProxyError, timed};

/// PROXY protocol v2 signature (`\r\n\r\n\0\r\nQUIT\n`).
pub const PROXY_V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// Errors returned by fallback configuration parsing and selection.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FallbackError {
    /// A configured HTTP path is neither empty nor starts with `/`.
    #[error("VLESS fallbacks: \"path\" must be empty or start with \"/\"")]
    InvalidPath,
    /// `xver` is outside the supported range 0, 1, 2.
    #[error(
        "VLESS fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2 (got {0})"
    )]
    InvalidXver(u64),
    /// The fallback type is not supported by this implementation.
    #[error("VLESS fallbacks: unsupported fallback type \"{0}\"")]
    UnsupportedType(String),
    /// A destination URL scheme conflicts with an explicit fallback type.
    #[error(
        "VLESS fallbacks: fallback type \"{declared}\" conflicts with destination scheme \"{scheme}\""
    )]
    TypeConflict { declared: String, scheme: String },
    /// The destination is missing or malformed.
    #[error("VLESS fallbacks: please fill in a valid value for every \"dest\"")]
    InvalidDestination,
    /// No fallback name matched and there is no default `name = ""` block.
    #[error("VLESS fallbacks: failed to find the default \"name\" config")]
    NoDefaultName,
    /// No ALPN matched and there is no default `alpn = ""` block.
    #[error("VLESS fallbacks: failed to find the default \"alpn\" config")]
    NoDefaultAlpn,
    /// No path matched and there is no default `path = ""` block.
    #[error("VLESS fallbacks: failed to find the default \"path\" config")]
    NoDefaultPath,
}

/// PROXY protocol header version sent before fallback payload.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProxyProtocolVersion {
    /// Do not send a PROXY protocol header (`xver = 0`).
    #[default]
    None,
    /// PROXY protocol v1 text header (`xver = 1`).
    V1,
    /// PROXY protocol v2 binary header (`xver = 2`).
    V2,
}

impl ProxyProtocolVersion {
    /// Converts a configured `xver` value into a supported version.
    pub fn from_xver(xver: u64) -> Result<Self, FallbackError> {
        match xver {
            0 => Ok(Self::None),
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            other => Err(FallbackError::InvalidXver(other)),
        }
    }

    /// Returns the configured `xver` numeric value.
    pub const fn xver(self) -> u64 {
        match self {
            Self::None => 0,
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }

    /// Encodes the PROXY protocol header for the incoming connection.
    ///
    /// `source` is the client address and `local` is the address of the
    /// accepted inbound socket. When either address is missing or their
    /// families differ, v1 emits `PROXY UNKNOWN\r\n` and v2 emits a LOCAL
    /// UNSPEC header, matching Go's behaviour for non-TCP or unknown peers.
    pub fn encode_header(self, source: Option<SocketAddr>, local: Option<SocketAddr>) -> Vec<u8> {
        match self {
            Self::None => Vec::new(),
            Self::V1 => match normalized_endpoints(source, local) {
                None => b"PROXY UNKNOWN\r\n".to_vec(),
                Some((source_ip, local_ip, source_port, local_port)) => {
                    let family = if source_ip.is_ipv4() { "TCP4" } else { "TCP6" };
                    format!("PROXY {family} {source_ip} {local_ip} {source_port} {local_port}\r\n")
                        .into_bytes()
                }
            },
            Self::V2 => {
                let mut header = Vec::with_capacity(52);
                header.extend_from_slice(&PROXY_V2_SIGNATURE);
                match normalized_endpoints(source, local) {
                    None => header.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]),
                    Some((
                        IpAddr::V4(source_ip),
                        IpAddr::V4(local_ip),
                        source_port,
                        local_port,
                    )) => {
                        header.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
                        header.extend_from_slice(&source_ip.octets());
                        header.extend_from_slice(&local_ip.octets());
                        header.extend_from_slice(&source_port.to_be_bytes());
                        header.extend_from_slice(&local_port.to_be_bytes());
                    }
                    Some((
                        IpAddr::V6(source_ip),
                        IpAddr::V6(local_ip),
                        source_port,
                        local_port,
                    )) => {
                        header.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                        header.extend_from_slice(&source_ip.octets());
                        header.extend_from_slice(&local_ip.octets());
                        header.extend_from_slice(&source_port.to_be_bytes());
                        header.extend_from_slice(&local_port.to_be_bytes());
                    }
                    Some(_) => header.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]),
                }
                header
            }
        }
    }
}

fn normalized_endpoints(
    source: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> Option<(IpAddr, IpAddr, u16, u16)> {
    let (source, local) = (source?, local?);
    let source_ip = normalize_ip(source.ip());
    let local_ip = normalize_ip(local.ip());
    match (source_ip, local_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
            Some((source_ip, local_ip, source.port(), local.port()))
        }
        _ => None,
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

/// Resolved fallback destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FallbackTarget {
    /// TCP endpoint dialed through a connector.
    Tcp(Destination),
    /// Unix-domain socket path, or `@name` for a Linux abstract socket.
    Unix(String),
}

/// One validated VLESS fallback entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallbackConfig {
    /// SNI/server name matcher; empty means the default entry.
    pub name: String,
    /// Lower-cased ALPN matcher; empty means the default entry.
    pub alpn: String,
    /// HTTP request path matcher; empty means the default entry.
    pub path: String,
    /// Parsed TCP or Unix fallback destination.
    pub target: FallbackTarget,
    /// Optional PROXY protocol header version.
    pub xver: ProxyProtocolVersion,
}

impl FallbackConfig {
    /// Parses and validates one fallback entry.
    ///
    /// Supported types are `tcp` and `unix`. An empty type is inferred like Go
    /// `infra/conf/vless.go`: a numeric destination becomes `localhost:<port>`,
    /// an absolute path or `@name` becomes a Unix socket, and `host:port`
    /// becomes TCP. As a convenience, `tcp://host:port`, `unix:///path` and
    /// `unix:/path` URL-like destinations are also accepted (Go expects the
    /// scheme to be passed separately as `type`).
    pub fn parse(
        name: impl AsRef<str>,
        alpn: impl AsRef<str>,
        path: impl AsRef<str>,
        r#type: impl AsRef<str>,
        dest: impl AsRef<str>,
        xver: u64,
    ) -> Result<Self, FallbackError> {
        let name = name.as_ref().to_owned();
        let alpn = alpn.as_ref().to_owned();
        let path = path.as_ref().to_owned();
        if !path.is_empty() && !path.starts_with('/') {
            return Err(FallbackError::InvalidPath);
        }

        let declared = r#type.as_ref();
        let raw_dest = dest.as_ref();
        let (scheme, endpoint) = if let Some(rest) = raw_dest.strip_prefix("tcp://") {
            (Some("tcp"), rest)
        } else if let Some(rest) = raw_dest.strip_prefix("unix://") {
            (Some("unix"), rest)
        } else if let Some(rest) = raw_dest.strip_prefix("unix:") {
            if rest.starts_with('/') || rest.starts_with('@') {
                (Some("unix"), rest)
            } else {
                (None, raw_dest)
            }
        } else {
            (None, raw_dest)
        };

        if let Some(scheme) = scheme
            && !declared.is_empty()
            && declared != scheme
        {
            return Err(FallbackError::TypeConflict {
                declared: declared.to_owned(),
                scheme: scheme.to_owned(),
            });
        }

        let resolved_kind = if declared.is_empty() {
            scheme
        } else {
            Some(declared)
        };
        let target = match resolved_kind {
            Some(kind) => parse_target(kind, endpoint)?,
            None => infer_target(endpoint)?,
        };

        let xver = ProxyProtocolVersion::from_xver(xver)?;
        Ok(Self {
            name,
            alpn,
            path,
            target,
            xver,
        })
    }

    /// Builds an explicit TCP fallback entry.
    pub fn tcp(
        name: impl AsRef<str>,
        alpn: impl AsRef<str>,
        path: impl AsRef<str>,
        dest: impl AsRef<str>,
        xver: u64,
    ) -> Result<Self, FallbackError> {
        Self::parse(name, alpn, path, "tcp", dest, xver)
    }

    /// Builds an explicit Unix-domain socket fallback entry.
    pub fn unix(
        name: impl AsRef<str>,
        alpn: impl AsRef<str>,
        path: impl AsRef<str>,
        socket_path: impl AsRef<str>,
        xver: u64,
    ) -> Result<Self, FallbackError> {
        Self::parse(name, alpn, path, "unix", socket_path, xver)
    }

    /// Converts a protobuf `xray.proxy.vless.inbound.Fallback` entry.
    pub fn from_proto(fallback: &proto_inbound::Fallback) -> Result<Self, FallbackError> {
        Self::parse(
            &fallback.name,
            &fallback.alpn,
            &fallback.path,
            &fallback.r#type,
            &fallback.dest,
            fallback.xver,
        )
    }
}

impl TryFrom<&proto_inbound::Fallback> for FallbackConfig {
    type Error = FallbackError;

    fn try_from(fallback: &proto_inbound::Fallback) -> Result<Self, Self::Error> {
        Self::from_proto(fallback)
    }
}

fn parse_target(kind: &str, endpoint: &str) -> Result<FallbackTarget, FallbackError> {
    match kind {
        "tcp" => Ok(FallbackTarget::Tcp(parse_tcp_endpoint(endpoint)?)),
        "unix" => Ok(FallbackTarget::Unix(validate_unix_destination(endpoint)?)),
        other => Err(FallbackError::UnsupportedType(other.to_owned())),
    }
}

fn infer_target(dest: &str) -> Result<FallbackTarget, FallbackError> {
    if dest.is_empty() {
        return Err(FallbackError::InvalidDestination);
    }
    if dest == "serve-ws-none" {
        return Err(FallbackError::UnsupportedType("serve".to_owned()));
    }
    if dest.starts_with('/') || dest.starts_with('@') {
        return Ok(FallbackTarget::Unix(validate_unix_destination(dest)?));
    }
    if let Ok(port) = dest.parse::<u16>() {
        let endpoint = format!("localhost:{port}");
        return Ok(FallbackTarget::Tcp(parse_tcp_endpoint(&endpoint)?));
    }
    Ok(FallbackTarget::Tcp(parse_tcp_endpoint(dest)?))
}

fn parse_tcp_endpoint(endpoint: &str) -> Result<Destination, FallbackError> {
    let (host, port) = split_host_port(endpoint).ok_or(FallbackError::InvalidDestination)?;
    if host.is_empty() {
        return Err(FallbackError::InvalidDestination);
    }
    let port: u16 = port
        .parse()
        .map_err(|_| FallbackError::InvalidDestination)?;
    if port == 0 {
        return Err(FallbackError::InvalidDestination);
    }
    let address = Address::parse_host(host).map_err(|_| FallbackError::InvalidDestination)?;
    Destination::new(Network::Tcp, address, Port::new(port))
        .map_err(|_| FallbackError::InvalidDestination)
}

fn split_host_port(input: &str) -> Option<(&str, &str)> {
    let (host, port) = input.rsplit_once(':')?;
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        bracketed.strip_suffix(']')?
    } else {
        if host.contains(':') {
            return None;
        }
        host
    };
    if host.contains(['[', ']']) || port.contains(['[', ']']) {
        return None;
    }
    Some((host, port))
}

fn validate_unix_destination(path: &str) -> Result<String, FallbackError> {
    if path.is_empty() || path.contains('\0') {
        return Err(FallbackError::InvalidDestination);
    }
    Ok(path.to_owned())
}

/// Fallback lookup request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FallbackRequest {
    /// Server name (SNI), matched case-insensitively after lower-casing.
    pub name: String,
    /// Negotiated ALPN, matched case-insensitively after lower-casing.
    pub alpn: String,
    /// Parsed HTTP request path (without query string), or empty.
    pub path: String,
}

impl FallbackRequest {
    /// Creates a lookup request.
    pub fn new(name: impl Into<String>, alpn: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            alpn: alpn.into(),
            path: path.into(),
        }
    }

    /// Creates a lookup request and extracts the path from the first bytes of
    /// an HTTP/1.x request line, matching Go's fallback path parser.
    pub fn from_http_preface(
        name: impl Into<String>,
        alpn: impl Into<String>,
        first: &[u8],
    ) -> Self {
        Self {
            name: name.into(),
            alpn: alpn.into(),
            path: http_request_path(first).unwrap_or_default(),
        }
    }
}

/// Extracts the HTTP request path used for fallback matching.
///
/// Mirrors Go `proxy/vless/inbound/inbound.go`: the first bytes must be at
/// least 18 bytes long, h2c prefaces (`first[4] == '*'`) are not parsed, the
/// request slash is searched at offsets 5..=9, and the path ends at `?`, a
/// space, CR or LF. Only the first 64 bytes are inspected.
pub fn http_request_path(first: &[u8]) -> Option<String> {
    let candidate = http_path_candidate(first)?;
    let end = candidate.iter().position(|byte| is_path_delimiter(*byte))?;
    if matches!(candidate[end], b'\r' | b'\n') {
        return None;
    }
    std::str::from_utf8(&candidate[..end])
        .ok()
        .map(str::to_owned)
}

/// Whether a fragmented HTTP preface could still contain a matchable path.
pub(crate) fn http_request_path_incomplete(first: &[u8]) -> bool {
    first.len() < 64
        && http_path_candidate(first)
            .is_some_and(|candidate| !candidate.iter().any(|byte| is_path_delimiter(*byte)))
}

fn is_path_delimiter(byte: u8) -> bool {
    matches!(byte, b'?' | b' ' | b'\r' | b'\n')
}

fn http_path_candidate(first: &[u8]) -> Option<&[u8]> {
    if first.len() < 18 || first.get(4) == Some(&b'*') {
        return None;
    }
    for index in 4..=8 {
        if first.get(index) == Some(&b'/') && first.get(index - 1) == Some(&b' ') {
            return first.get(index..first.len().min(64));
        }
    }
    None
}

/// Fallback table with Go-compatible inheritance and selection.
#[derive(Clone, Debug, Default)]
pub struct FallbackTable {
    names: BTreeMap<String, BTreeMap<String, BTreeMap<String, FallbackConfig>>>,
    has_path: bool,
}

impl FallbackTable {
    /// Builds a table from validated entries.
    ///
    /// Duplicate `(name, alpn, path)` entries are resolved in input order with
    /// the last entry winning, matching Go's map assignment. Empty keys are
    /// then inherited exactly like Go `proxy/vless/inbound.New`.
    pub fn new(entries: impl IntoIterator<Item = FallbackConfig>) -> Self {
        let mut names: BTreeMap<String, BTreeMap<String, BTreeMap<String, FallbackConfig>>> =
            BTreeMap::new();
        let mut has_path = false;
        for entry in entries {
            has_path |= !entry.path.is_empty();
            names
                .entry(entry.name.clone())
                .or_default()
                .entry(entry.alpn.clone())
                .or_default()
                .insert(entry.path.clone(), entry);
        }

        let default_name = names.get("").cloned();
        if let Some(default_name) = &default_name {
            for (name, apfb) in names.iter_mut() {
                if !name.is_empty() {
                    for alpn in default_name.keys() {
                        apfb.entry(alpn.clone()).or_default();
                    }
                }
            }
        }

        for apfb in names.values_mut() {
            if let Some(default_alpn) = apfb.get("").cloned() {
                let alpns: Vec<String> = apfb
                    .keys()
                    .filter(|alpn| !alpn.is_empty())
                    .cloned()
                    .collect();
                for alpn in alpns {
                    let pfb = apfb.entry(alpn).or_default();
                    for (path, fallback) in &default_alpn {
                        pfb.entry(path.clone()).or_insert_with(|| fallback.clone());
                    }
                }
            }
        }

        if let Some(default_name) = &default_name {
            for (name, apfb) in names.iter_mut() {
                if name.is_empty() {
                    continue;
                }
                for (alpn, default_paths) in default_name {
                    let pfb = apfb.entry(alpn.clone()).or_default();
                    for (path, fallback) in default_paths {
                        pfb.entry(path.clone()).or_insert_with(|| fallback.clone());
                    }
                }
            }
        }

        Self { names, has_path }
    }

    /// Builds a table from protobuf fallback entries.
    pub fn from_proto(fallbacks: &[proto_inbound::Fallback]) -> Result<Self, FallbackError> {
        let entries = fallbacks
            .iter()
            .map(FallbackConfig::from_proto)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(entries))
    }

    /// Reports whether the table has no configured name blocks.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub(crate) fn has_path(&self) -> bool {
        self.has_path
    }

    /// Selects the fallback entry for a request using Go's matching rules.
    ///
    /// The request name and ALPN are lower-cased. An exact name match wins;
    /// otherwise the longest configured non-empty name contained in the
    /// request name is used (ties are broken deterministically by sorted key
    /// order), falling back to `name = ""`. A missing ALPN falls back to
    /// `alpn = ""`, and a missing path falls back to `path = ""`.
    pub fn select(&self, request: &FallbackRequest) -> Result<&FallbackConfig, FallbackError> {
        let mut name = request.name.to_lowercase();
        let mut alpn = request.alpn.to_lowercase();

        if (self.names.len() > 1 || !self.names.contains_key(""))
            && !name.is_empty()
            && !self.names.contains_key(&name)
        {
            let mut best: Option<&String> = None;
            for candidate in self.names.keys() {
                if candidate.is_empty() {
                    continue;
                }
                if name.contains(candidate.as_str())
                    && best.is_none_or(|current| candidate.len() > current.len())
                {
                    best = Some(candidate);
                }
            }
            match best {
                Some(matched) => name = matched.clone(),
                None => name.clear(),
            }
        }
        if !self.names.contains_key(&name) {
            name.clear();
        }
        let apfb = self.names.get(&name).ok_or(FallbackError::NoDefaultName)?;

        if !apfb.contains_key(&alpn) {
            alpn.clear();
        }
        let pfb = apfb.get(&alpn).ok_or(FallbackError::NoDefaultAlpn)?;

        if let Some(fallback) = pfb.get(&request.path) {
            return Ok(fallback);
        }
        pfb.get("").ok_or(FallbackError::NoDefaultPath)
    }
}

impl TryFrom<&[proto_inbound::Fallback]> for FallbackTable {
    type Error = FallbackError;

    fn try_from(fallbacks: &[proto_inbound::Fallback]) -> Result<Self, Self::Error> {
        Self::from_proto(fallbacks)
    }
}

/// Caller-supplied connection metadata used for fallback selection and PROXY
/// protocol headers.
///
/// TLS/REALITY runtimes supply `name` (SNI) and `alpn`; the inbound listener
/// supplies the accepted connection's peer and local TCP addresses.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FallbackMetadata {
    /// TLS SNI / REALITY server name, empty for plain connections.
    pub name: String,
    /// Negotiated ALPN, empty when none or plain.
    pub alpn: String,
    /// Original client TCP address, when available.
    pub source: Option<SocketAddr>,
    /// Local inbound TCP address, when available.
    pub local: Option<SocketAddr>,
}

impl FallbackMetadata {
    /// Creates empty metadata.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the SNI / server name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the negotiated ALPN.
    pub fn with_alpn(mut self, alpn: impl Into<String>) -> Self {
        self.alpn = alpn.into();
        self
    }

    /// Sets the peer and local socket addresses.
    pub fn with_addresses(mut self, source: Option<SocketAddr>, local: Option<SocketAddr>) -> Self {
        self.source = source;
        self.local = local;
        self
    }
}

/// Opens a stream to a resolved fallback target.
#[async_trait]
pub trait FallbackConnector: Send + Sync {
    /// Connects to `target`; dropping the future cancels the dial.
    async fn connect(&self, target: &FallbackTarget) -> Result<BoxStream, ProxyError>;
}

/// Fallback connector that delegates TCP targets to an existing [`Connector`]
/// and dials Unix-domain sockets directly through the system dialer.
pub struct DirectFallbackConnector<C: Connector + ?Sized> {
    connector: Arc<C>,
}

use super::policy::{PolicyTimeouts, relay_tcp_policy};

impl<C: Connector + ?Sized> DirectFallbackConnector<C> {
    /// Wraps an existing outbound connector for TCP fallback targets.
    pub fn new(connector: Arc<C>) -> Self {
        Self { connector }
    }

    /// Returns the wrapped connector.
    pub fn get_ref(&self) -> &Arc<C> {
        &self.connector
    }
}

#[async_trait]
impl<C: Connector + ?Sized> FallbackConnector for DirectFallbackConnector<C> {
    async fn connect(&self, target: &FallbackTarget) -> Result<BoxStream, ProxyError> {
        match target {
            FallbackTarget::Tcp(destination) => self.connector.connect(destination.clone()).await,
            FallbackTarget::Unix(path) => connect_unix(path).await,
        }
    }
}

async fn connect_unix(path: &str) -> Result<BoxStream, ProxyError> {
    #[cfg(unix)]
    {
        let stream = xrustcore_net::dial_unix(path).await?;
        Ok(Box::new(stream))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(ProxyError::Unsupported("VLESS fallback Unix socket"))
    }
}

pub(crate) async fn relay_fallback<S>(
    stream: &mut S,
    buffered: Vec<u8>,
    fallback: &FallbackConfig,
    connector: &dyn FallbackConnector,
    meta: &FallbackMetadata,
    handshake_timeout: Duration,
    relay_timeout: Duration,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut target = timed(
        handshake_timeout,
        "fallback dial",
        connector.connect(&fallback.target),
    )
    .await?;

    let proxy_header = fallback.xver.encode_header(meta.source, meta.local);
    let mut initial = Vec::with_capacity(proxy_header.len().saturating_add(buffered.len()));
    initial.extend_from_slice(&proxy_header);
    initial.extend_from_slice(&buffered);

    timed(relay_timeout, "fallback relay", async {
        if !initial.is_empty() {
            target.write_all(&initial).await?;
            target.flush().await?;
        }
        copy_bidirectional(stream, &mut target).await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

pub(crate) async fn relay_fallback_policy<S>(
    stream: &mut S,
    buffered: Vec<u8>,
    fallback: &FallbackConfig,
    connector: &dyn FallbackConnector,
    meta: &FallbackMetadata,
    handshake_timeout: Duration,
    relay_timeout: PolicyTimeouts,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let target = timed(
        handshake_timeout,
        "fallback dial",
        connector.connect(&fallback.target),
    )
    .await?;

    let proxy_header = fallback.xver.encode_header(meta.source, meta.local);
    let mut initial = Vec::with_capacity(proxy_header.len().saturating_add(buffered.len()));
    initial.extend_from_slice(&proxy_header);
    initial.extend_from_slice(&buffered);

    relay_tcp_policy(
        PrefixedStream::new(initial, &mut *stream),
        target,
        relay_timeout,
        "fallback relay",
    )
    .await
}
