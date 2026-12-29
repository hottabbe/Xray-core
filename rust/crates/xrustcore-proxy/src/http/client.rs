//! HTTP/1.x CONNECT proxy client configuration and asynchronous helper.
//!
//! Xray's HTTP outbound always establishes a CONNECT tunnel for the target,
//! including plain HTTP destinations; after the proxy's `200` response the
//! connection is a raw byte tunnel. This module mirrors that behavior for an
//! already opened stream. HTTP/2 extended CONNECT and proxy-side plain HTTP
//! forwarding are not handled here.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessageError,
    xray::{
        common::{
            net::{IpOrDomain, ip_or_domain},
            protocol::User as ProtoUser,
        },
        proxy::http as proto,
    },
};
use xrustcore_transport::PrefixedStream;

use super::{
    BasicAuth, Headers, HttpError, HttpRequest, HttpResponse, HttpVersion, MAX_HEADER_BYTES,
    MAX_STATUS_LINE_LEN, decode_response, encode_request,
    headers::{is_field_value, is_token},
};
use crate::{DEFAULT_HANDSHAKE_TIMEOUT, ProxyError, timed};

/// Maximum size of a complete HTTP proxy response head: status line, CRLF and
/// header block. The response codec enforces the 8 KiB status line and 64 KiB
/// header block limits independently.
pub const MAX_HTTP_PROXY_HEAD_BYTES: usize = MAX_STATUS_LINE_LEN + 2 + MAX_HEADER_BYTES;

const READ_CHUNK: usize = 1024;

/// Configuration for [`connect_http_proxy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpProxyClientConfig {
    /// Optional HTTP Basic credentials sent as `Proxy-Authorization`.
    pub auth: Option<BasicAuth>,
    /// Extra headers added to the CONNECT request (protobuf `ClientConfig.header`).
    ///
    /// Header values are sent verbatim; Go's `{{.Source}}`/`{{.Target}}`
    /// template expansion belongs to the runtime layer.
    pub headers: Headers,
    /// Budget for writing the request and reading the response head.
    /// [`connect_http_proxy_with_timeout`] can override it per call.
    pub timeout: Duration,
    /// Optional proxy server endpoint parsed from protobuf `ClientConfig.server`.
    ///
    /// [`connect_http_proxy`] works on an already connected stream and does
    /// not use this field; runtime outbound integration can use it for dialing
    /// the proxy before calling the helper.
    pub server: Option<Destination>,
}

impl Default for HttpProxyClientConfig {
    fn default() -> Self {
        Self {
            auth: None,
            headers: Headers::new(),
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            server: None,
        }
    }
}

impl HttpProxyClientConfig {
    /// Creates a no-auth configuration with no extra headers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets HTTP Basic proxy credentials.
    pub fn with_auth(mut self, auth: BasicAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Sets HTTP Basic proxy credentials from a username and password.
    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.auth = Some(BasicAuth::new(username, password));
        self
    }

    /// Sets (replaces) one extra request header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.set(name, value);
        self
    }

    /// Sets the handshake timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the optional proxy server dial endpoint.
    pub fn with_server(mut self, server: Destination) -> Self {
        self.server = Some(server);
        self
    }
}

/// Errors returned when converting protobuf HTTP proxy client configuration.
#[derive(Debug, thiserror::Error)]
pub enum HttpProxyConfigError {
    /// The client configuration has no `server` endpoint.
    #[error("HTTP proxy client config is missing a server endpoint")]
    MissingServer,
    /// The server endpoint has no address.
    #[error("HTTP proxy server endpoint is missing an address")]
    MissingAddress,
    /// An IP address payload had a length other than 4 or 16 bytes.
    #[error("invalid HTTP proxy server endpoint IP address length {0}")]
    InvalidIpLength(usize),
    /// The endpoint port was zero or outside the `u16` range.
    #[error("invalid HTTP proxy server endpoint port {0}")]
    InvalidPort(u32),
    /// A server endpoint user was present without an account payload.
    #[error("HTTP proxy user is missing an account")]
    MissingAccount,
    /// The account payload failed type checking or protobuf decoding.
    #[error("invalid HTTP proxy user account: {0}")]
    Account(#[from] TypedMessageError),
    /// The account's username cannot be represented unambiguously in Basic auth.
    #[error("HTTP proxy account username must be nonempty and contain no colon")]
    InvalidUsername,
    /// A configured header is invalid on the wire.
    #[error("invalid HTTP proxy header: {0}")]
    Header(#[from] HttpError),
    /// The endpoint address was malformed.
    #[error("invalid HTTP proxy server endpoint address: {0}")]
    Address(#[from] AddressError),
}

impl TryFrom<&proto::ClientConfig> for HttpProxyClientConfig {
    type Error = HttpProxyConfigError;

    fn try_from(config: &proto::ClientConfig) -> Result<Self, Self::Error> {
        let server = config
            .server
            .as_ref()
            .ok_or(HttpProxyConfigError::MissingServer)?;
        let address = server
            .address
            .as_ref()
            .ok_or(HttpProxyConfigError::MissingAddress)?;
        let address = parse_proto_address(address)?;
        let port = u16::try_from(server.port)
            .map_err(|_| HttpProxyConfigError::InvalidPort(server.port))?;
        if port == 0 {
            return Err(HttpProxyConfigError::InvalidPort(0));
        }
        let destination = Destination::new(Network::Tcp, address, Port::new(port))?;
        let auth = match server.user.as_ref() {
            Some(user) => Some(parse_proto_user(user)?),
            None => None,
        };
        let mut headers = Headers::new();
        for header in &config.header {
            if !is_token(&header.key) {
                return Err(HttpError::InvalidHeaderName.into());
            }
            if !is_field_value(&header.value) {
                return Err(HttpError::InvalidHeaderValue.into());
            }
            headers.set(header.key.clone(), header.value.clone());
        }
        Ok(Self {
            auth,
            headers,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            server: Some(destination),
        })
    }
}

impl TryFrom<proto::ClientConfig> for HttpProxyClientConfig {
    type Error = HttpProxyConfigError;

    fn try_from(config: proto::ClientConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

fn parse_proto_user(user: &ProtoUser) -> Result<BasicAuth, HttpProxyConfigError> {
    let account = user
        .account
        .as_ref()
        .ok_or(HttpProxyConfigError::MissingAccount)?;
    let account: proto::Account = account.unpack()?;
    if account.username.is_empty() || account.username.contains(':') {
        return Err(HttpProxyConfigError::InvalidUsername);
    }
    Ok(BasicAuth::new(account.username, account.password))
}

fn parse_proto_address(address: &IpOrDomain) -> Result<Address, HttpProxyConfigError> {
    match address.address.as_ref() {
        Some(ip_or_domain::Address::Ip(bytes)) => parse_ip_bytes(bytes),
        Some(ip_or_domain::Address::Domain(domain)) => {
            Address::parse_host(domain).map_err(HttpProxyConfigError::from)
        }
        None => Err(HttpProxyConfigError::MissingAddress),
    }
}

fn parse_ip_bytes(bytes: &[u8]) -> Result<Address, HttpProxyConfigError> {
    match bytes {
        [a, b, c, d] => Ok(Address::from(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)))),
        _ => {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| HttpProxyConfigError::InvalidIpLength(bytes.len()))?;
            Ok(Address::from(IpAddr::V6(Ipv6Addr::from(octets))))
        }
    }
}

/// Non-200 CONNECT response returned by the HTTP proxy.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HttpProxyError {
    /// The proxy answered `407 Proxy Authentication Required`.
    #[error("HTTP proxy authentication required (407 {reason})")]
    ProxyAuthenticationRequired {
        /// Reason phrase from the proxy response.
        reason: String,
    },
    /// The proxy answered `403 Forbidden`.
    #[error("HTTP proxy refused CONNECT (403 {reason})")]
    Forbidden {
        /// Reason phrase from the proxy response.
        reason: String,
    },
    /// The proxy answered `502 Bad Gateway`.
    #[error("HTTP proxy failed to reach target (502 {reason})")]
    BadGateway {
        /// Reason phrase from the proxy response.
        reason: String,
    },
    /// The proxy answered CONNECT with any other non-200 status.
    #[error("HTTP proxy CONNECT failed with status {status} {reason}")]
    UnexpectedStatus {
        /// Three-digit status code from the proxy response.
        status: u16,
        /// Reason phrase from the proxy response.
        reason: String,
    },
}

impl HttpProxyError {
    /// Returns the proxy's HTTP status code.
    pub fn status(&self) -> u16 {
        match self {
            Self::ProxyAuthenticationRequired { .. } => 407,
            Self::Forbidden { .. } => 403,
            Self::BadGateway { .. } => 502,
            Self::UnexpectedStatus { status, .. } => *status,
        }
    }

    /// Returns the proxy's reason phrase.
    pub fn reason(&self) -> &str {
        match self {
            Self::ProxyAuthenticationRequired { reason }
            | Self::Forbidden { reason }
            | Self::BadGateway { reason }
            | Self::UnexpectedStatus { reason, .. } => reason,
        }
    }

    fn from_response(response: &HttpResponse) -> Self {
        let reason = response.reason.clone();
        match response.status {
            407 => Self::ProxyAuthenticationRequired { reason },
            403 => Self::Forbidden { reason },
            502 => Self::BadGateway { reason },
            status => Self::UnexpectedStatus { status, reason },
        }
    }
}

/// Establishes an HTTP CONNECT tunnel through an already opened proxy stream.
///
/// Always sends `CONNECT authority HTTP/1.1` (like Go's HTTP outbound, which
/// tunnels every destination, including plain HTTP), with `Host`,
/// `Proxy-Connection: Keep-Alive`, optional `Proxy-Authorization: Basic ...`
/// and configured extra headers. IPv6 authorities are bracketed.
///
/// The response head is read incrementally, bounded by
/// [`MAX_HTTP_PROXY_HEAD_BYTES`], and parsed with the shared HTTP codec.
/// Only status `200` is accepted; `407`/`403`/`502` and other statuses map to
/// [`HttpProxyError`]. Bytes received after the response head are replayed
/// from the returned [`PrefixedStream`], so server-first protocol banners are
/// never lost.
///
/// The overall exchange is bounded by [`HttpProxyClientConfig::timeout`].
/// Dropping the future cancels the handshake without spawning background work.
pub async fn connect_http_proxy<S>(
    stream: S,
    config: &HttpProxyClientConfig,
    target: Destination,
) -> Result<PrefixedStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_http_proxy_with_timeout(stream, config, target, config.timeout).await
}

/// Same as [`connect_http_proxy`] with an explicit overall handshake timeout.
pub async fn connect_http_proxy_with_timeout<S>(
    mut stream: S,
    config: &HttpProxyClientConfig,
    target: Destination,
    timeout: Duration,
) -> Result<PrefixedStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if target.network != Network::Tcp {
        return Err(ProxyError::Unsupported("HTTP proxy non-TCP destination"));
    }

    // Validate the target and custom headers before any bytes are written.
    let mut request = HttpRequest::connect(&target, HttpVersion::Http11)?;
    request.headers.set("Proxy-Connection", "Keep-Alive");
    if let Some(auth) = &config.auth {
        request.set_basic_auth(auth);
    }
    for header in config.headers.entries() {
        // Go's Request.Write takes Host from req.Host and connectHTTP1 forces
        // Proxy-Connection afterwards, so custom headers cannot replace either.
        if header.name.eq_ignore_ascii_case("Proxy-Connection")
            || header.name.eq_ignore_ascii_case("Host")
        {
            continue;
        }
        request
            .headers
            .set(header.name.clone(), header.value.clone());
    }
    let mut wire = Vec::with_capacity(256);
    encode_request(&request, &mut wire)?;

    let early = timed(timeout, "HTTP proxy handshake", async {
        stream.write_all(&wire).await?;
        stream.flush().await?;

        let mut head = Vec::with_capacity(512);
        let mut chunk = [0u8; READ_CHUNK];
        let (response, consumed) = loop {
            match decode_response(&head) {
                Ok(result) => break result,
                Err(HttpError::Truncated) => {
                    let remaining = MAX_HTTP_PROXY_HEAD_BYTES.saturating_sub(head.len());
                    if remaining == 0 {
                        return Err(HttpError::HeadersTooLarge.into());
                    }
                    let read_len = remaining.min(chunk.len());
                    let count = stream.read(&mut chunk[..read_len]).await?;
                    if count == 0 {
                        return Err(HttpError::Truncated.into());
                    }
                    head.extend_from_slice(&chunk[..count]);
                }
                Err(error) => return Err(error.into()),
            }
        };
        if response.status != 200 {
            return Err(HttpProxyError::from_response(&response).into());
        }
        Ok(head.split_off(consumed))
    })
    .await?;

    Ok(PrefixedStream::new(early, stream))
}
