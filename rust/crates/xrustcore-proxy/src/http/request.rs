use std::net::{IpAddr, Ipv6Addr};

use percent_encoding::percent_decode_str;
use xrustcore_net::{Address, Destination, Network, Port};

use super::auth::{BasicAuth, encode_basic_authorization, parse_basic_authorization};
use super::headers::{Headers, encode_header, is_token};
use super::parse::{parse_headers, read_line};
use super::{HttpError, HttpVersion, MAX_REQUEST_LINE_LEN, write_atomic};

const MAX_AUTHORITY_DOMAIN_LEN: usize = 255;

/// Parsed HTTP request target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestTarget {
    /// Origin-form target such as `/path?query` (or `*`).
    Origin(String),
    /// Absolute-form target `scheme://authority/path`.
    Absolute {
        /// URI scheme as written in the request target.
        scheme: String,
        /// Target host.
        address: Address,
        /// Explicit port, if present in the URI authority.
        port: Option<Port>,
        /// Path and query, starting with `/`.
        path: String,
    },
    /// Authority-form CONNECT target `host:port`.
    Connect {
        /// Target host.
        address: Address,
        /// Required target port.
        port: Port,
    },
}

/// Decoded or constructed HTTP proxy request head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpRequest {
    /// Request method as written on the wire.
    pub method: String,
    /// Parsed request target.
    pub target: RequestTarget,
    /// HTTP version (`1.0` or `1.1`).
    pub version: HttpVersion,
    /// Header fields in wire order.
    pub headers: Headers,
}

impl HttpRequest {
    /// Builds a `CONNECT host:port HTTP/1.x` request with a matching Host header.
    pub fn connect(destination: &Destination, version: HttpVersion) -> Result<Self, HttpError> {
        let authority = format_authority(&destination.address, Some(destination.port))?;
        let mut headers = Headers::new();
        headers.set("Host", authority);
        Ok(Self {
            method: "CONNECT".to_owned(),
            target: RequestTarget::Connect {
                address: destination.address.clone(),
                port: destination.port,
            },
            version,
            headers,
        })
    }

    /// Builds an absolute-form request such as
    /// `GET http://host:port/path HTTP/1.1` with a matching Host header.
    pub fn absolute(
        method: &str,
        destination: &Destination,
        path: &str,
        version: HttpVersion,
    ) -> Result<Self, HttpError> {
        if !is_token(method) {
            return Err(HttpError::InvalidMethod);
        }
        validate_path(path, false)?;
        let authority = format_authority(&destination.address, Some(destination.port))?;
        let mut headers = Headers::new();
        headers.set("Host", authority);
        Ok(Self {
            method: method.to_owned(),
            target: RequestTarget::Absolute {
                scheme: "http".to_owned(),
                address: destination.address.clone(),
                port: Some(destination.port),
                path: path.to_owned(),
            },
            version,
            headers,
        })
    }

    /// Sets the `Proxy-Authorization` header from Basic credentials.
    pub fn set_basic_auth(&mut self, auth: &BasicAuth) {
        self.headers
            .set("Proxy-Authorization", encode_basic_authorization(auth));
    }

    /// Returns the raw `Proxy-Authorization` header value, if present.
    pub fn proxy_authorization(&self) -> Option<&str> {
        self.headers.get("Proxy-Authorization")
    }

    /// Parses the `Proxy-Authorization` header as HTTP Basic credentials.
    pub fn basic_auth(&self) -> Result<Option<BasicAuth>, HttpError> {
        match self.proxy_authorization() {
            Some(value) => parse_basic_authorization(value).map(Some),
            None => Ok(None),
        }
    }

    /// Reports whether this is a CONNECT request (method compared case-insensitively).
    pub fn is_connect(&self) -> bool {
        self.method.eq_ignore_ascii_case("CONNECT")
    }

    /// Mirrors Go server keep-alive detection:
    /// `Proxy-Connection` equals `keep-alive` after trimming and lowercasing.
    pub fn proxy_connection_keep_alive(&self) -> bool {
        self.headers
            .get("Proxy-Connection")
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("keep-alive"))
    }

    /// Resolves the destination for proxy handling.
    ///
    /// - CONNECT uses the authority-form target.
    /// - Absolute-form uses the URI authority and requires the `http` scheme;
    ///   any other scheme returns [`HttpError::UnsupportedScheme`] (Go answers
    ///   `501 Not Implemented`).
    /// - Origin-form falls back to the `Host` header, matching Go's
    ///   `allowTransparent` path.
    ///
    /// `default_port` is used when the authority omits a port (`Port::new(80)`
    /// in HTTP proxies).
    pub fn destination(&self, default_port: Port) -> Result<Destination, HttpError> {
        let (address, port) = match &self.target {
            RequestTarget::Connect { address, port } => (address.clone(), *port),
            RequestTarget::Absolute {
                scheme,
                address,
                port,
                ..
            } => {
                if !scheme.eq_ignore_ascii_case("http") {
                    return Err(HttpError::UnsupportedScheme(scheme.clone()));
                }
                (address.clone(), port.unwrap_or(default_port))
            }
            RequestTarget::Origin(_) => {
                let host = self.headers.get("Host").ok_or(HttpError::MissingHost)?;
                let (address, port) = parse_authority(host, false)?;
                (address, port.unwrap_or(default_port))
            }
        };
        Destination::new(Network::Tcp, address, port).map_err(HttpError::Address)
    }
}

/// Decodes an HTTP/1.x proxy request head from the start of `input`.
///
/// Returns the request and the number of consumed bytes. Bytes after the
/// header terminator belong to the request body or tunnel payload.
pub fn decode_request(input: &[u8]) -> Result<(HttpRequest, usize), HttpError> {
    let (line, position) = read_line(
        input,
        0,
        MAX_REQUEST_LINE_LEN,
        HttpError::RequestLineTooLong,
    )?;
    let (method, target, version) = parse_request_line(line)?;
    let (headers, consumed) = parse_headers(input, position)?;
    if headers.get_all("Host").len() > 1 {
        return Err(HttpError::DuplicateHost);
    }
    Ok((
        HttpRequest {
            method,
            target,
            version,
            headers,
        },
        consumed,
    ))
}

/// Inbound proxy parsing follows ReadRequest's case-sensitive interpretation of
/// the CONNECT target. The handler itself dispatches CONNECT case-insensitively.
pub(super) fn decode_proxy_request(input: &[u8]) -> Result<ProxyRequestHead, HttpError> {
    let (line, position) = read_line(
        input,
        0,
        MAX_REQUEST_LINE_LEN,
        HttpError::RequestLineTooLong,
    )?;
    let (method, raw_target, version) = request_line_parts(line)?;
    let (mut headers, _) = parse_headers(input, position)?;
    if headers.get_all("Host").len() > 1 {
        return Err(HttpError::DuplicateHost);
    }

    let mut scheme_without_authority = None;
    let (target, host) = if method == "CONNECT" && !raw_target.starts_with('/') {
        let host = uri_authority(raw_target);
        let (address, port) = parse_proxy_authority(host)?;
        (
            RequestTarget::Connect {
                address,
                port: port.unwrap_or(super::HTTP_DEFAULT_PORT),
            },
            host,
        )
    } else if let Some((scheme, rest)) = raw_target
        .split_once("://")
        .filter(|(scheme, _)| is_valid_scheme(scheme))
    {
        let host = uri_authority(rest);
        let suffix = &rest[rest.find(['/', '?']).unwrap_or(rest.len())..];
        let (address, port) = parse_proxy_authority(host)?;
        let path = if suffix.starts_with('/') {
            proxy_path(suffix)?
        } else {
            format!("/{suffix}")
        };
        (
            RequestTarget::Absolute {
                scheme: scheme.to_owned(),
                address,
                port,
                path,
            },
            host,
        )
    } else if raw_target.starts_with('/') || raw_target == "*" {
        (
            RequestTarget::Origin(proxy_path(raw_target)?),
            headers.get("Host").unwrap_or_default(),
        )
    } else if let Some((scheme, path)) = raw_target
        .split_once(':')
        .filter(|(scheme, _)| is_valid_scheme(scheme))
    {
        scheme_without_authority = Some(scheme.to_owned());
        (
            RequestTarget::Origin(proxy_path(path)?),
            headers.get("Host").unwrap_or_default(),
        )
    } else {
        return Err(HttpError::InvalidRequestTarget);
    };
    let host = host.to_owned();
    if headers.get("Pragma") == Some("no-cache") && !headers.contains("Cache-Control") {
        headers.set("Cache-Control", "no-cache");
    }
    Ok(ProxyRequestHead {
        request: HttpRequest {
            method: method.to_owned(),
            target,
            version,
            headers,
        },
        authority: host,
        scheme_without_authority,
    })
}

pub(super) struct ProxyRequestHead {
    pub(super) request: HttpRequest,
    pub(super) authority: String,
    pub(super) scheme_without_authority: Option<String>,
}

fn proxy_path(target: &str) -> Result<String, HttpError> {
    let (path, query) = target
        .split_once('?')
        .map_or((target, ""), |(path, _)| (path, &target[path.len()..]));
    let mut escapes = path.split('%');
    let _ = escapes.next();
    if escapes.any(|escape| {
        escape
            .as_bytes()
            .get(..2)
            .is_none_or(|digits| !digits.iter().all(u8::is_ascii_hexdigit))
    }) {
        return Err(HttpError::InvalidRequestTarget);
    }
    let unescaped = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&byte);
    if path
        .bytes()
        .all(|byte| unescaped(byte) || b"!'()*[]%".contains(&byte))
    {
        return Ok(target.to_owned());
    }
    // Go preserves RawPath if it is valid, otherwise re-escapes URL.Path.
    use std::fmt::Write as _;
    let mut escaped = String::new();
    for byte in percent_decode_str(path) {
        if unescaped(byte) {
            escaped.push(char::from(byte));
        } else {
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped.push_str(query);
    Ok(escaped)
}

fn uri_authority(uri: &str) -> &str {
    let authority = uri.split(['/', '?']).next().unwrap_or_default();
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
}

fn parse_proxy_authority(authority: &str) -> Result<(Address, Option<Port>), HttpError> {
    let end = if authority.starts_with('[') {
        authority.find(']').ok_or(HttpError::InvalidRequestTarget)? + 1
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (host, rest) = authority.split_at(end);
    let port = if matches!(rest, "" | ":") {
        None
    } else {
        let port = rest
            .strip_prefix(':')
            .filter(|port| port.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|port| port.parse::<i64>().ok())
            .ok_or(HttpError::InvalidRequestTarget)?;
        // Go's ParseHost converts strconv.Atoi's result to the uint16 Port.
        Some(Port::new(port as u16))
    };
    Ok((Address::parse_host(host)?, port))
}

/// Encodes an HTTP request head and appends it to `output`.
///
/// Leaves `output` unchanged on error.
pub fn encode_request(request: &HttpRequest, output: &mut Vec<u8>) -> Result<(), HttpError> {
    write_atomic(output, |out| {
        if !is_token(&request.method) {
            return Err(HttpError::InvalidMethod);
        }
        let target = format_request_target(&request.target)?;
        out.extend_from_slice(request.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(target.as_bytes());
        out.push(b' ');
        out.extend_from_slice(request.version.as_str().as_bytes());
        out.extend_from_slice(b"\r\n");
        for header in request.headers.entries() {
            encode_header(header, out)?;
        }
        out.extend_from_slice(b"\r\n");
        Ok(())
    })
}

/// Encodes an HTTP/1.1 CONNECT request for `destination`.
///
/// Includes `Proxy-Connection: Keep-Alive` and, when supplied,
/// `Proxy-Authorization: Basic ...`, mirroring Go's HTTP/1.1 outbound tunnel.
pub fn encode_connect_request(
    destination: &Destination,
    auth: Option<&BasicAuth>,
    output: &mut Vec<u8>,
) -> Result<(), HttpError> {
    let mut request = HttpRequest::connect(destination, HttpVersion::Http11)?;
    request.headers.set("Proxy-Connection", "Keep-Alive");
    if let Some(auth) = auth {
        request.set_basic_auth(auth);
    }
    encode_request(&request, output)
}

/// Encodes an HTTP/1.1 absolute-form request for plain HTTP proxy handling.
///
/// Go's HTTP outbound always establishes a CONNECT tunnel, but the inbound
/// server accepts absolute-form requests for plain HTTP; this helper builds
/// such requests in tests and for future direct plain-HTTP proxy clients.
pub fn encode_absolute_request(
    method: &str,
    destination: &Destination,
    path: &str,
    auth: Option<&BasicAuth>,
    output: &mut Vec<u8>,
) -> Result<(), HttpError> {
    let mut request = HttpRequest::absolute(method, destination, path, HttpVersion::Http11)?;
    if let Some(auth) = auth {
        request.set_basic_auth(auth);
    }
    encode_request(&request, output)
}

fn parse_request_line(line: &[u8]) -> Result<(String, RequestTarget, HttpVersion), HttpError> {
    let (method, target, version) = request_line_parts(line)?;
    let target = parse_request_target(method, target)?;
    Ok((method.to_owned(), target, version))
}

fn request_line_parts(line: &[u8]) -> Result<(&str, &str, HttpVersion), HttpError> {
    let line = std::str::from_utf8(line).map_err(|_| HttpError::InvalidRequestLine)?;
    let mut parts = line.split(' ');
    let method = parts.next().ok_or(HttpError::InvalidRequestLine)?;
    let target = parts.next().ok_or(HttpError::InvalidRequestLine)?;
    let version = parts.next().ok_or(HttpError::InvalidRequestLine)?;
    if parts.next().is_some() || method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(HttpError::InvalidRequestLine);
    }
    if !is_token(method) {
        return Err(HttpError::InvalidMethod);
    }
    let version = HttpVersion::parse(version)?;
    if target.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err(HttpError::InvalidRequestTarget);
    }
    Ok((method, target, version))
}

fn parse_request_target(method: &str, target: &str) -> Result<RequestTarget, HttpError> {
    if target.is_empty() || target.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err(HttpError::InvalidRequestTarget);
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (address, port) = parse_authority(target, true)?;
        let port = port.ok_or(HttpError::MissingPort)?;
        return Ok(RequestTarget::Connect { address, port });
    }
    if target.contains('#') {
        return Err(HttpError::InvalidRequestTarget);
    }
    if target.starts_with('/') || target == "*" {
        return Ok(RequestTarget::Origin(target.to_owned()));
    }
    if let Some((scheme, rest)) = target.split_once("://") {
        if !is_valid_scheme(scheme) || rest.is_empty() {
            return Err(HttpError::InvalidRequestTarget);
        }
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = rest
            .get(..authority_end)
            .ok_or(HttpError::InvalidRequestTarget)?;
        let suffix = rest
            .get(authority_end..)
            .ok_or(HttpError::InvalidRequestTarget)?;
        let (address, port) = parse_authority(authority, false)?;
        let path = if suffix.is_empty() {
            "/".to_owned()
        } else if suffix.starts_with('?') {
            format!("/{suffix}")
        } else {
            suffix.to_owned()
        };
        return Ok(RequestTarget::Absolute {
            scheme: scheme.to_owned(),
            address,
            port,
            path,
        });
    }
    Err(HttpError::InvalidRequestTarget)
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn parse_port(value: &str) -> Result<Port, HttpError> {
    value.parse::<Port>().map_err(HttpError::Address)
}

fn parse_authority(
    authority: &str,
    port_required: bool,
) -> Result<(Address, Option<Port>), HttpError> {
    if authority.is_empty()
        || authority.bytes().any(|byte| {
            byte <= 0x20 || byte == 0x7f || matches!(byte, b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return Err(HttpError::InvalidRequestTarget);
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or(HttpError::InvalidRequestTarget)?;
        let host = after_open
            .get(..close)
            .ok_or(HttpError::InvalidRequestTarget)?;
        let rest = after_open
            .get(close + 1..)
            .ok_or(HttpError::InvalidRequestTarget)?;
        let ip: Ipv6Addr = host.parse().map_err(|_| HttpError::InvalidRequestTarget)?;
        let address = Address::from(IpAddr::V6(ip));
        let port = if rest.is_empty() {
            if port_required {
                return Err(HttpError::MissingPort);
            }
            None
        } else {
            let port_text = rest
                .strip_prefix(':')
                .ok_or(HttpError::InvalidRequestTarget)?;
            if port_text.is_empty() {
                if port_required {
                    return Err(HttpError::MissingPort);
                }
                None
            } else {
                Some(parse_port(port_text)?)
            }
        };
        return Ok((address, port));
    }
    if authority.bytes().filter(|&byte| byte == b':').count() > 1 {
        return Err(HttpError::InvalidRequestTarget);
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port_text)) => {
            if host.is_empty() {
                return Err(HttpError::InvalidRequestTarget);
            }
            let port = if port_text.is_empty() {
                if port_required {
                    return Err(HttpError::MissingPort);
                }
                None
            } else {
                Some(parse_port(port_text)?)
            };
            (host, port)
        }
        None => {
            if port_required {
                return Err(HttpError::MissingPort);
            }
            (authority, None)
        }
    };
    if host.is_empty() {
        return Err(HttpError::InvalidRequestTarget);
    }
    let address = Address::parse_host(host)?;
    Ok((address, port))
}

fn format_request_target(target: &RequestTarget) -> Result<String, HttpError> {
    match target {
        RequestTarget::Origin(path) => {
            validate_path(path, true)?;
            Ok(path.clone())
        }
        RequestTarget::Connect { address, port } => format_authority(address, Some(*port)),
        RequestTarget::Absolute {
            scheme,
            address,
            port,
            path,
        } => {
            if !is_valid_scheme(scheme) {
                return Err(HttpError::InvalidRequestTarget);
            }
            validate_path(path, false)?;
            let authority = format_authority(address, *port)?;
            Ok(format!("{scheme}://{authority}{path}"))
        }
    }
}

pub(super) fn format_authority(address: &Address, port: Option<Port>) -> Result<String, HttpError> {
    let host = match address {
        Address::Ipv4(ip) => ip.to_string(),
        Address::Ipv6(ip) => format!("[{ip}]"),
        Address::Domain(domain) => {
            if domain.is_empty()
                || domain.len() > MAX_AUTHORITY_DOMAIN_LEN
                || !domain
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
            {
                return Err(HttpError::InvalidRequestTarget);
            }
            domain.clone()
        }
        Address::Unix(_) => return Err(HttpError::InvalidRequestTarget),
    };
    match port {
        Some(port) => Ok(format!("{host}:{}", port.get())),
        None => Ok(host),
    }
}

fn validate_path(path: &str, allow_asterisk: bool) -> Result<(), HttpError> {
    if path.is_empty()
        || path.contains('#')
        || path.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(HttpError::InvalidPath);
    }
    if (allow_asterisk && path == "*") || path.starts_with('/') {
        Ok(())
    } else {
        Err(HttpError::InvalidPath)
    }
}
