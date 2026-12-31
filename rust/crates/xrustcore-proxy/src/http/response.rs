use super::headers::{Headers, encode_header, is_field_value};
use super::parse::{parse_headers, read_line};
use super::{HttpError, HttpVersion, MAX_STATUS_LINE_LEN, write_atomic};

type ParsedStatusLine = (HttpVersion, u16, String);

/// Decoded or constructed HTTP proxy response head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpResponse {
    /// HTTP version (`1.0` or `1.1`).
    pub version: HttpVersion,
    /// Three-digit status code.
    pub status: u16,
    /// Reason phrase following the status code.
    pub reason: String,
    /// Header fields in wire order.
    pub headers: Headers,
}

impl HttpResponse {
    /// Creates a response with the given status line fields and no headers.
    pub fn new(version: HttpVersion, status: u16, reason: impl Into<String>) -> Self {
        Self {
            version,
            status,
            reason: reason.into(),
            headers: Headers::new(),
        }
    }

    /// The Go-compatible CONNECT success response
    /// (`HTTP/1.1 200 Connection established`).
    pub fn connect_established() -> Self {
        Self::new(HttpVersion::Http11, 200, "Connection established")
    }

    /// `400 Bad Request` with the close headers used by Go's plain HTTP path.
    pub fn bad_request() -> Self {
        let mut response = Self::new(HttpVersion::Http11, 400, "Bad Request");
        response.headers.set("Connection", "close");
        response.headers.set("Proxy-Connection", "close");
        response.headers.set("Content-Length", "0");
        response
    }

    /// `407 Proxy Authentication Required` with the Basic challenge.
    pub fn proxy_auth_required() -> Self {
        let mut response = Self::new(HttpVersion::Http11, 407, "Proxy Authentication Required");
        response
            .headers
            .set("Proxy-Authenticate", "Basic realm=\"proxy\"");
        response
    }

    /// `405 Method Not Allowed` with an `Allow` header.
    pub fn method_not_allowed(allow: &str) -> Self {
        let mut response = Self::new(HttpVersion::Http11, 405, "Method Not Allowed");
        response.headers.set("Allow", allow);
        response.headers.set("Connection", "close");
        response.headers.set("Content-Length", "0");
        response
    }

    /// `501 Not Implemented` with `Connection: close` and zero content length.
    pub fn not_implemented() -> Self {
        let mut response = Self::new(HttpVersion::Http11, 501, "Not Implemented");
        response.headers.set("Connection", "close");
        response.headers.set("Content-Length", "0");
        response
    }

    /// `503 Service Unavailable` used when the upstream plain HTTP request fails.
    pub fn service_unavailable() -> Self {
        let mut response = Self::new(HttpVersion::Http11, 503, "Service Unavailable");
        response.headers.set("Connection", "close");
        response.headers.set("Proxy-Connection", "close");
        response.headers.set("Content-Length", "0");
        response
    }

    /// Reports whether the status code is in the 2xx range.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Decodes an HTTP/1.x response head from the start of `input`.
///
/// Returns the response and the number of consumed bytes. Bytes after the
/// header terminator may contain a response body or tunneled early data.
pub fn decode_response(input: &[u8]) -> Result<(HttpResponse, usize), HttpError> {
    decode_response_with(input, parse_status_line)
}

pub(super) fn decode_proxy_response(input: &[u8]) -> Result<HttpResponse, HttpError> {
    let (mut response, _) = decode_response_with(input, parse_proxy_status_line)?;
    if response.headers.get("Pragma") == Some("no-cache")
        && !response.headers.contains("Cache-Control")
    {
        response.headers.set("Cache-Control", "no-cache");
    }
    Ok(response)
}

fn decode_response_with(
    input: &[u8],
    parse_status: fn(&[u8]) -> Result<ParsedStatusLine, HttpError>,
) -> Result<(HttpResponse, usize), HttpError> {
    let (line, position) = read_line(input, 0, MAX_STATUS_LINE_LEN, HttpError::StatusLineTooLong)?;
    let (version, status, reason) = parse_status(line)?;
    let (headers, consumed) = parse_headers(input, position)?;
    Ok((
        HttpResponse {
            version,
            status,
            reason,
            headers,
        },
        consumed,
    ))
}

/// Encodes an HTTP response head and appends it to `output`.
///
/// Leaves `output` unchanged on error.
pub fn encode_response(response: &HttpResponse, output: &mut Vec<u8>) -> Result<(), HttpError> {
    if !(100..=599).contains(&response.status) {
        return Err(HttpError::InvalidStatusCode(response.status));
    }
    encode_proxy_response(response, output)
}

pub(super) fn encode_proxy_response(
    response: &HttpResponse,
    output: &mut Vec<u8>,
) -> Result<(), HttpError> {
    write_atomic(output, |out| {
        if response.status > 999 {
            return Err(HttpError::InvalidStatusCode(response.status));
        }
        if !is_field_value(&response.reason) {
            return Err(HttpError::InvalidReason);
        }
        out.extend_from_slice(response.version.as_str().as_bytes());
        out.push(b' ');
        let status = format!("{:03}", response.status);
        out.extend_from_slice(status.as_bytes());
        out.push(b' ');
        out.extend_from_slice(response.reason.as_bytes());
        out.extend_from_slice(b"\r\n");
        for header in response.headers.entries() {
            encode_header(header, out)?;
        }
        out.extend_from_slice(b"\r\n");
        Ok(())
    })
}

fn parse_proxy_status_line(line: &[u8]) -> Result<ParsedStatusLine, HttpError> {
    let text = std::str::from_utf8(line).map_err(|_| HttpError::InvalidStatusLine)?;
    let (version, status_text) = text.split_once(' ').ok_or(HttpError::InvalidStatusLine)?;
    let status_text = status_text.trim_start_matches(' ');
    let code = status_text
        .split(' ')
        .next()
        .filter(|code| code.len() == 3)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or(HttpError::InvalidStatusLine)?;
    // Response.Write strips the parsed number and one following space.
    // A status with no reason repeats the status code in the reason slot.
    let reason = status_text
        .strip_prefix(&format!("{code} "))
        .unwrap_or(status_text);
    if !is_field_value(reason) {
        return Err(HttpError::InvalidReason);
    }
    Ok((HttpVersion::parse(version)?, code, reason.to_owned()))
}

fn parse_status_line(line: &[u8]) -> Result<ParsedStatusLine, HttpError> {
    let text = std::str::from_utf8(line).map_err(|_| HttpError::InvalidStatusLine)?;
    let (version_text, rest) = text.split_once(' ').ok_or(HttpError::InvalidStatusLine)?;
    let version = HttpVersion::parse(version_text)?;
    let rest_bytes = rest.as_bytes();
    let code_bytes = rest_bytes.get(..3).ok_or(HttpError::InvalidStatusLine)?;
    if !code_bytes.iter().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpError::InvalidStatusLine);
    }
    let code = code_bytes
        .iter()
        .fold(0u16, |value, &digit| value * 10 + u16::from(digit - b'0'));
    if !(100..=599).contains(&code) {
        return Err(HttpError::InvalidStatusCode(code));
    }
    let reason = match rest_bytes.get(3) {
        None => String::new(),
        Some(b' ') => {
            let reason = rest.get(4..).ok_or(HttpError::InvalidStatusLine)?;
            if !is_field_value(reason) {
                return Err(HttpError::InvalidStatusLine);
            }
            reason.to_owned()
        }
        Some(_) => return Err(HttpError::InvalidStatusLine),
    };
    Ok((version, code, reason))
}
