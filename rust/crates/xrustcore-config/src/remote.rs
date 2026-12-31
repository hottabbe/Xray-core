//! Remote HTTP(S) and Unix-socket configuration sources.
//!
//! Mirrors Go `main/confloader` (`FetchHTTPContent`, `SplitHTTPUnixURL`,
//! `ResolveSocketPath`) while keeping the synchronous loader API: requests are
//! bounded by `CONFIG_LIMIT` and the Go client's 30-second overall timeout.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};

use flate2::read::MultiGzDecoder;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::ServerName,
    version::{TLS12, TLS13},
};
use url::{Host, Url};
use xrustcore_util::{
    base64,
    input::{CONFIG_LIMIT, read_limited},
};

use crate::error::ConfigError;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUESTS: usize = 10;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 256;
const MAX_CHUNK_LINE: usize = 8192;

/// Returns the canonical target for a remote source, if `source` is remote.
///
/// `http+unix://` is the deprecated spelling accepted by Go `ConfigLoader`; it
/// is rewritten by [`http_unix_to_canonical`] before being handed to
/// [`fetch`]. All other remote forms are passed through unchanged.
pub(crate) fn remote_target(source: &str) -> Option<String> {
    if source.starts_with("http+unix://") {
        Some(http_unix_to_canonical(source))
    } else if is_remote_source(source) {
        Some(source.to_string())
    } else {
        None
    }
}

/// Reports whether `source` should be fetched over HTTP instead of opened as
/// a local file, matching Go `isRemoteSource`.
fn is_remote_source(source: &str) -> bool {
    if source.is_empty() {
        return false;
    }
    if source.starts_with("http://") || source.starts_with("https://") {
        return true;
    }
    if source.starts_with('@') {
        return true;
    }
    if !source.starts_with('/') {
        return false;
    }
    if source.contains(":/") {
        return true;
    }
    is_socket_path(source)
}

#[cfg(unix)]
fn is_socket_path(path: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;

    fs::metadata(path)
        .map(|metadata| metadata.file_type().is_socket())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_socket_path(_path: &str) -> bool {
    false
}

/// Converts deprecated `http+unix:///path/to/socket.sock/api` URLs into the
/// canonical `/path/to/socket.sock:/api` form used by Go `httpUnixToCanonical`.
fn http_unix_to_canonical(target: &str) -> String {
    let raw = target.strip_prefix("http+unix://").unwrap_or(target);
    if let Some(index) = raw.find(".sock/") {
        let mut canonical = String::with_capacity(raw.len() + 1);
        canonical.push_str(&raw[..index + 5]);
        canonical.push(':');
        canonical.push_str(&raw[index + 5..]);
        canonical
    } else {
        raw.to_string()
    }
}

/// Splits a target into an HTTP URL and an optional Unix socket path, matching
/// Go `utils.SplitHTTPUnixURL`.
fn split_http_unix_url(raw: &str) -> (String, Option<String>) {
    if raw.is_empty() || (!raw.starts_with('/') && !raw.starts_with('@')) {
        return (raw.to_string(), None);
    }
    if let Some(index) = raw.find(":/") {
        let mut url = String::from("http://localhost");
        url.push_str(&raw[index + 1..]);
        return (url, Some(raw[..index].to_string()));
    }
    (String::from("http://localhost/"), Some(raw.to_string()))
}

/// Fetches a remote source (already canonicalized) and decodes nothing.
///
/// `origin` is the original source spelling reported in errors; `target` is
/// the canonical target passed to the HTTP fetcher.
pub(crate) fn fetch(origin: &str, target: &str) -> Result<Vec<u8>, ConfigError> {
    fetch_inner(target).map_err(|message| ConfigError::Remote {
        origin: origin.to_string(),
        message,
    })
}

fn fetch_inner(target: &str) -> Result<Vec<u8>, String> {
    let (http_url, socket_path) = split_http_unix_url(target);
    let mut url = match Url::parse(&http_url) {
        Ok(url) => url,
        Err(url::ParseError::RelativeUrlWithoutBase) => {
            return Err(format!(
                "failed to dial to {target} > Get \"{target}\": unsupported protocol scheme \"\""
            ));
        }
        Err(error) => return Err(format!("invalid URL: {target} > {error}")),
    };
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut requests = 0usize;

    loop {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!(
                "failed to dial to {target} > Get \"{}\": unsupported protocol scheme \"{}\"",
                redacted_url(&url),
                url.scheme()
            ));
        }
        requests += 1;
        let response = send_request(&url, socket_path.as_deref(), deadline).map_err(|error| {
            format!(
                "failed to dial to {target} > Get \"{}\": {error}",
                redacted_url(&url)
            )
        })?;

        if matches!(response.status, 301 | 302 | 303 | 307 | 308)
            && let Some(location) = response
                .location
                .as_deref()
                .filter(|value| !value.is_empty())
        {
            let next = url.join(location).map_err(|error| {
                format!(
                    "failed to dial to {target} > failed to parse Location header {location:?}: {error}"
                )
            })?;
            if requests >= MAX_REQUESTS {
                return Err(format!(
                    "failed to dial to {target} > stopped after 10 redirects"
                ));
            }
            url = next;
            continue;
        }

        if response.status != 200 {
            return Err(format!("unexpected HTTP status code: {}", response.status));
        }
        return read_body(response)
            .map_err(|error| format!("failed to read HTTP response > {error}"));
    }
}

fn redacted_url(url: &Url) -> String {
    let mut clean = url.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.to_string()
}

struct Response {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
    gzip: bool,
    body: Box<dyn Read>,
}

struct ParsedHead {
    status: u16,
    minor_version: u8,
    location: Option<String>,
    content_lengths: Vec<String>,
    transfer_encodings: Vec<String>,
    content_encoding: Option<String>,
}

enum ParseStep {
    Complete { consumed: usize, head: ParsedHead },
    Partial,
}

fn send_request(url: &Url, socket_path: Option<&str>, deadline: Instant) -> io::Result<Response> {
    let mut stream = connect_stream(url, socket_path, deadline)?;
    let request = build_request(url)?;
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    read_response_head(BufReader::new(stream))
}

fn build_request(url: &Url) -> io::Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| protocol_error("http: no Host in request URL"))?;
    let mut host_header = host.to_string();
    if let Some(port) = url.port() {
        host_header.push(':');
        host_header.push_str(&port.to_string());
    }

    let mut target = url.path().to_string();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }

    let mut request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\nConnection: close\r\n"
    );
    if !url.username().is_empty() || url.password().is_some() {
        let username = percent_encoding::percent_decode_str(url.username()).decode_utf8_lossy();
        let password = url
            .password()
            .map(|value| percent_encoding::percent_decode_str(value).decode_utf8_lossy())
            .unwrap_or_default();
        let credentials = format!("{username}:{password}");
        request.push_str("Authorization: Basic ");
        request.push_str(&base64::STANDARD.encode(credentials.as_bytes()));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    Ok(request)
}

fn read_response_head(mut reader: BufReader<Stream>) -> io::Result<Response> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let step = {
            let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut response = httparse::Response::new(&mut headers);
            match response.parse(&buffer) {
                Ok(httparse::Status::Complete(consumed)) => {
                    let head = extract_head(&response)?;
                    ParseStep::Complete { consumed, head }
                }
                Ok(httparse::Status::Partial) => ParseStep::Partial,
                Err(error) => {
                    return Err(protocol_error(format!(
                        "malformed HTTP response from server: {error}"
                    )));
                }
            }
        };

        match step {
            ParseStep::Partial => {
                if buffer.len() >= MAX_HEADER_BYTES {
                    return Err(protocol_error("response header too large"));
                }
                let read = reader.read(&mut chunk)?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading response headers",
                    ));
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            ParseStep::Complete { consumed, head } => {
                if (100..200).contains(&head.status) && head.status != 101 {
                    buffer.drain(..consumed);
                    continue;
                }
                let chunked = if head.minor_version >= 1 {
                    parse_transfer_encoding(&head.transfer_encodings)?
                } else {
                    false
                };
                let content_length = if chunked {
                    None
                } else {
                    parse_content_length(&head.content_lengths)?
                };
                let gzip = head
                    .content_encoding
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case("gzip"));
                let remainder = buffer.split_off(consumed);
                let body: Box<dyn Read> = Box::new(io::Cursor::new(remainder).chain(reader));
                return Ok(Response {
                    status: head.status,
                    location: head.location,
                    content_length,
                    chunked,
                    gzip,
                    body,
                });
            }
        }
    }
}

fn extract_head(response: &httparse::Response<'_, '_>) -> io::Result<ParsedHead> {
    let status = response
        .code
        .ok_or_else(|| protocol_error("missing HTTP status code"))?;
    let mut location = None;
    let mut content_lengths = Vec::new();
    let mut transfer_encodings = Vec::new();
    let mut content_encoding = None;
    for header in response.headers.iter() {
        if header.name.eq_ignore_ascii_case("location") && location.is_none() {
            let value = std::str::from_utf8(header.value)
                .map_err(|_| protocol_error("invalid Location header"))?;
            location = Some(value.trim().to_string());
        } else if header.name.eq_ignore_ascii_case("content-length") {
            let value = std::str::from_utf8(header.value)
                .map_err(|_| protocol_error("invalid Content-Length header"))?;
            content_lengths.push(value.trim().to_string());
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            let value = std::str::from_utf8(header.value)
                .map_err(|_| protocol_error("invalid Transfer-Encoding header"))?;
            transfer_encodings.push(value.trim().to_string());
        } else if header.name.eq_ignore_ascii_case("content-encoding") && content_encoding.is_none()
        {
            content_encoding = Some(String::from_utf8_lossy(header.value).trim().to_string());
        }
    }
    Ok(ParsedHead {
        status,
        minor_version: response.version.unwrap_or(1),
        location,
        content_lengths,
        transfer_encodings,
        content_encoding,
    })
}

fn parse_transfer_encoding(values: &[String]) -> io::Result<bool> {
    if values.is_empty() {
        return Ok(false);
    }
    if values.len() != 1 {
        return Err(protocol_error(format!(
            "too many transfer encodings: {values:?}"
        )));
    }
    if !values[0].eq_ignore_ascii_case("chunked") {
        return Err(protocol_error(format!(
            "unsupported transfer encoding: {:?}",
            values[0]
        )));
    }
    Ok(true)
}

fn parse_content_length(values: &[String]) -> io::Result<Option<u64>> {
    if values.is_empty() {
        return Ok(None);
    }
    let first = values[0].trim();
    if values.iter().skip(1).any(|value| value.trim() != first) {
        return Err(protocol_error(format!(
            "http: message cannot contain multiple Content-Length headers; got {values:?}"
        )));
    }
    if first.is_empty() {
        return Err(protocol_error("invalid empty Content-Length"));
    }
    if !first.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(protocol_error(format!("bad Content-Length {first:?}")));
    }
    let length = first
        .parse::<u64>()
        .map_err(|_| protocol_error(format!("bad Content-Length {first:?}")))?;
    if length > i64::MAX as u64 {
        return Err(protocol_error(format!("bad Content-Length {first:?}")));
    }
    Ok(Some(length))
}

fn read_body(response: Response) -> io::Result<Vec<u8>> {
    let Response {
        content_length,
        chunked,
        gzip,
        mut body,
        ..
    } = response;
    let raw = if chunked {
        read_chunked(&mut *body)?
    } else if let Some(length) = content_length {
        if length > CONFIG_LIMIT as u64 {
            return Err(oversized());
        }
        let mut bytes = vec![0u8; length as usize];
        read_exact_or_eof(&mut *body, &mut bytes)?;
        bytes
    } else {
        read_limited(&mut *body, CONFIG_LIMIT)?
    };
    if gzip {
        let decoder = MultiGzDecoder::new(io::Cursor::new(raw));
        let mut decoded = Vec::new();
        decoder
            .take(CONFIG_LIMIT as u64 + 1)
            .read_to_end(&mut decoded)?;
        if decoded.len() > CONFIG_LIMIT {
            return Err(oversized());
        }
        Ok(decoded)
    } else {
        Ok(raw)
    }
}

fn read_chunked(reader: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::new(reader);
    let mut body = Vec::new();
    loop {
        let line = read_line_limited(&mut reader)?;
        let size_text = line.split(|&byte| byte == b';').next().unwrap_or(&line);
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| protocol_error("invalid chunk size"))?
            .trim();
        if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(protocol_error("invalid chunk size"));
        }
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| protocol_error("invalid chunk size"))?;
        if size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = read_line_limited(&mut reader)?;
                if trailer.is_empty() {
                    return Ok(body);
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(protocol_error("response trailers too large"));
                }
            }
        }
        if size > CONFIG_LIMIT.saturating_sub(body.len()) {
            return Err(oversized());
        }
        let start = body.len();
        body.resize(start + size, 0);
        read_exact_or_eof(&mut reader, &mut body[start..])?;
        let mut crlf = [0u8; 2];
        read_exact_or_eof(&mut reader, &mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(protocol_error("malformed chunked body"));
        }
    }
}

fn read_line_limited(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Err(unexpected_eof());
        }
        if let Some(position) = available.iter().position(|&byte| byte == b'\n') {
            if line.len() + position + 1 > MAX_CHUNK_LINE {
                return Err(protocol_error("chunk line too long"));
            }
            line.extend_from_slice(&available[..=position]);
            reader.consume(position + 1);
            break;
        }
        let length = available.len();
        if line.len() + length > MAX_CHUNK_LINE {
            return Err(protocol_error("chunk line too long"));
        }
        line.extend_from_slice(available);
        reader.consume(length);
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

fn read_exact_or_eof(reader: &mut dyn Read, buffer: &mut [u8]) -> io::Result<()> {
    match reader.read_exact(buffer) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Err(unexpected_eof()),
        Err(error) => Err(error),
    }
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")
}

fn oversized() -> io::Error {
    io::Error::other(format!("input exceeds {CONFIG_LIMIT} bytes"))
}

fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

trait SetSocketTimeouts {
    fn set_socket_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_socket_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl SetSocketTimeouts for TcpStream {
    fn set_socket_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)
    }

    fn set_socket_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(timeout)
    }
}

#[cfg(unix)]
impl SetSocketTimeouts for std::os::unix::net::UnixStream {
    fn set_socket_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)
    }

    fn set_socket_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(timeout)
    }
}

struct DeadlineIo<S> {
    inner: S,
    deadline: Instant,
}

impl<S: SetSocketTimeouts> DeadlineIo<S> {
    fn new(inner: S, deadline: Instant) -> Self {
        Self { inner, deadline }
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "request timed out"))
    }

    fn prepare_read(&self) -> io::Result<()> {
        self.inner.set_socket_read_timeout(Some(self.remaining()?))
    }

    fn prepare_write(&self) -> io::Result<()> {
        self.inner.set_socket_write_timeout(Some(self.remaining()?))
    }
}

impl<S: SetSocketTimeouts + Read> Read for DeadlineIo<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.prepare_read()?;
        match self.inner.read(buf) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Err(io::Error::new(io::ErrorKind::TimedOut, "request timed out"))
            }
            result => result,
        }
    }
}

impl<S: SetSocketTimeouts + Write> Write for DeadlineIo<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.prepare_write()?;
        match self.inner.write(buf) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Err(io::Error::new(io::ErrorKind::TimedOut, "request timed out"))
            }
            result => result,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.prepare_write()?;
        self.inner.flush()
    }
}

enum Stream {
    Tcp(DeadlineIo<TcpStream>),
    #[cfg(unix)]
    Unix(DeadlineIo<std::os::unix::net::UnixStream>),
    Tls(Box<StreamOwned<ClientConnection, DeadlineIo<TcpStream>>>),
    #[cfg(unix)]
    UnixTls(Box<StreamOwned<ClientConnection, DeadlineIo<std::os::unix::net::UnixStream>>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
            #[cfg(unix)]
            Self::UnixTls(stream) => stream.flush(),
        }
    }
}

fn connect_stream(url: &Url, socket_path: Option<&str>, deadline: Instant) -> io::Result<Stream> {
    if let Some(path) = socket_path {
        #[cfg(unix)]
        {
            let raw = connect_unix(path)?;
            let io = DeadlineIo::new(raw, deadline);
            if url.scheme() == "https" {
                let tls = tls_connect(io, url)?;
                return Ok(Stream::UnixTls(Box::new(tls)));
            }
            return Ok(Stream::Unix(io));
        }
        #[cfg(not(unix))]
        {
            let _ = deadline;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("Unix socket config sources are not supported on this platform: {path}"),
            ));
        }
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| protocol_error("missing port in request URL"))?;
    let addresses: Vec<SocketAddr> = match url.host() {
        Some(Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(Host::Domain(domain)) => (domain, port).to_socket_addrs()?.collect(),
        None => return Err(protocol_error("http: no Host in request URL")),
    };
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no addresses found for host",
        ));
    }

    let mut last_error = None;
    let mut connected = None;
    for address in addresses {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "request timed out"))?;
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(error) => {
                last_error = Some(io::Error::new(
                    error.kind(),
                    format!("dial tcp {address}: {error}"),
                ));
            }
        }
    }
    let stream = connected.ok_or_else(|| {
        last_error
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "failed to connect"))
    })?;
    let io = DeadlineIo::new(stream, deadline);
    if url.scheme() == "https" {
        Ok(Stream::Tls(Box::new(tls_connect(io, url)?)))
    } else {
        Ok(Stream::Tcp(io))
    }
}

fn tls_connect<S: Read + Write + SetSocketTimeouts>(
    io: DeadlineIo<S>,
    url: &Url,
) -> io::Result<StreamOwned<ClientConnection, DeadlineIo<S>>> {
    let server_name = match url.host() {
        Some(Host::Ipv4(ip)) => ServerName::from(ip),
        Some(Host::Ipv6(ip)) => ServerName::from(ip),
        Some(Host::Domain(domain)) => ServerName::try_from(domain.to_owned()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid server name: {error}"),
            )
        })?,
        None => {
            return Err(protocol_error("http: no Host in request URL"));
        }
    };
    let config = tls_client_config()?;
    let connection = ClientConnection::new(config, server_name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(StreamOwned::new(connection, io))
}

fn tls_client_config() -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    #[allow(
        deprecated,
        reason = "uses the workspace ring provider; post-quantum profiles are out of scope"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&rustls::SupportedProtocolVersion] = &[&TLS13, &TLS12];
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(unix)]
fn connect_unix(socket_path: &str) -> io::Result<std::os::unix::net::UnixStream> {
    use std::os::unix::net::UnixStream;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(rest) = socket_path.strip_prefix('@') {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;

        let name = if let Some(padded) = rest.strip_prefix('@') {
            let mut bytes = padded.as_bytes().to_vec();
            if bytes.len() > 107 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "abstract socket name too long",
                ));
            }
            bytes.resize(107, 0);
            bytes
        } else {
            rest.as_bytes().to_vec()
        };
        let address = std::os::unix::net::SocketAddr::from_abstract_name(&name)?;
        return UnixStream::connect_addr(&address);
    }

    if socket_path.is_empty() || socket_path.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix socket path",
        ));
    }
    UnixStream::connect(socket_path)
}
