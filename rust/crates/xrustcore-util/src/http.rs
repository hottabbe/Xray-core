//! HTTP client for the control-plane paths that use Go's net/http defaults.

mod connector;
pub mod h2;
mod proxy;
pub mod resolver;
#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    error::Error as _,
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use flate2::write::MultiGzDecoder;
use http::{Extensions, HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Incoming};
use hyper_util::{
    client::legacy::{Client, UserAgentDefaults},
    rt::{TokioExecutor, TokioTimer},
};
use percent_encoding::percent_decode_str;
use tokio::time::{Instant, timeout_at};
pub use url::Url;

use self::{connector::Connector, proxy::ProxyConfig};

/// Split Xray's `/absolute/socket:/path` and `@abstract:/path` endpoints.
pub fn split_unix_url(raw: &str) -> (String, Option<String>) {
    if !std::path::Path::new(raw).is_absolute() && !raw.starts_with('@') {
        return (raw.to_owned(), None);
    }
    if let Some((socket, path)) = raw.split_once(":/") {
        return (format!("http://localhost/{path}"), Some(socket.to_owned()));
    }
    ("http://localhost/".into(), Some(raw.to_owned()))
}

/// Parse an HTTP endpoint or redirect URL without silently discarding ASCII
/// control characters or accepting invalid percent escapes in the URL path.
pub fn parse_url(raw: &str) -> io::Result<Url> {
    validate_url_text(raw)?;
    Url::parse(&escape_path_backslashes(raw)).map_err(io::Error::other)
}

fn validate_url_text(raw: &str) -> io::Result<()> {
    if raw.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(io::Error::other(
            "net/url: invalid control character in URL",
        ));
    }
    let (main, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let path = main.split_once('?').map_or(main, |(path, _)| path);
    let authority = if let Some((scheme, rest)) = path.split_once(':')
        && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
    {
        Some(rest.strip_prefix("//").unwrap_or_default())
    } else if !path.starts_with("///") {
        path.strip_prefix("//")
    } else {
        None
    };
    if let Some(authority) = authority {
        let host = authority.split('/').next().unwrap_or_default();
        if host.is_empty() || host.contains(['\\', ' ']) {
            return Err(io::Error::other("http: no valid Host in request URL"));
        }
    }
    for escaped in [path, fragment] {
        let mut escapes = escaped.split('%');
        escapes.next();
        if escapes.any(|escape| {
            escape
                .as_bytes()
                .get(..2)
                .is_none_or(|digits| !digits.iter().all(u8::is_ascii_hexdigit))
        }) {
            return Err(io::Error::other("invalid URL escape"));
        }
    }
    Ok(())
}

fn escape_path_backslashes(raw: &str) -> Cow<'_, str> {
    let path_end = raw.find(['?', '#']).unwrap_or(raw.len());
    let (path, suffix) = raw.split_at(path_end);
    if !path.contains('\\') {
        return Cow::Borrowed(raw);
    }
    // net/url treats backslashes in a path as data. The WHATWG URL parser
    // would otherwise turn them into slashes, potentially changing authority.
    let mut escaped = path.replace('\\', "%5C");
    escaped.push_str(suffix);
    Cow::Owned(escaped)
}

/// A pooled HTTP client. The timeout covers dialing, redirects and body reads.
pub struct HttpClient {
    timeout: Duration,
    client: Client<Connector, Full<Bytes>>,
    single_use: Client<Connector, Full<Bytes>>,
    proxies: ProxyConfig,
}

impl HttpClient {
    pub fn new(timeout: Duration, unix_socket: Option<String>) -> Self {
        let proxies = if unix_socket.is_some() {
            ProxyConfig::default()
        } else {
            ProxyConfig::from_env()
        };
        Self::with_connector(timeout, Connector::new(timeout, unix_socket, proxies))
    }

    fn with_connector(timeout: Duration, connector: Connector) -> Self {
        let proxies = connector.proxies().clone();
        let mut builder = Client::builder(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout((!connector.is_unix()).then_some(Duration::from_secs(90)))
            .pool_max_idle_per_host(2)
            .http1_title_case_headers(true);
        let client = builder.build(connector.clone());
        let single_use = builder.pool_max_idle_per_host(0).build(connector);
        Self {
            timeout,
            client,
            single_use,
            proxies,
        }
    }

    /// Send a replayable request, following net/http's redirect policy.
    /// `close` is the config loader's Request.Close flag on the initial hop.
    pub async fn send(
        &self,
        url: Url,
        method: Method,
        headers: HeaderMap,
        body: Option<Bytes>,
        close: bool,
    ) -> io::Result<HttpResponse> {
        let deadline = Instant::now() + self.timeout;
        timeout_at(
            deadline,
            self.send_inner(url, method, headers, body, close, deadline),
        )
        .await
        .map_err(|_| timed_out())?
    }

    async fn send_inner(
        &self,
        mut url: Url,
        mut method: Method,
        original_headers: HeaderMap,
        mut body: Option<Bytes>,
        close: bool,
        deadline: Instant,
    ) -> io::Result<HttpResponse> {
        let initial_url = url.clone();
        let mut headers = original_headers.clone();
        let mut strip_sensitive = false;
        let mut drop_body_headers = false;
        for hop in 0..10 {
            let (response, gzip) = self
                .exchange(&url, &method, &headers, body.clone(), close && hop == 0)
                .await?;
            let gzip = gzip
                && response
                    .headers()
                    .get(header::CONTENT_ENCODING)
                    .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
            let response = HttpResponse {
                response,
                gzip,
                deadline,
            };
            let status = response.status().as_u16();
            let location = response.response.headers().get(header::LOCATION);
            if !matches!(status, 301 | 302 | 303 | 307 | 308)
                || location.is_none_or(HeaderValue::is_empty)
            {
                return Ok(response);
            }
            let next = resolve_location(&url, location.expect("checked Location"))?;
            if hop == 9 {
                return Err(io::Error::other("stopped after 10 redirects"));
            }
            if matches!(status, 301..=303) {
                if method != Method::GET && method != Method::HEAD {
                    method = Method::GET;
                }
                body = None;
                drop_body_headers = true;
            }
            headers = redirect_headers(
                &original_headers,
                &initial_url,
                &url,
                &next,
                &mut strip_sensitive,
                drop_body_headers,
            )?;
            // Go only drains small redirect bodies so the connection can be reused.
            let size = response.response.body().size_hint().exact();
            match size {
                Some(len) if !response.gzip && len <= 2048 => {
                    let _ = response.read(BodyLimit::Discard).await;
                }
                _ if response.gzip || size.is_none() => {
                    let _ = response.read(BodyLimit::Truncate(2048)).await;
                }
                _ => {}
            }
            url = next;
        }
        unreachable!("the last redirect returns an error")
    }

    async fn exchange(
        &self,
        url: &Url,
        method: &Method,
        headers: &HeaderMap,
        body: Option<Bytes>,
        close: bool,
    ) -> io::Result<(http::Response<Incoming>, bool)> {
        let idempotent = matches!(
            *method,
            Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
        ) || headers.contains_key("idempotency-key")
            || headers.contains_key("x-idempotency-key");
        let mut retry = true;
        // HTTP/2 drops the Connection header; a pool-disabled client still
        // gives Request.Close its single-use connection behavior.
        let client = if close {
            &self.single_use
        } else {
            &self.client
        };
        loop {
            let (request, gzip) =
                self.request(url, method, headers.clone(), body.clone(), close)?;
            match client.request(request).await {
                Err(error)
                    if retry
                        && (refused_h2_stream(&error)
                            || idempotent && stale_connection(&error)) =>
                {
                    retry = false;
                }
                Err(error) => return Err(http_error(error)),
                Ok(response) => {
                    if let Some(used) = response.extensions().get::<ConnectionUsed>() {
                        used.0.store(true, Ordering::Relaxed);
                    }
                    let mut encodings =
                        response.headers().get_all(header::TRANSFER_ENCODING).iter();
                    if let Some(encoding) = encodings.next()
                        && (!encoding.as_bytes().eq_ignore_ascii_case(b"chunked")
                            || encodings.next().is_some())
                    {
                        return Err(io::Error::other(format!(
                            "unsupported transfer encoding: {encoding:?}"
                        )));
                    }
                    return Ok((response, gzip));
                }
            }
        }
    }

    fn request(
        &self,
        url: &Url,
        method: &Method,
        mut headers: HeaderMap,
        body: Option<Bytes>,
        close: bool,
    ) -> io::Result<(Request<Full<Bytes>>, bool)> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(io::Error::other(format!(
                "unsupported protocol scheme {:?}",
                url.scheme()
            )));
        }
        let mut target = without_credentials(url);
        target.set_fragment(None);
        let uri: Uri = target.as_str().parse().map_err(http_error)?;
        // net/http writes these fields from the URL and body, not the Header map.
        for name in [
            header::HOST,
            header::CONTENT_LENGTH,
            header::TRANSFER_ENCODING,
            header::TRAILER,
        ] {
            headers.remove(name);
        }
        if let Some(proxy) = self.proxies.select(&uri)?
            && url.scheme() == "http"
            && matches!(proxy.scheme(), "http" | "https")
            && let Some(auth) = basic_auth(proxy)
        {
            headers.insert(header::PROXY_AUTHORIZATION, auth);
        }
        let default_user_agent = !headers.contains_key(header::USER_AGENT);
        if headers
            .get(header::USER_AGENT)
            .is_some_and(HeaderValue::is_empty)
        {
            headers.remove(header::USER_AGENT);
        }
        let gzip = method != Method::HEAD
            && !headers.contains_key(header::RANGE)
            && headers
                .get(header::ACCEPT_ENCODING)
                .is_none_or(HeaderValue::is_empty);
        if gzip {
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        }
        if headers
            .get(header::AUTHORIZATION)
            .is_none_or(HeaderValue::is_empty)
            && let Some(auth) = basic_auth(url)
        {
            headers.insert(header::AUTHORIZATION, auth);
        }
        if close {
            headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        let mut request = Request::new(Full::new(body.unwrap_or_default()));
        *request.uri_mut() = uri;
        *request.method_mut() = method.clone();
        *request.headers_mut() = headers;
        if default_user_agent {
            request.extensions_mut().insert(UserAgentDefaults {
                http1: HeaderValue::from_static("Go-http-client/1.1"),
                http2: HeaderValue::from_static("Go-http-client/2.0"),
            });
        }
        Ok((request, gzip))
    }
}

/// Response body policies used by the config loader, Yggdrasil and webhooks.
pub enum BodyLimit {
    Reject(usize),
    Truncate(usize),
    Discard,
}

pub struct HttpResponse {
    response: http::Response<Incoming>,
    gzip: bool,
    deadline: Instant,
}

impl HttpResponse {
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    pub fn reason(&self) -> Option<&str> {
        if let Some(reason) = self.response.extensions().get::<hyper::ext::ReasonPhrase>() {
            return std::str::from_utf8(reason.as_bytes()).ok();
        }
        self.status().canonical_reason()
    }

    pub async fn read(self, policy: BodyLimit) -> io::Result<Vec<u8>> {
        timeout_at(self.deadline, self.read_inner(policy))
            .await
            .map_err(|_| timed_out())?
    }

    async fn read_inner(self, policy: BodyLimit) -> io::Result<Vec<u8>> {
        if matches!(policy, BodyLimit::Truncate(0)) {
            return Ok(Vec::new());
        }
        let mut body = self.response.into_body();
        if let BodyLimit::Reject(limit) = policy
            && body
                .size_hint()
                .exact()
                .is_some_and(|len| len > limit as u64)
        {
            return Err(oversized(limit));
        }
        let buffer = BodyBuffer {
            bytes: Vec::new(),
            policy,
        };
        let mut sink = if self.gzip {
            BodySink::Gzip(MultiGzDecoder::new(buffer))
        } else {
            BodySink::Plain(buffer)
        };
        let mut wire_bytes = 0usize;
        while let Some(frame) = body.frame().await {
            let Ok(data) = frame.map_err(body_error)?.into_data() else {
                continue;
            };
            wire_bytes = wire_bytes.saturating_add(data.len());
            if let BodyLimit::Reject(limit) = sink.buffer().policy
                && wire_bytes > limit
            {
                return Err(oversized(limit));
            }
            let result = match &mut sink {
                BodySink::Plain(buffer) => buffer.write_all(&data),
                BodySink::Gzip(decoder) => decoder.write_all(&data),
            };
            if let BodyLimit::Truncate(limit) = sink.buffer().policy
                && sink.buffer().bytes.len() == limit
            {
                return Ok(sink.into_partial());
            }
            result?;
        }
        match sink {
            BodySink::Plain(buffer) => Ok(buffer.bytes),
            BodySink::Gzip(_) if wire_bytes == 0 => Ok(Vec::new()),
            BodySink::Gzip(decoder) => Ok(decoder.finish()?.bytes),
        }
    }
}

enum BodySink {
    Plain(BodyBuffer),
    Gzip(MultiGzDecoder<BodyBuffer>),
}

impl BodySink {
    fn buffer(&self) -> &BodyBuffer {
        match self {
            Self::Plain(buffer) => buffer,
            Self::Gzip(decoder) => decoder.get_ref(),
        }
    }

    fn into_partial(self) -> Vec<u8> {
        match self {
            Self::Plain(buffer) => buffer.bytes,
            Self::Gzip(mut decoder) => {
                let buffer = decoder.get_mut();
                buffer.policy = BodyLimit::Discard;
                std::mem::take(&mut buffer.bytes)
            }
        }
    }
}

struct BodyBuffer {
    bytes: Vec<u8>,
    policy: BodyLimit,
}

#[derive(Clone, Default)]
struct ConnectionUsed(Arc<AtomicBool>);

fn refused_h2_stream(error: &hyper_util::client::legacy::Error) -> bool {
    let mut cause = error.source();
    while let Some(error) = cause {
        if let Some(error) = error.downcast_ref::<::h2::Error>() {
            return error.is_remote()
                && error.is_reset()
                && error.reason() == Some(::h2::Reason::REFUSED_STREAM);
        }
        cause = error.source();
    }
    false
}

fn stale_connection(error: &hyper_util::client::legacy::Error) -> bool {
    let Some(connection) = error.connect_info() else {
        return false;
    };
    let mut extensions = Extensions::new();
    connection.get_extras(&mut extensions);
    if !extensions
        .get::<ConnectionUsed>()
        .is_some_and(|used| used.0.load(Ordering::Relaxed))
    {
        return false;
    }
    error
        .source()
        .and_then(|error| error.downcast_ref::<hyper::Error>())
        .is_some_and(|error| {
            error.is_incomplete_message()
                || error
                    .source()
                    .and_then(|source| source.downcast_ref::<io::Error>())
                    .is_some_and(|error| {
                        matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::UnexpectedEof
                        )
                    })
        })
}

impl Write for BodyBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let limit = match self.policy {
            BodyLimit::Discard => return Ok(data.len()),
            BodyLimit::Truncate(limit) | BodyLimit::Reject(limit) => limit,
        };
        let count = data.len().min(limit.saturating_sub(self.bytes.len()));
        self.bytes.extend_from_slice(&data[..count]);
        if count != data.len() && matches!(self.policy, BodyLimit::Reject(_)) {
            return Err(oversized(limit));
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn without_credentials(url: &Url) -> Url {
    let mut clean = url.clone();
    let _ = clean.set_password(None);
    let _ = clean.set_username("");
    clean
}

pub fn basic_auth(url: &Url) -> Option<HeaderValue> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let mut credentials: Vec<u8> = percent_decode_str(url.username()).collect();
    credentials.push(b':');
    credentials.extend(percent_decode_str(url.password().unwrap_or_default()));
    let value = format!("Basic {}", crate::base64::STANDARD.encode(&credentials));
    let mut value = HeaderValue::from_str(&value).expect("base64 is a valid header value");
    value.set_sensitive(true);
    Some(value)
}

fn same_domain_or_subdomain(initial: &Url, next: &Url) -> bool {
    let initial_host = initial.host_str().unwrap_or_default();
    let next_host = next.host_str().unwrap_or_default();
    initial_host == next_host
        || matches!(initial.host(), Some(url::Host::Domain(_)))
            && next_host
                .strip_suffix(initial_host)
                .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Resolves a redirect without silently accepting malformed URL escapes.
pub fn resolve_location(url: &Url, location: &HeaderValue) -> io::Result<Url> {
    let location = location.to_str().map_err(http_error)?;
    validate_url_text(location)
        .and_then(|()| {
            url.join(&escape_path_backslashes(location))
                .map_err(http_error)
        })
        .map_err(|error| {
            io::Error::other(format!(
                "failed to parse Location header {location:?}: {error}"
            ))
        })
}

/// Go follows redirects using the initial headers, with sticky removal of
/// sensitive headers after leaving the initial domain and its subdomains.
pub fn redirect_headers(
    original: &HeaderMap,
    initial: &Url,
    previous: &Url,
    next: &Url,
    strip_sensitive: &mut bool,
    drop_body_headers: bool,
) -> io::Result<HeaderMap> {
    *strip_sensitive |= !same_domain_or_subdomain(initial, next);
    let mut headers = original.clone();
    if *strip_sensitive {
        for name in [
            "authorization",
            "www-authenticate",
            "cookie",
            "cookie2",
            "proxy-authorization",
            "proxy-authenticate",
        ] {
            headers.remove(name);
        }
    }
    if drop_body_headers {
        for name in [
            "content-encoding",
            "content-language",
            "content-location",
            "content-type",
        ] {
            headers.remove(name);
        }
    }
    if !(previous.scheme() == "https" && next.scheme() == "http")
        && headers
            .get(header::REFERER)
            .is_none_or(HeaderValue::is_empty)
    {
        let referer = without_credentials(previous);
        headers.insert(
            header::REFERER,
            HeaderValue::from_str(referer.as_str()).map_err(http_error)?,
        );
    }
    Ok(headers)
}

fn http_error(error: impl std::error::Error) -> io::Error {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    io::Error::other(message)
}

fn body_error(error: hyper::Error) -> io::Error {
    if error.is_incomplete_message()
        || error
            .source()
            .and_then(|cause| cause.downcast_ref::<io::Error>())
            .is_some_and(|cause| cause.kind() == io::ErrorKind::UnexpectedEof)
    {
        return io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF");
    }
    http_error(error)
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "request timed out")
}

fn oversized(limit: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        format!("input exceeds {limit} bytes"),
    )
}
