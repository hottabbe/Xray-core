use std::{
    collections::HashSet,
    fmt, io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{ACCEPT, CONTENT_TYPE, HOST, LOCATION, REFERER},
};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    body::Incoming,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::{sync::Mutex, task::JoinHandle};
use tokio_rustls::TlsConnector;
use url::Url;
use xrustcore_net::Destination;
use xrustcore_util::{
    browser::{HeaderTarget, HeaderVariant, try_default_headers},
    padding::h2_base62_pad,
    random_between,
};

use crate::{
    DnsError, DnsStream, client::parse_authority, tls, upstream::Upstream, wire::MAX_MESSAGE_SIZE,
};

type Body = Full<Bytes>;
const MAX_REQUESTS: usize = 10;

/// Parsed DoH endpoint details not stored in the socket destination.
#[derive(Clone, Debug)]
pub(crate) struct DohUrl {
    pub(crate) authority: String,
    pub(crate) path_and_query: String,
    pub(crate) h2c: bool,
}

impl DohUrl {
    pub(crate) fn new(
        authority: String,
        path_and_query: String,
        h2c: bool,
    ) -> Result<Self, DnsError> {
        HeaderValue::from_str(&authority)
            .map_err(|_| DnsError::InvalidNameServerUrl("invalid DoH authority"))?;
        if !path_and_query.starts_with('/') {
            return Err(DnsError::InvalidNameServerUrl("invalid DoH path"));
        }
        // Go rewrites the URL scheme to https for both HTTPS and h2c DoH
        // transports; preserve that wire-visible :scheme even in cleartext.
        let full = format!("https://{authority}{path_and_query}");
        full.parse::<Uri>()
            .map_err(|_| DnsError::InvalidNameServerUrl("invalid DoH URL"))?;
        Ok(Self {
            authority,
            path_and_query,
            h2c,
        })
    }
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct H2Conn {
    id: u64,
    sender: http2::SendRequest<Body>,
    driver: Driver,
}

enum Connection {
    H2(http2::SendRequest<Body>, u64),
    H1(http1::SendRequest<Body>, Driver),
}

enum Failure {
    Connection(String),
    Terminal(DnsError),
}

enum Reply {
    Answer(Vec<u8>),
    Redirect(StatusCode, HeaderValue),
}

/// Reusable HTTPS/HTTP2 DNS client. HTTP/2 connections are shared and one
/// idle HTTP/1.1 connection is retained when ALPN falls back to it.
pub(crate) struct DohClient {
    destination: Destination,
    url: DohUrl,
    full_uri: Uri,
    server_name: Option<ServerName<'static>>,
    tls: Option<Arc<ClientConfig>>,
    upstream: Upstream,
    state: Mutex<Option<H2Conn>>,
    h1_idle: Mutex<Option<(http1::SendRequest<Body>, Driver)>>,
    connecting: Mutex<()>,
    next_id: AtomicU64,
}

impl fmt::Debug for DohClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DohClient")
            .field("destination", &self.destination)
            .field("path_and_query", &self.url.path_and_query)
            .field("h2c", &self.url.h2c)
            .finish()
    }
}

impl DohClient {
    pub(crate) async fn close_idle(&self) {
        self.state.lock().await.take();
        self.h1_idle.lock().await.take();
    }

    pub(crate) fn new(
        destination: Destination,
        url: DohUrl,
        tls: Option<Arc<ClientConfig>>,
        upstream: Upstream,
    ) -> Result<Self, DnsError> {
        // Match Go's net/http request target: h2c keeps the rewritten https
        // scheme in the HTTP/2 :scheme pseudo-header.
        let full_uri = format!("https://{}{}", url.authority, url.path_and_query)
            .parse::<Uri>()
            .map_err(|_| DnsError::InvalidNameServerUrl("invalid DoH URL"))?;
        let (server_name, tls) = if url.h2c {
            (None, None)
        } else {
            let server_name = tls::server_name(&destination.address)?;
            let tls = tls.ok_or_else(|| DnsError::Tls(String::from("missing DoH TLS config")))?;
            (Some(server_name), Some(tls))
        };
        Ok(Self {
            destination,
            url,
            full_uri,
            server_name,
            tls,
            upstream,
            state: Mutex::new(None),
            h1_idle: Mutex::new(None),
            connecting: Mutex::new(()),
            next_id: AtomicU64::new(0),
        })
    }

    pub(crate) async fn post(&self, body: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, DnsError> {
        let mut body = Bytes::from(body);
        let mut uri = self.full_uri.clone();
        let mut method = Method::POST;
        let mut headers = request_headers()?;
        let mut referer = None;
        let mut alternate: Option<Self> = None;
        let mut seen = HashSet::new();
        for _ in 0..MAX_REQUESTS {
            if !seen.insert((uri.clone(), method.clone())) {
                return Err(DnsError::HttpRedirect);
            }
            let client = alternate.as_ref().unwrap_or(self);
            match client
                .exchange(&uri, &method, &body, &headers, referer.as_ref(), timeout)
                .await?
            {
                Reply::Answer(reply) => return Ok(reply),
                Reply::Redirect(status, location) => {
                    let next = redirect_target(&uri, &location)?;
                    if matches!(status.as_u16(), 301..=303) {
                        method = Method::GET;
                        body = Bytes::new();
                        headers.remove(CONTENT_TYPE);
                    }
                    referer = Some(
                        HeaderValue::from_str(&uri.to_string())
                            .map_err(|error| DnsError::Io(io::Error::other(error)))?,
                    );
                    uri = next;
                    if uri.authority() == self.full_uri.authority() {
                        alternate = None;
                    } else if uri.authority() != client.full_uri.authority() {
                        alternate = Some(self.for_redirect(&uri)?);
                    }
                }
            }
        }
        Err(DnsError::HttpRedirect)
    }

    fn for_redirect(&self, uri: &Uri) -> Result<Self, DnsError> {
        let authority = uri.authority().ok_or(DnsError::HttpRedirect)?.as_str();
        let (address, port, authority) =
            parse_authority(authority, 443).map_err(|_| DnsError::HttpRedirect)?;
        let url = DohUrl::new(authority, uri.path().to_owned(), self.url.h2c)?;
        Self::new(
            Destination {
                address,
                port,
                ..self.destination.clone()
            },
            url,
            self.tls.clone(),
            self.upstream.clone(),
        )
    }

    async fn exchange(
        &self,
        uri: &Uri,
        method: &Method,
        body: &Bytes,
        headers: &HeaderMap,
        referer: Option<&HeaderValue>,
        timeout: Duration,
    ) -> Result<Reply, DnsError> {
        let mut last = None;
        for _ in 0..2 {
            match self.acquire(timeout).await? {
                Connection::H2(mut sender, id) => {
                    match self
                        .h2_exchange(
                            &mut sender,
                            self.request(uri, method, body, headers, referer, true)?,
                        )
                        .await
                    {
                        Ok(reply) => return Ok(reply),
                        Err(Failure::Terminal(error)) => return Err(error),
                        Err(Failure::Connection(message)) => {
                            self.invalidate_h2(id).await;
                            last = Some(message);
                        }
                    }
                }
                Connection::H1(mut sender, driver) => {
                    let result = self
                        .h1_exchange(
                            &mut sender,
                            self.request(uri, method, body, headers, referer, false)?,
                        )
                        .await;
                    match result {
                        Ok(reply) => {
                            if !sender.is_closed() {
                                *self.h1_idle.lock().await = Some((sender, driver));
                            }
                            return Ok(reply);
                        }
                        Err(Failure::Terminal(error)) => return Err(error),
                        Err(Failure::Connection(message)) => {
                            last = Some(message);
                        }
                    }
                }
            }
        }
        Err(DnsError::Io(io::Error::other(last.unwrap_or_else(|| {
            String::from("DNS over HTTPS connection failed")
        }))))
    }

    async fn acquire(&self, timeout: Duration) -> Result<Connection, DnsError> {
        if let Some((sender, id)) = self.cached_h2().await {
            return Ok(Connection::H2(sender, id));
        }
        // The second waiter reuses the connection established by the first
        // even when A and AAAA start concurrently on a cold pool.
        let _dial = self.connecting.lock().await;
        if let Some((sender, id)) = self.cached_h2().await {
            return Ok(Connection::H2(sender, id));
        }
        if let Some((sender, driver)) = self.h1_idle.lock().await.take()
            && !sender.is_closed()
        {
            return Ok(Connection::H1(sender, driver));
        }
        let (stream, h2) = self.connect(timeout).await?;
        if h2 {
            let (sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            let driver = Driver(tokio::spawn(async move {
                let _ = connection.await;
            }));
            let id = self.store_h2(sender.clone(), driver).await;
            Ok(Connection::H2(sender, id))
        } else {
            let (sender, connection) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            let driver = Driver(tokio::spawn(async move {
                let _ = connection.await;
            }));
            Ok(Connection::H1(sender, driver))
        }
    }

    async fn connect(&self, timeout: Duration) -> Result<(Box<dyn DnsStream>, bool), DnsError> {
        if self.url.h2c
            && let Some(dispatcher) = &self.upstream.dispatcher
        {
            let tcp = dispatcher
                .h2c(&self.upstream.tag, self.destination.clone())
                .await?;
            return Ok((tcp, true));
        }
        let tcp = self
            .upstream
            .tcp("https", &self.destination, timeout)
            .await?;
        if self.url.h2c {
            return Ok((tcp, true));
        }
        let config = self
            .tls
            .as_ref()
            .ok_or_else(|| DnsError::Tls(String::from("missing DoH TLS config")))?;
        let name = self
            .server_name
            .as_ref()
            .ok_or(DnsError::InvalidNameServer)?
            .clone();
        let tls_stream = TlsConnector::from(config.clone())
            .connect(name, tcp)
            .await
            .map_err(|error| DnsError::Tls(error.to_string()))?;
        let h2 = match tls_stream.get_ref().1.alpn_protocol() {
            Some(b"h2") => true,
            Some(b"http/1.1") | None => false,
            Some(other) => {
                return Err(DnsError::Tls(format!(
                    "unexpected DoH ALPN protocol {:?}",
                    String::from_utf8_lossy(other)
                )));
            }
        };
        Ok((Box::new(tls_stream), h2))
    }

    async fn cached_h2(&self) -> Option<(http2::SendRequest<Body>, u64)> {
        let mut state = self.state.lock().await;
        let valid = state.as_ref().is_some_and(|connection| {
            !connection.driver.0.is_finished() && !connection.sender.is_closed()
        });
        if !valid {
            state.take();
            return None;
        }
        state
            .as_ref()
            .map(|connection| (connection.sender.clone(), connection.id))
    }

    async fn store_h2(&self, sender: http2::SendRequest<Body>, driver: Driver) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let mut state = self.state.lock().await;
        *state = Some(H2Conn { id, sender, driver });
        id
    }

    async fn invalidate_h2(&self, id: u64) {
        let mut state = self.state.lock().await;
        if state.as_ref().is_some_and(|connection| connection.id == id) {
            state.take();
        }
    }

    async fn h2_exchange(
        &self,
        sender: &mut http2::SendRequest<Body>,
        request: Request<Body>,
    ) -> Result<Reply, Failure> {
        sender
            .ready()
            .await
            .map_err(|error| Failure::Connection(error.to_string()))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| Failure::Connection(error.to_string()))?;
        self.read_response(response).await
    }

    async fn h1_exchange(
        &self,
        sender: &mut http1::SendRequest<Body>,
        request: Request<Body>,
    ) -> Result<Reply, Failure> {
        sender
            .ready()
            .await
            .map_err(|error| Failure::Connection(error.to_string()))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| Failure::Connection(error.to_string()))?;
        self.read_response(response).await
    }

    fn request(
        &self,
        uri: &Uri,
        method: &Method,
        body: &Bytes,
        headers: &HeaderMap,
        referer: Option<&HeaderValue>,
        h2: bool,
    ) -> Result<Request<Body>, DnsError> {
        let mut builder = Request::builder().method(method.clone());
        builder = if h2 {
            builder.uri(uri.clone())
        } else {
            let path = uri
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str);
            builder.uri(path)
        };
        let mut request = builder
            .body(Full::new(body.clone()))
            .map_err(|error| DnsError::Io(io::Error::other(error)))?;
        let request_headers = request.headers_mut();
        *request_headers = headers.clone();
        if let Some(referer) = referer {
            request_headers.insert(REFERER, referer.clone());
        }
        if !h2 {
            let host = uri.authority().ok_or(DnsError::HttpRedirect)?;
            let host = HeaderValue::from_str(host.as_str())
                .map_err(|error| DnsError::Io(io::Error::other(error)))?;
            request_headers.insert(HOST, host);
        }
        if *method == Method::POST {
            request_headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        }
        Ok(request)
    }

    async fn read_response(&self, response: Response<Incoming>) -> Result<Reply, Failure> {
        let status = response.status();
        if matches!(status.as_u16(), 301..=303 | 307 | 308)
            && let Some(location) = response.headers().get(LOCATION).cloned()
        {
            // Read small redirect bodies so HTTP/1.1 keep-alive can reuse the
            // socket; oversized bodies are dropped rather than drained.
            let _ = Limited::new(response.into_body(), 2048).collect().await;
            return Ok(Reply::Redirect(status, location));
        }
        if status != StatusCode::OK {
            return Err(Failure::Terminal(DnsError::HttpStatus(status.as_u16())));
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim)
            .is_some_and(|value| value.eq_ignore_ascii_case("application/dns-message"));
        if !content_type {
            return Err(Failure::Terminal(DnsError::InvalidContentType));
        }
        let collected = Limited::new(response.into_body(), MAX_MESSAGE_SIZE + 1)
            .collect()
            .await
            .map_err(|error| {
                if error.downcast_ref::<LengthLimitError>().is_some() {
                    Failure::Terminal(DnsError::MessageTooLarge)
                } else {
                    Failure::Connection(error.to_string())
                }
            })?;
        let bytes = collected.to_bytes();
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(Failure::Terminal(DnsError::MessageTooLarge));
        }
        Ok(Reply::Answer(bytes.to_vec()))
    }
}

fn request_headers() -> Result<HeaderMap, DnsError> {
    let mut headers = HeaderMap::new();
    headers.append(ACCEPT, HeaderValue::from_static("application/dns-message"));
    headers.append(
        CONTENT_TYPE,
        HeaderValue::from_static("application/dns-message"),
    );
    try_default_headers(&mut DohHeaders(&mut headers), HeaderVariant::Fetch);
    let expected_len = usize::try_from(random_between(100, 1000)?)
        .map_err(|error| DnsError::Io(io::Error::other(error)))?;
    let padding = h2_base62_pad(expected_len)?;
    let padding =
        HeaderValue::from_str(&padding).map_err(|error| DnsError::Io(io::Error::other(error)))?;
    headers.insert("x-padding", padding);
    Ok(headers)
}

struct DohHeaders<'a>(&'a mut HeaderMap);

impl HeaderTarget for DohHeaders<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(|value| value.to_str().ok())
    }

    fn has_header(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    fn set_header(&mut self, name: &str, value: &str) {
        let name = HeaderName::from_bytes(name.as_bytes()).expect("static HTTP header name");
        let value = HeaderValue::from_str(value).expect("generated HTTP header value");
        self.0.insert(name, value);
    }

    fn remove_header(&mut self, name: &str) {
        let name = HeaderName::from_bytes(name.as_bytes()).expect("static HTTP header name");
        self.0.remove(name);
    }
}

fn redirect_target(current: &Uri, location: &HeaderValue) -> Result<Uri, DnsError> {
    let base = Url::parse(&current.to_string()).map_err(|_| DnsError::HttpRedirect)?;
    let location = location.to_str().map_err(|_| DnsError::HttpRedirect)?;
    let mut next = base.join(location).map_err(|_| DnsError::HttpRedirect)?;
    if next.scheme() != "https" || !next.username().is_empty() || next.password().is_some() {
        return Err(DnsError::HttpRedirect);
    }
    next.set_fragment(None);
    next.as_str().parse().map_err(|_| DnsError::HttpRedirect)
}
