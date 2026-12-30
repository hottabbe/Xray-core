use std::{
    fmt, io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{
    HeaderValue, Method, Request, Response, Uri,
    header::{ACCEPT, CACHE_CONTROL, CONTENT_TYPE, HOST, PRAGMA},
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
use xrustcore_net::{Destination, SocketError, dial_tcp};

use crate::{DnsError, tls, wire::MAX_MESSAGE_SIZE};

type Body = Full<Bytes>;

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

enum Fresh {
    H2 {
        sender: http2::SendRequest<Body>,
        driver: Driver,
    },
    H1 {
        sender: http1::SendRequest<Body>,
        driver: Driver,
    },
}

enum Failure {
    Connection(String),
    Terminal(DnsError),
}

/// Reusable HTTPS/HTTP2 DNS client. HTTP/2 connections are shared; HTTP/1.1
/// connections are used for a single request when ALPN falls back to it.
pub(crate) struct DohClient {
    destination: Destination,
    url: DohUrl,
    origin_uri: Uri,
    full_uri: Uri,
    server_name: Option<ServerName<'static>>,
    tls: Option<Arc<ClientConfig>>,
    state: Mutex<Option<H2Conn>>,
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
    pub(crate) fn new(
        destination: Destination,
        url: DohUrl,
        tls: Option<Arc<ClientConfig>>,
    ) -> Result<Self, DnsError> {
        let origin_uri = url
            .path_and_query
            .parse::<Uri>()
            .map_err(|_| DnsError::InvalidNameServerUrl("invalid DoH path"))?;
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
            origin_uri,
            full_uri,
            server_name,
            tls,
            state: Mutex::new(None),
            next_id: AtomicU64::new(0),
        })
    }

    pub(crate) async fn post(&self, body: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, DnsError> {
        let body = Bytes::from(body);
        if let Some((mut sender, id)) = self.cached_h2().await {
            match self.h2_exchange(&mut sender, body.clone()).await {
                Ok(reply) => return Ok(reply),
                Err(Failure::Terminal(error)) => return Err(error),
                Err(Failure::Connection(_)) => self.invalidate_h2(id).await,
            }
        }
        let mut last = None;
        for _ in 0..2 {
            let fresh = self.connect(timeout).await?;
            match fresh {
                Fresh::H2 { mut sender, driver } => {
                    let id = self.store_h2(sender.clone(), driver).await;
                    match self.h2_exchange(&mut sender, body.clone()).await {
                        Ok(reply) => return Ok(reply),
                        Err(Failure::Terminal(error)) => return Err(error),
                        Err(Failure::Connection(message)) => {
                            self.invalidate_h2(id).await;
                            last = Some(message);
                        }
                    }
                }
                Fresh::H1 { mut sender, driver } => {
                    let result = self.h1_exchange(&mut sender, body.clone()).await;
                    drop(driver);
                    match result {
                        Ok(reply) => return Ok(reply),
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

    async fn connect(&self, timeout: Duration) -> Result<Fresh, DnsError> {
        let tcp = dial_tcp(&self.destination, timeout)
            .await
            .map_err(|error| match error {
                SocketError::TimedOut { .. } => DnsError::Timeout,
                other => DnsError::Socket(other),
            })?;
        if self.url.h2c {
            let (sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .map_err(|error| DnsError::Io(io::Error::other(error)))?;
            let driver = Driver(tokio::spawn(async move {
                let _ = connection.await;
            }));
            return Ok(Fresh::H2 { sender, driver });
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
        let alpn = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(ToOwned::to_owned);
        match alpn.as_deref() {
            Some(b"h2") => {
                let (sender, connection) =
                    http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                        .await
                        .map_err(|error| DnsError::Io(io::Error::other(error)))?;
                let driver = Driver(tokio::spawn(async move {
                    let _ = connection.await;
                }));
                Ok(Fresh::H2 { sender, driver })
            }
            Some(b"http/1.1") | None => {
                let (sender, connection) = http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|error| DnsError::Io(io::Error::other(error)))?;
                let driver = Driver(tokio::spawn(async move {
                    let _ = connection.await;
                }));
                Ok(Fresh::H1 { sender, driver })
            }
            Some(other) => Err(DnsError::Tls(format!(
                "unexpected DoH ALPN protocol {:?}",
                String::from_utf8_lossy(other)
            ))),
        }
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
        body: Bytes,
    ) -> Result<Vec<u8>, Failure> {
        let request = self.request(body, true).map_err(Failure::Terminal)?;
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
        body: Bytes,
    ) -> Result<Vec<u8>, Failure> {
        let request = self.request(body, false).map_err(Failure::Terminal)?;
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

    fn request(&self, body: Bytes, h2: bool) -> Result<Request<Body>, DnsError> {
        let length = HeaderValue::from_str(&body.len().to_string())
            .map_err(|error| DnsError::Io(io::Error::other(error)))?;
        let mut builder = Request::builder().method(Method::POST);
        builder = if h2 {
            builder.uri(self.full_uri.clone())
        } else {
            let host = HeaderValue::from_str(&self.url.authority)
                .map_err(|_| DnsError::InvalidNameServerUrl("invalid DoH authority"))?;
            builder.uri(self.origin_uri.clone()).header(HOST, host)
        };
        builder
            .header(ACCEPT, "application/dns-message")
            .header(CONTENT_TYPE, "application/dns-message")
            .header(CACHE_CONTROL, "no-cache")
            .header(PRAGMA, "no-cache")
            .header("Sec-Fetch-Mode", "cors")
            .header("Sec-Fetch-Dest", "empty")
            .header("Sec-Fetch-Site", "same-origin")
            .header(http::header::CONTENT_LENGTH, length)
            .body(Full::new(body))
            .map_err(|error| DnsError::Io(io::Error::other(error)))
    }

    async fn read_response(&self, response: Response<Incoming>) -> Result<Vec<u8>, Failure> {
        let status = response.status();
        if status != http::StatusCode::OK {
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
        Ok(bytes.to_vec())
    }
}
