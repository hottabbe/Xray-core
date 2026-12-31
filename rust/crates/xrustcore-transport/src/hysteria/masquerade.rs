//! HTTP/3 fallback for requests that did not authenticate. File lookups use
//! the same directory capability as Chimera; the reverse proxy always dials
//! the configured origin, never an address from the incoming request.

use std::{
    borrow::Cow,
    fs::File,
    future::{Future, poll_fn},
    io::{self, Read},
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use bytes::{Buf, Bytes};
use futures_util::stream;
use h3::error::Code;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use http_body_util::{BodyExt, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    body::{Frame, Incoming},
    rt::{Read as HyperRead, ReadBufCursor, Write as HyperWrite},
};
use hyper_util::{
    client::legacy::{
        Client as HttpClient,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use tower::Service;
use xrustcore_net::{Address, Destination, Network, Port, dial_tcp};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{hysteria::Config, tls},
};
use xrustcore_session::CancellationToken;

use super::{AUTH, AUTH_OK, H3_CONNECTION_FIELDS, server::RequestStream};
use crate::{
    BoxStream, DialContext, HysteriaMasqueradeErrorHandler, MemoryStreamConfig, SecurityType,
    TransportError,
    chimera::site,
    quic::http3,
    tls::{Client, PeerVerification},
};

const LIMIT: usize = 4 << 20;
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) enum Masquerade {
    NotFound,
    Fixed(Response<Bytes>),
    Files {
        dir: String,
        root: Option<Arc<File>>,
    },
    Proxy(Proxy),
}

fn hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

fn fixed(status: StatusCode, data: impl Into<Bytes>) -> Response<Bytes> {
    let mut response = Response::new(data.into());
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn not_found() -> Response<Bytes> {
    let mut response = fixed(StatusCode::NOT_FOUND, "404 page not found\n");
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

impl Masquerade {
    pub(super) fn parse(c: Config) -> Result<Self, TransportError> {
        use TransportError::{InvalidConfig, UnsupportedSetting};
        match c.masq_type.to_ascii_lowercase().as_str() {
            "" | "404" => Ok(Self::NotFound),
            "string" => {
                let code = match c.masq_string_status_code {
                    0 => 200,
                    // A client treats 233 as a completed Hysteria handshake.
                    n @ 100..=999 if n != AUTH_OK as i32 => n as u16,
                    _ => return Err(InvalidConfig("invalid Hysteria masquerade status")),
                };
                let status =
                    StatusCode::from_u16(code).map_err(|_| InvalidConfig("invalid HTTP status"))?;
                let mut response = fixed(status, c.masq_string);
                // Go canonicalizes names on Set; case aliases can only produce
                // one field. Use a stable winner instead of Go's map order.
                let mut headers: Vec<_> = c.masq_string_headers.into_iter().collect();
                headers.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                for (name, value) in headers {
                    let name = HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| InvalidConfig("invalid masquerade header name"))?;
                    let value = HeaderValue::from_str(&value)
                        .map_err(|_| InvalidConfig("invalid masquerade header value"))?;
                    response
                        .headers_mut()
                        .try_insert(name, value)
                        .map_err(|_| InvalidConfig("too many masquerade headers"))?;
                }
                // Go's writer serializes even connection-specific fields. They
                // are malformed in HTTP/3 (RFC 9114 §4.2), so omit them here.
                for name in H3_CONNECTION_FIELDS.into_iter().chain([header::TE]) {
                    response.headers_mut().remove(name);
                }
                Ok(Self::Fixed(response))
            }
            "file" if !cfg!(unix) => Err(UnsupportedSetting(
                "Hysteria file masquerade requires directory capabilities",
            )),
            "file" => Ok(Self::Files {
                dir: if c.masq_file.is_empty() {
                    ".".into()
                } else {
                    c.masq_file
                },
                root: None,
            }),
            "proxy" => Ok(Self::Proxy(Proxy::parse(c)?)),
            _ => Err(InvalidConfig("unknown Hysteria masquerade type")),
        }
    }

    pub(super) async fn prepare(
        &mut self,
        on_error: Option<HysteriaMasqueradeErrorHandler>,
    ) -> Result<(), TransportError> {
        if let Self::Proxy(proxy) = self {
            proxy.on_error = on_error;
        }
        #[cfg(unix)]
        if let Self::Files { dir, root } = self {
            let path = std::mem::take(dir);
            *root = Some(
                tokio::task::spawn_blocking(move || site::directory(path))
                    .await?
                    .ok_or(TransportError::InvalidConfig(
                        "invalid Hysteria masquerade directory",
                    ))?,
            );
        }
        Ok(())
    }

    pub(super) async fn serve(
        &self,
        req: Request<()>,
        mut stream: RequestStream,
        peer: IpAddr,
    ) -> Result<(), TransportError> {
        let head = req.method() == Method::HEAD;
        let mut response = match self {
            Self::Fixed(response) => response.clone(),
            Self::Files {
                root: Some(root), ..
            } => {
                let root = root.clone();
                let path = site::path(req.uri().path());
                tokio::task::spawn_blocking(move || file(root, path?))
                    .await?
                    .unwrap_or_else(not_found)
            }
            Self::Proxy(proxy) => return proxy.serve(req, stream, peer).await,
            _ => not_found(),
        };
        if response.status().is_informational() {
            // Go follows informational statuses with a final 200. HTTP/3
            // cannot switch protocols, so there is no 101 interim response.
            if response.status() != StatusCode::SWITCHING_PROTOCOLS {
                let mut interim = response.clone().map(|_| ());
                interim.headers_mut().remove(header::CONTENT_LENGTH);
                stream.send_response(interim).await?;
            }
            *response.status_mut() = StatusCode::OK;
        }
        let body = std::mem::take(response.body_mut());
        let status = response.status();
        let body_allowed = !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
        let headers = response.headers_mut();
        let length = headers.get(header::CONTENT_LENGTH).and_then(decimal_length);
        // Use the known body length, including for HEAD. A 304 can carry
        // the length of the selected representation.
        if status == StatusCode::NO_CONTENT || !body_allowed && length.is_none() {
            headers.remove(header::CONTENT_LENGTH);
        } else if body_allowed && length != Some(body.len() as u64) {
            headers
                .try_insert(header::CONTENT_LENGTH, body.len().into())
                .map_err(io::Error::other)?;
        }
        add_date(headers)?;
        stream.send_response(response.map(|_| ())).await?;
        if !head && body_allowed && !body.is_empty() {
            stream.send_data(body).await?;
        }
        stream.finish().await?;
        Ok(())
    }
}

fn decimal_length(value: &HeaderValue) -> Option<u64> {
    let value = value.to_str().ok()?;
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok().map(|n| n as u64)
}

fn add_date(headers: &mut HeaderMap) -> io::Result<()> {
    if let http::header::Entry::Vacant(entry) =
        headers.try_entry(header::DATE).map_err(io::Error::other)?
    {
        let date = httpdate::fmt_http_date(SystemTime::now());
        entry
            .try_insert(HeaderValue::from_str(&date).map_err(io::Error::other)?)
            .map_err(io::Error::other)?;
    }
    Ok(())
}

fn file(root: Arc<File>, path: String) -> Option<Response<Bytes>> {
    let mut name = site::relative(&path, "index.html");
    let mut file = site::open(&root, &name).ok()?;
    if file.metadata().ok()?.is_dir() {
        name.push_str("/index.html");
        file = site::open(&root, &name).ok()?;
    }
    let info = file.metadata().ok()?;
    if !info.is_file() || info.len() > LIMIT as u64 {
        return None;
    }
    let mut data = Vec::new();
    file.take(LIMIT as u64 + 1).read_to_end(&mut data).ok()?;
    if data.len() > LIMIT {
        return None;
    }
    let mut response = Response::new(Bytes::from(data));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(site::mime(&name)),
    );
    Some(response)
}

pub(super) struct Proxy {
    uri: Uri,
    client: HttpClient<Origin, ProxyBody>,
    rewrite: bool,
    forwarded: bool,
    on_error: Option<HysteriaMasqueradeErrorHandler>,
}

type ProxyBody = UnsyncBoxBody<Bytes, io::Error>;
type RecvStream = h3::server::RequestStream<http3::Read, Bytes>;

#[derive(Clone)]
enum Origin {
    Tcp {
        destination: Destination,
        tls: Option<Arc<MemoryStreamConfig>>,
    },
    #[cfg(unix)]
    Unix(std::path::PathBuf),
}

impl Proxy {
    fn parse(c: Config) -> Result<Self, TransportError> {
        use TransportError::InvalidConfig;
        if c.masq_url.bytes().any(|b| b.is_ascii_control()) {
            return Err(InvalidConfig("invalid Hysteria masquerade URL"));
        }
        let url = c.masq_url.split('#').next().unwrap_or_default();
        let scheme = url
            .split(['/', '?'])
            .next()
            .and_then(|part| part.split_once(':'))
            .map_or("", |(scheme, _)| scheme)
            .to_ascii_lowercase();
        let (uri, origin, idle_per_origin) = match scheme.as_str() {
            "" | "unix" => (
                Uri::from_static("http://localhost"),
                unix_origin(url, &scheme)?,
                32,
            ),
            "http" | "https" => {
                let uri: Uri = url
                    .parse()
                    .map_err(|_| InvalidConfig("invalid Hysteria masquerade URL"))?;
                let origin = Self::tcp_origin(&uri, scheme == "https", c.masq_url_insecure)?;
                (uri, origin, 2)
            }
            _ => return Err(InvalidConfig("unknown Hysteria masquerade URL scheme")),
        };
        // A proxy can only ever dial one origin, so the 32-entry Unix pool is
        // also below Go's 100-connection global idle limit.
        let client = HttpClient::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(idle_per_origin)
            .build(origin);
        Ok(Self {
            uri,
            client,
            rewrite: c.masq_url_rewrite_host,
            forwarded: c.masq_url_x_forwarded,
            on_error: None,
        })
    }

    fn tcp_origin(uri: &Uri, secure: bool, insecure: bool) -> Result<Origin, TransportError> {
        use TransportError::InvalidConfig;
        let host = uri
            .authority()
            .filter(|a| uri.scheme().is_some() && !a.as_str().contains('@'))
            .ok_or(InvalidConfig("invalid Hysteria proxy host"))?;
        let port = host.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let destination = Destination::new(
            Network::Tcp,
            Address::parse_host(host.host())?,
            Port::new(port),
        )?;
        let tls = secure.then(|| {
            let mut cfg = MemoryStreamConfig {
                security_type: SecurityType::Tls,
                security_settings: Some(TypedMessage::pack(&tls::Config {
                    next_protocol: vec!["http/1.1".into()],
                    ..Default::default()
                })),
                ..Default::default()
            };
            if insecure {
                cfg.tls.verification = PeerVerification::AllowInsecure;
            }
            Arc::new(cfg)
        });
        Ok(Origin::Tcp { destination, tls })
    }

    async fn serve(
        &self,
        req: Request<()>,
        stream: RequestStream,
        peer: IpAddr,
    ) -> Result<(), TransportError> {
        let head = req.method() == Method::HEAD;
        let (mut send, mut recv) = stream.split();
        let length = request_length(req.headers());
        // ReverseProxy closes the unread request body unless Content-Length
        // was explicitly zero; then quic-go stops reads after the handler.
        let stop = if matches!(length, Ok(Some(0))) {
            Code::H3_NO_ERROR
        } else {
            Code::H3_REQUEST_CANCELLED
        };
        let (result, upload) = match length {
            _ if req.method() == Method::CONNECT => {
                recv.stop_sending(stop);
                (
                    Err(io::Error::other("client sent unsupported CONNECT request")),
                    None,
                )
            }
            Ok(length) => {
                let upload = RequestUpload {
                    recv: Arc::new(Mutex::new(recv)),
                    cancel: CancellationToken::new(),
                    stop,
                };
                (self.forward(req, &upload, length, peer).await, Some(upload))
            }
            Err(error) => (Err(error), None),
        };
        let mut response = match result {
            Ok(response) => response,
            Err(error) => {
                drop(upload);
                if let Some(on_error) = &self.on_error {
                    on_error(&error);
                } else {
                    tracing::error!(%error, "HTTP reverse proxy error");
                }
                let mut response = Response::new(());
                *response.status_mut() = StatusCode::BAD_GATEWAY;
                let headers = response.headers_mut();
                headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                add_date(headers)?;
                send.send_response(response).await?;
                send.finish().await?;
                return Ok(());
            }
        };
        strip_hop(response.headers_mut());
        add_date(response.headers_mut())?;
        if response.status() == StatusCode::NO_CONTENT {
            response.headers_mut().remove(header::CONTENT_LENGTH);
        }
        let (parts, mut body) = response.into_parts();
        let send_body = !head
            && !matches!(
                parts.status,
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            );
        send.send_response(Response::from_parts(parts, ())).await?;
        if send_body {
            while let Some(frame) = body.frame().await {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) => {
                        send.stop_stream(Code::H3_INTERNAL_ERROR);
                        return Err(io::Error::other(error).into());
                    }
                };
                match frame.into_data() {
                    Ok(data) => send.send_data(data).await?,
                    Err(frame) => {
                        if let Ok(mut trailers) = frame.into_trailers() {
                            strip_hop(&mut trailers);
                            trailers.remove(header::CONTENT_LENGTH);
                            if !trailers.is_empty() {
                                send.send_trailers(trailers).await?;
                            }
                        }
                    }
                }
            }
        }
        send.finish().await?;
        Ok(())
    }

    async fn forward(
        &self,
        req: Request<()>,
        upload: &RequestUpload,
        length: Option<u64>,
        peer: IpAddr,
    ) -> io::Result<Response<Incoming>> {
        let (base, incoming) = (self.uri.path(), req.uri().path());
        let mut path = match (base.ends_with('/'), incoming.starts_with('/')) {
            (true, true) => format!("{base}{}", &incoming[1..]),
            (false, false) => format!("{base}/{incoming}"),
            _ => format!("{base}{incoming}"),
        };
        let mut sep = '?';
        let incoming_query = req.uri().query().map(clean_query);
        for query in [self.uri.query(), incoming_query.as_deref()]
            .into_iter()
            .flatten()
            .filter(|q| !q.is_empty())
        {
            path.push(sep);
            path.push_str(query);
            sep = '&';
        }
        if sep == '?' && req.uri().query() == Some("") {
            path.push('?');
        }
        let original = req
            .uri()
            .authority()
            .ok_or(io::ErrorKind::InvalidInput)?
            .as_str()
            .to_owned();
        let authority = self.uri.authority().ok_or(io::ErrorKind::InvalidInput)?;
        let host = if self.rewrite {
            authority.as_str()
        } else {
            &original
        };
        let uri = Uri::builder()
            .scheme(
                self.uri
                    .scheme()
                    .cloned()
                    .ok_or(io::ErrorKind::InvalidInput)?,
            )
            .authority(authority.clone())
            .path_and_query(path)
            .build()
            .map_err(io::Error::other)?;
        let (mut parts, ()) = req.into_parts();
        parts.uri = uri;
        parts.version = http::Version::HTTP_11;
        let headers = &mut parts.headers;
        strip_hop(headers);
        for key in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            AUTH,
        ] {
            headers.remove(key);
        }
        // Recreate framing after removing any fields named by Connection.
        headers.remove(header::CONTENT_LENGTH);
        if let Some(length) = length {
            headers.insert(header::CONTENT_LENGTH, length.into());
        }
        headers.insert(
            header::HOST,
            HeaderValue::from_str(host).map_err(io::Error::other)?,
        );
        if self.forwarded {
            headers.insert(
                "x-forwarded-host",
                HeaderValue::from_str(&original).map_err(io::Error::other)?,
            );
            headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
            headers.insert(
                "x-forwarded-for",
                HeaderValue::from_str(&peer.to_string()).map_err(io::Error::other)?,
            );
        }
        let body = request_body(upload, length).await?;
        if length.is_none() && !hyper::body::Body::is_end_stream(&body) {
            // In particular, Hyper does not infer chunked encoding for GET/HEAD.
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }
        let response = self
            .client
            .request(Request::from_parts(parts, body))
            .await
            .map_err(io::Error::other)?;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Err(switching_protocols_error(response.headers()));
        }
        if response.status().as_u16() == AUTH_OK || response.status().is_informational() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(response)
    }
}

fn switching_protocols_error(headers: &HeaderMap) -> io::Error {
    // No HTTP/3 request here can ask for an HTTP/1.1 Upgrade. Go compares
    // the backend's protocol against the empty requested protocol before
    // trying to hijack the HTTP/3 response writer.
    let has_upgrade = headers.get_all(header::CONNECTION).iter().any(|value| {
        value
            .as_bytes()
            .split(|&b| b == b',')
            .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
    });
    let Some(protocol) = headers
        .get(header::UPGRADE)
        .filter(|v| has_upgrade && !v.is_empty())
    else {
        return io::Error::other(
            "internal error: 101 switching protocols response with non-writable body",
        );
    };
    match protocol.to_str() {
        Ok(protocol) if !protocol.contains('\t') => io::Error::other(format!(
            "backend tried to switch protocol {protocol:?} when \"\" was requested"
        )),
        _ => {
            let quoted = std::str::from_utf8(protocol.as_bytes())
                .map_or_else(|_| format!("{protocol:?}"), |value| format!("{value:?}"));
            io::Error::other(format!(
                "backend tried to switch to invalid protocol {quoted}"
            ))
        }
    }
}

#[cfg(unix)]
fn unix_origin(url: &str, scheme: &str) -> Result<Origin, TransportError> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::PathBuf};

    let path = url.split('?').next().unwrap_or_default();
    let path = if scheme.is_empty() {
        path
    } else {
        // A scheme followed by a non-absolute path is opaque in Go, so
        // URL.Path (the dial target) is empty for e.g. unix:relative.sock.
        let rest = &path[scheme.len() + 1..];
        if rest.starts_with('/') { rest } else { "" }
    };
    let path = match path.strip_prefix("//") {
        Some(authority_path) if !scheme.is_empty() || !authority_path.starts_with('/') => {
            authority_path
                .find('/')
                .map_or("", |i| &authority_path[i..])
        }
        _ => path,
    };
    if !valid_escapes(path) {
        return Err(TransportError::InvalidConfig(
            "invalid escape in Hysteria socket path",
        ));
    }
    let mut path: Vec<u8> = percent_encoding::percent_decode_str(path).collect();
    // Go uses '@' as an alias for the Linux abstract namespace.
    if cfg!(any(target_os = "linux", target_os = "android")) && path.starts_with(b"@") {
        path[0] = 0;
    }
    Ok(Origin::Unix(PathBuf::from(OsStr::from_bytes(&path))))
}

fn valid_escapes(value: &str) -> bool {
    value.match_indices('%').all(|(i, _)| {
        value
            .as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|escape| escape.iter().all(u8::is_ascii_hexdigit))
    })
}

fn clean_query(query: &str) -> Cow<'_, str> {
    // ReverseProxy preserves the original escapes and order when the incoming
    // query is valid. Otherwise Go parses, sorts and re-encodes valid pairs.
    if query.bytes().filter(|&b| b == b'&').count() >= 10_000 {
        return Cow::Borrowed("");
    }
    if !query.contains(';') && valid_escapes(query) {
        return Cow::Borrowed(query);
    }
    const ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    let decode = |value: &str| {
        percent_encoding::percent_decode_str(&value.replace('+', " ")).collect::<Vec<_>>()
    };
    let encode = |value: &[u8]| {
        percent_encoding::percent_encode(value, ESCAPE)
            .to_string()
            .replace("%20", "+")
    };
    let mut pairs: Vec<_> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.contains(';') && valid_escapes(pair))
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(key), decode(value))
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    Cow::Owned(
        pairs
            .into_iter()
            .map(|(key, value)| format!("{}={}", encode(&key), encode(&value)))
            .collect::<Vec<_>>()
            .join("&"),
    )
}

#[cfg(not(unix))]
fn unix_origin(_: &str, _: &str) -> Result<Origin, TransportError> {
    Err(TransportError::UnsupportedSetting(
        "Hysteria Unix socket masquerade requires Unix",
    ))
}

fn request_length(headers: &HeaderMap) -> io::Result<Option<u64>> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(value) = lengths.next() else {
        return Ok(None);
    };
    if lengths.any(|other| other != value) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    decimal_length(value)
        .map(Some)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

struct RequestUpload {
    recv: Arc<Mutex<RecvStream>>,
    cancel: CancellationToken,
    stop: Code,
}

impl Drop for RequestUpload {
    fn drop(&mut self) {
        // Quic-go closes the request body at handler exit. Keep control of
        // STOP_SENDING even if Hyper holds the upload while writing to TCP.
        self.cancel.cancel();
        self.recv
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .stop_sending(self.stop);
    }
}

async fn request_body(upload: &RequestUpload, length: Option<u64>) -> io::Result<ProxyBody> {
    if length == Some(0) {
        return Ok(Empty::new().map_err(io::Error::other).boxed_unsync());
    }
    let first = if length.is_none() {
        match request_data(&upload.recv, &upload.cancel).await? {
            None => return Ok(Empty::new().map_err(io::Error::other).boxed_unsync()),
            data => data,
        }
    } else {
        None
    };
    let frames = stream::try_unfold(
        (upload.recv.clone(), first, length, upload.cancel.clone()),
        |(recv, first, left, cancel)| async move {
            let data = match first {
                Some(data) => data,
                None => match request_data(&recv, &cancel).await? {
                    Some(data) => data,
                    None if left.unwrap_or(0) == 0 => return Ok(None),
                    None => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                },
            };
            let left = match left {
                Some(left) => Some(
                    left.checked_sub(data.len() as u64)
                        .ok_or(io::ErrorKind::InvalidData)?,
                ),
                None => None,
            };
            Ok(Some((Frame::data(data), (recv, None, left, cancel))))
        },
    );
    Ok(StreamBody::new(Box::pin(frames)).boxed_unsync())
}

async fn request_data(
    recv: &Mutex<RecvStream>,
    cancel: &CancellationToken,
) -> io::Result<Option<Bytes>> {
    loop {
        let data = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
            data = poll_fn(|cx| {
                recv.lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .poll_recv_data(cx)
                    .map_ok(|data| data.map(|mut data| data.copy_to_bytes(data.remaining())))
            }) => data.map_err(io::Error::other)?,
        };
        match data {
            Some(data) if data.is_empty() => (),
            _ => return Ok(data),
        }
    }
}

impl Service<Uri> for Origin {
    type Response = OriginIo;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<OriginIo>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        let origin = self.clone();
        Box::pin(async move {
            let socket: BoxStream = match origin {
                #[cfg(unix)]
                Self::Unix(path) => Box::new(
                    tokio::time::timeout(DIAL_TIMEOUT, tokio::net::UnixStream::connect(path))
                        .await??,
                ),
                Self::Tcp { destination, tls } => {
                    let socket: BoxStream = Box::new(
                        dial_tcp(&destination, DIAL_TIMEOUT)
                            .await
                            .map_err(io::Error::other)?,
                    );
                    if let Some(tls) = tls {
                        let ctx = DialContext::new(destination, tls, CancellationToken::new());
                        Client::prepare(&ctx)
                            .await
                            .map_err(io::Error::other)?
                            .connect(socket)
                            .await
                            .map_err(io::Error::other)?
                    } else {
                        socket
                    }
                }
            };
            Ok(OriginIo(TokioIo::new(socket)))
        })
    }
}

struct OriginIo(TokioIo<BoxStream>);

impl Connection for OriginIo {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl HyperRead for OriginIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl HyperWrite for OriginIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn strip_hop(headers: &mut HeaderMap) {
    let mut remove: Vec<_> = headers.keys().filter(|key| hop(key)).cloned().collect();
    for value in headers.get_all(header::CONNECTION) {
        if let Ok(value) = value.to_str() {
            remove.extend(
                value
                    .split(',')
                    .filter_map(|s| s.trim().parse::<HeaderName>().ok()),
            );
        }
    }
    for key in remove {
        headers.remove(key);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn unix_origin_uses_go_url_path() {
        for (url, scheme, path) in [
            ("relative%20socket?ignored=1", "", "relative socket"),
            ("/tmp/cover%3F.sock", "", "/tmp/cover?.sock"),
            ("//ignored/tmp/cover.sock", "", "/tmp/cover.sock"),
            ("unix:///tmp/cover.sock", "unix", "/tmp/cover.sock"),
            ("unix:/tmp/cover.sock", "unix", "/tmp/cover.sock"),
            ("unix:opaque.sock", "unix", ""),
        ] {
            let Origin::Unix(actual) = unix_origin(url, scheme).unwrap() else {
                panic!("expected a Unix socket");
            };
            assert_eq!(actual, std::path::Path::new(path));
        }
        assert!(unix_origin("/tmp/bad%0.sock", "").is_err());
    }

    #[test]
    fn incoming_proxy_query_is_only_reencoded_when_malformed() {
        assert_eq!(clean_query("foo&x=%2f&z=%20"), "foo&x=%2f&z=%20");
        assert_eq!(
            clean_query("z=x%20y&bad=x;y&x=%0g&x=%ff&foo&x=2"),
            "foo=&x=%FF&x=2&z=x+y"
        );
    }
}
