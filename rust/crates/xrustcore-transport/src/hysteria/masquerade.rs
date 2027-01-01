//! HTTP/3 fallback for requests that did not authenticate. File lookups use
//! the same directory capability as Chimera; the reverse proxy always dials
//! the configured origin, never an address from the incoming request.

use std::{
    borrow::Cow,
    fs::File,
    future::poll_fn,
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use bytes::{Buf, Bytes};
use futures_util::stream;
use h3::error::Code;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use http_body_util::{BodyExt, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Frame;
use tokio::{sync::mpsc, time::timeout};
use xrustcore_net::{Address, Destination, DialOptions, Network, Port, TcpKeepAliveConfig};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{hysteria::Config, tls},
};
use xrustcore_session::CancellationToken;

use super::{AUTH, AUTH_OK, H3_CONNECTION_FIELDS, server::RequestStream};
use crate::{
    BoxStream, DialContext, HysteriaMasqueradeErrorHandler, MemoryStreamConfig, SecurityType,
    TransportError, http_mime as mime,
    quic::http3,
    tls::{Client, PeerVerification},
};

#[cfg(unix)]
use crate::chimera::site;
mod client;
mod environment;
#[cfg(unix)]
mod files;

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
            #[cfg(unix)]
            Self::Files {
                root: Some(root), ..
            } => return files::serve(root.clone(), req, stream).await,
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

pub(super) struct Proxy {
    uri: Uri,
    client: client::Client,
    rewrite: bool,
    forwarded: bool,
    on_error: Option<HysteriaMasqueradeErrorHandler>,
}

type ProxyBody = UnsyncBoxBody<Bytes, io::Error>;
type RecvStream = h3::server::RequestStream<http3::Read, Bytes>;
type SendStream = h3::server::RequestStream<http3::Stream<quinn::SendStream, ()>, Bytes>;

enum Origin {
    Tcp {
        destination: Destination,
        tls: Option<Arc<MemoryStreamConfig>>,
        proxy: Option<environment::Proxy>,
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
        let client = client::Client::new(origin, idle_per_origin);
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
        let tls = secure.then(|| tls_config(insecure, true));
        let proxy = environment::Proxy::from_environment(host.host(), port, secure, insecure);
        Ok(Origin::Tcp {
            destination,
            tls,
            proxy,
        })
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
                (
                    self.forward(req, &upload, length, peer, &mut send).await,
                    Some(upload),
                )
            }
            Err(error) => (Err(error), None),
        };
        let (mut response, decompress) = match result {
            Ok(response) => response,
            Err(error) => {
                drop(upload);
                self.log(&error);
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
        let announced = trailer_names(response.headers());
        strip_hop(response.headers_mut());
        if let Some(names) = announced {
            response.headers_mut().insert(header::TRAILER, names);
        }
        add_date(response.headers_mut())?;
        if response.status() == StatusCode::NO_CONTENT {
            // Do not propagate an illegal length from a malformed 204.
            response.headers_mut().remove(header::CONTENT_LENGTH);
        } else if head && response.status() != StatusCode::NOT_MODIFIED {
            response
                .headers_mut()
                .entry(header::CONTENT_LENGTH)
                .or_insert(HeaderValue::from_static("0"));
        }
        let (mut parts, mut body) = response.into_parts();
        let send_body = !head
            && !matches!(
                parts.status,
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            );
        // quic-go sniffs buffered, unencoded small responses. ReverseProxy
        // flushes unknown lengths immediately (including decoded gzip).
        let mut first = None;
        if send_body
            && !parts.headers.contains_key(header::CONTENT_TYPE)
            && !parts.headers.contains_key(header::CONTENT_ENCODING)
            && parts
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(decimal_length)
                .is_some_and(|len| (1..4096).contains(&len))
        {
            first = body.frame().await;
            if let Some(Ok(frame)) = &first
                && let Some(data) = frame.data_ref()
                && !data.is_empty()
            {
                parts.headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(mime::sniff(data)),
                );
            }
        }
        send.send_response(Response::from_parts(parts, ())).await?;
        if send_body && let Err(error) = relay(&mut send, body, first, decompress).await {
            send.stop_stream(Code::H3_INTERNAL_ERROR);
            self.log(&io::Error::other(error.to_string()));
            return Err(error);
        }
        send.finish().await?;
        Ok(())
    }

    fn log(&self, error: &io::Error) {
        if let Some(on_error) = &self.on_error {
            on_error(error);
        } else {
            tracing::error!(%error, "HTTP reverse proxy error");
        }
    }

    async fn forward(
        &self,
        req: Request<()>,
        upload: &RequestUpload,
        length: Option<u64>,
        peer: IpAddr,
        send: &mut SendStream,
    ) -> io::Result<(Response<ProxyBody>, bool)> {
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
            // Go writes Request.Host into :authority and into absolute-form
            // proxy requests. The connector always uses the configured target.
            .authority(host)
            .path_and_query(path)
            .build()
            .map_err(io::Error::other)?;
        let (mut parts, ()) = req.into_parts();
        // The Hysteria client sends a bodyless POST without Content-Length.
        // Keep failed handshakes bodyless on H1 too (no chunk terminator
        // crossing a backend 101). Still forward actual DATA when present.
        let auth_post = parts.method == Method::POST
            && parts.uri.path() == "/auth"
            && parts.headers.contains_key(AUTH);
        parts.uri = uri;
        parts.version = http::Version::HTTP_11;
        let headers = &mut parts.headers;
        let te = has_token(headers, header::TE, b"trailers");
        let announced = trailer_names(headers);
        strip_hop(headers);
        if te {
            headers.insert(header::TE, HeaderValue::from_static("trailers"));
        }
        if let Some(names) = announced
            && length.is_none()
        {
            headers.insert(header::TRAILER, names);
        }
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
        if let Some(length) = length
            && (length != 0 || matches!(parts.method, Method::POST | Method::PUT | Method::PATCH))
        {
            headers.insert(header::CONTENT_LENGTH, length.into());
        }
        if let Some(agent) = headers.remove(header::USER_AGENT).filter(|v| !v.is_empty()) {
            headers.insert(header::USER_AGENT, agent);
        }
        let gzip = parts.method != Method::HEAD
            && headers
                .get(header::ACCEPT_ENCODING)
                .is_none_or(HeaderValue::is_empty)
            && headers.get(header::RANGE).is_none_or(HeaderValue::is_empty);
        if gzip {
            headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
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
        let gate = CancellationToken::new();
        let expect = has_token(headers, header::EXPECT, b"100-continue");
        let probe = (auth_post
            || matches!(
                parts.method.as_str(),
                "GET" | "HEAD" | "DELETE" | "OPTIONS" | "PROPFIND" | "SEARCH"
            ))
            && !headers.contains_key(header::TRAILER);
        let body = request_body(upload, length, probe, expect.then(|| gate.clone())).await?;
        if length.is_none() && !hyper::body::Body::is_end_stream(&body) {
            // In particular, Hyper does not infer chunked encoding for GET/HEAD.
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }
        let (tx, mut rx) = mpsc::channel(16);
        let request = self.client.request(
            Request::from_parts(parts, body),
            tx,
            gate,
            upload.cancel.clone(),
        );
        tokio::pin!(request);
        let result = loop {
            tokio::select! {
                biased;
                Some(info) = rx.recv() => interim(send,info).await?,
                result = &mut request => break result,
            }
        };
        while let Ok(info) = rx.try_recv() {
            interim(send, info).await?;
        }
        let mut response = result?;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Err(switching_protocols_error(response.headers()));
        }
        if response.status().as_u16() == AUTH_OK || response.status().is_informational() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let decompress = gzip
            && response
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"gzip"))
            && !matches!(
                response.status(),
                StatusCode::NOT_MODIFIED | StatusCode::NO_CONTENT
            )
            && response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(decimal_length)
                != Some(0);
        if decompress {
            response.headers_mut().remove(header::CONTENT_ENCODING);
            response.headers_mut().remove(header::CONTENT_LENGTH);
        }
        Ok((response, decompress))
    }
}

async fn interim(send: &mut SendStream, mut info: Response<()>) -> io::Result<()> {
    strip_hop(info.headers_mut());
    info.headers_mut().remove(header::CONTENT_LENGTH);
    send.send_response(info).await.map_err(io::Error::other)
}

async fn relay(
    send: &mut SendStream,
    mut body: ProxyBody,
    mut first: Option<io::Result<Frame<Bytes>>>,
    decompress: bool,
) -> Result<(), TransportError> {
    use hyper::body::Body;
    use std::{pin::Pin, task::Poll};
    use tokio::io::AsyncReadExt;
    let mut trailers = None;
    if decompress {
        let data = stream::poll_fn(|cx| match Pin::new(&mut body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                Ok(bytes) => Poll::Ready(Some(Ok(bytes))),
                Err(frame) => {
                    trailers = frame.into_trailers().ok();
                    Poll::Ready(None)
                }
            },
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        });
        let mut reader = async_compression::tokio::bufread::GzipDecoder::new(
            tokio_util::io::StreamReader::new(data),
        );
        reader.multiple_members(true);
        let mut buf = vec![0; 32 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            send.send_data(Bytes::copy_from_slice(&buf[..n])).await?;
        }
    } else {
        loop {
            let frame = match first.take() {
                Some(frame) => frame?,
                None => match body.frame().await {
                    Some(frame) => frame?,
                    None => break,
                },
            };
            match frame.into_data() {
                Ok(data) => send.send_data(data).await?,
                Err(frame) => {
                    trailers = frame.into_trailers().ok();
                    break;
                }
            }
        }
    }
    if let Some(mut trailers) = trailers {
        filter_trailers(&mut trailers);
        if !trailers.is_empty() {
            send.send_trailers(trailers).await?;
        }
    }
    Ok(())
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

async fn request_body(
    upload: &RequestUpload,
    length: Option<u64>,
    probe: bool,
    gate: Option<CancellationToken>,
) -> io::Result<ProxyBody> {
    if length == Some(0) {
        return Ok(Empty::new().map_err(io::Error::other).boxed_unsync());
    }
    let first = if probe && length.is_none() && gate.is_none() {
        match timeout(
            Duration::from_millis(200),
            request_data(&upload.recv, &upload.cancel),
        )
        .await
        {
            Ok(Ok(None)) => return Ok(Empty::new().map_err(io::Error::other).boxed_unsync()),
            Ok(data) => data?,
            Err(_) => None,
        }
    } else {
        None
    };
    let frames = stream::try_unfold(
        Some((
            upload.recv.clone(),
            first,
            length,
            upload.cancel.clone(),
            gate,
        )),
        |state| async move {
            let Some((recv, first, left, cancel, gate)) = state else {
                return Ok(None);
            };
            if let Some(gate) = gate {
                tokio::select! {
                    () = cancel.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                    _ = timeout(Duration::from_secs(1),gate.cancelled()) => (),
                }
            }
            let data = match first {
                Some(data) => data,
                None => match request_data(&recv, &cancel).await? {
                    Some(data) => data,
                    None if left.unwrap_or(0) == 0 => {
                        let trailers = tokio::select! {
                            () = cancel.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                            trailers = poll_fn(|cx|recv.lock().unwrap_or_else(|e|e.into_inner()).poll_recv_trailers(cx)) => trailers.map_err(io::Error::other)?,
                        };
                        return Ok(trailers.and_then(|mut trailers| {
                            filter_trailers(&mut trailers);
                            (!trailers.is_empty()).then(|| (Frame::trailers(trailers), None))
                        }));
                    }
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
            Ok(Some((
                Frame::data(data),
                Some((recv, None, left, cancel, None)),
            )))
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

fn tls_config(insecure: bool, h2: bool) -> Arc<MemoryStreamConfig> {
    let mut cfg = MemoryStreamConfig {
        security_type: SecurityType::Tls,
        security_settings: Some(TypedMessage::pack(&tls::Config {
            next_protocol: if h2 {
                vec!["h2".into(), "http/1.1".into()]
            } else {
                vec!["http/1.1".into()]
            },
            ..Default::default()
        })),
        ..Default::default()
    };
    if insecure {
        cfg.tls.verification = PeerVerification::AllowInsecure;
    }
    Arc::new(cfg)
}

async fn secure(
    socket: BoxStream,
    dest: &Destination,
    config: &Arc<MemoryStreamConfig>,
) -> io::Result<BoxStream> {
    let ctx = DialContext::new(dest.clone(), config.clone(), CancellationToken::new());
    let client = Client::prepare(&ctx).await.map_err(io::Error::other)?;
    timeout(Duration::from_secs(10), client.connect(socket))
        .await?
        .map_err(io::Error::other)
}

impl Origin {
    async fn connect(&self) -> io::Result<BoxStream> {
        match self {
            #[cfg(unix)]
            Self::Unix(path) => Ok(Box::new(
                timeout(DIAL_TIMEOUT, tokio::net::UnixStream::connect(path)).await??,
            )),
            Self::Tcp {
                destination,
                tls,
                proxy,
            } => {
                if proxy.as_ref().is_some_and(|p| p.cgi) {
                    return Err(io::Error::other(
                        "refusing to use HTTP_PROXY value in CGI environment; see golang.org/s/cgihttpproxy",
                    ));
                }
                let dial = proxy.as_ref().map_or(destination, |p| &p.destination);
                let options = DialOptions {
                    connect_timeout: DIAL_TIMEOUT,
                    ..Default::default()
                };
                let keepalive = TcpKeepAliveConfig::Enabled {
                    idle: Duration::from_secs(30),
                    interval: Duration::from_secs(15),
                };
                let mut socket: BoxStream = Box::new(
                    options
                        .dial_tcp_with_keepalive(dial, keepalive)
                        .await
                        .map_err(io::Error::other)?,
                );
                if let Some(cfg) = proxy.as_ref().and_then(|p| p.tls.as_ref()) {
                    socket = secure(socket, dial, cfg).await?;
                }
                if let Some(tls) = tls {
                    if let Some(proxy) = proxy {
                        proxy.tunnel(&mut socket, destination).await?;
                    }
                    socket = secure(socket, destination, tls).await?;
                }
                Ok(socket)
            }
        }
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

fn has_token(headers: &HeaderMap, name: HeaderName, token: &[u8]) -> bool {
    headers.get_all(name).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|s| s.trim_ascii().eq_ignore_ascii_case(token))
    })
}

fn valid_trailer(name: &HeaderName) -> bool {
    !hop(name)
        && !name.as_str().starts_with("if-")
        && !matches!(
            name.as_str(),
            "authorization"
                | "cache-control"
                | "content-encoding"
                | "content-length"
                | "content-range"
                | "content-type"
                | "expect"
                | "host"
                | "max-forwards"
                | "pragma"
                | "range"
                | "realm"
                | "www-authenticate"
                | AUTH
        )
}

fn filter_trailers(headers: &mut HeaderMap) {
    strip_hop(headers);
    let remove: Vec<_> = headers
        .keys()
        .filter(|n| !valid_trailer(n))
        .cloned()
        .collect();
    for key in remove {
        headers.remove(key);
    }
}

fn trailer_names(headers: &HeaderMap) -> Option<HeaderValue> {
    let names: Vec<_> = headers
        .get_all(header::TRAILER)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|s| s.parse::<HeaderName>().is_ok_and(|n| valid_trailer(&n)))
        .collect();
    if names.is_empty() {
        None
    } else {
        names.join(", ").parse().ok()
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
