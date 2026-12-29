//! HTTP/3 fallback for requests that did not authenticate. File lookups use
//! the same directory capability as Chimera; the reverse proxy always dials
//! the configured origin, never an address from the incoming request.

use std::{
    fs::File,
    future::poll_fn,
    io::{self, Read},
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use hyper::body::{Body, Frame, SizeHint};
use hyper_util::rt::TokioIo;
use xrustcore_net::{Address, Destination, Network, Port, dial_tcp};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{hysteria::Config, tls},
};
use xrustcore_session::CancellationToken;

use super::{AUTH, AUTH_OK, MAX_HEADERS, server::RequestStream};
use crate::{
    BoxStream, DialContext, MemoryStreamConfig, SecurityType, TransportError,
    chimera::site,
    tls::{Client, PeerVerification},
};

const LIMIT: usize = 4 << 20;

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
                    n @ 200..=599 if n != AUTH_OK as i32 => n as u16,
                    _ => return Err(InvalidConfig("invalid Hysteria masquerade status")),
                };
                let status =
                    StatusCode::from_u16(code).map_err(|_| InvalidConfig("invalid HTTP status"))?;
                let mut response = fixed(status, c.masq_string);
                let mut size = 0;
                for (name, value) in c.masq_string_headers {
                    let name = HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| InvalidConfig("invalid masquerade header name"))?;
                    let value = HeaderValue::from_str(&value)
                        .map_err(|_| InvalidConfig("invalid masquerade header value"))?;
                    size += name.as_str().len() + value.len() + 32;
                    if hop(&name)
                        || name == header::CONTENT_LENGTH
                        || size > MAX_HEADERS as usize - 256
                    {
                        return Err(UnsupportedSetting("Hysteria masquerade headers"));
                    }
                    response.headers_mut().insert(name, value);
                }
                Ok(Self::Fixed(response))
            }
            "file" if !cfg!(unix) => Err(UnsupportedSetting(
                "Hysteria file masquerade requires directory capabilities",
            )),
            "file" if c.masq_file.is_empty() => {
                Err(InvalidConfig("empty Hysteria masquerade directory"))
            }
            "file" => Ok(Self::Files {
                dir: c.masq_file,
                root: None,
            }),
            "proxy" => Ok(Self::Proxy(Proxy::parse(c)?)),
            _ => Err(InvalidConfig("unknown Hysteria masquerade type")),
        }
    }

    pub(super) async fn prepare(&mut self) -> Result<(), TransportError> {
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
        stream: &mut RequestStream,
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
            Self::Proxy(proxy) => proxy
                .forward(req, stream, peer)
                .await
                .unwrap_or_else(|_| fixed(StatusCode::BAD_GATEWAY, "")),
            _ => not_found(),
        };
        let body = std::mem::take(response.body_mut());
        let body_allowed = !matches!(response.status().as_u16(), 204 | 304);
        if body_allowed && (!head || !response.headers().contains_key(header::CONTENT_LENGTH)) {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, body.len().into());
        }
        stream.send_response(response.map(|_| ())).await?;
        if !head && body_allowed && !body.is_empty() {
            stream.send_data(body).await?;
        }
        stream.finish().await?;
        Ok(())
    }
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
    destination: Destination,
    tls: Option<Arc<MemoryStreamConfig>>,
    rewrite: bool,
    forwarded: bool,
}

impl Proxy {
    fn parse(c: Config) -> Result<Self, TransportError> {
        use TransportError::{InvalidConfig, UnsupportedSetting};
        let uri: Uri = c
            .masq_url
            .parse()
            .map_err(|_| InvalidConfig("invalid Hysteria masquerade URL"))?;
        let secure = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => return Err(UnsupportedSetting("Hysteria proxy requires http or https")),
        };
        let host = uri
            .authority()
            .filter(|a| !a.as_str().contains('@'))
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
            if c.masq_url_insecure {
                cfg.tls.verification = PeerVerification::AllowInsecure;
            }
            Arc::new(cfg)
        });
        Ok(Self {
            uri,
            destination,
            tls,
            rewrite: c.masq_url_rewrite_host,
            forwarded: c.masq_url_x_forwarded,
        })
    }

    async fn forward(
        &self,
        req: Request<()>,
        stream: &mut RequestStream,
        peer: IpAddr,
    ) -> io::Result<Response<Bytes>> {
        if !matches!(*req.method(), Method::GET | Method::HEAD | Method::POST) {
            return Ok(fixed(StatusCode::METHOD_NOT_ALLOWED, ""));
        }
        let mut bytes = BytesMut::new();
        while let Some(mut buf) = stream.recv_data().await.map_err(io::Error::other)? {
            if buf.remaining() > LIMIT - bytes.len() {
                return Ok(fixed(StatusCode::PAYLOAD_TOO_LARGE, ""));
            }
            bytes.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
        }
        let mut path = format!(
            "{}/{}",
            self.uri.path().trim_end_matches('/'),
            req.uri().path().trim_start_matches('/')
        );
        let mut sep = '?';
        for query in [self.uri.query(), req.uri().query()].into_iter().flatten() {
            path.push(sep);
            path.push_str(query);
            sep = '&';
        }
        let original = req
            .uri()
            .authority()
            .ok_or(io::ErrorKind::InvalidInput)?
            .as_str();
        let host = if self.rewrite {
            self.uri
                .authority()
                .ok_or(io::ErrorKind::InvalidInput)?
                .as_str()
        } else {
            original
        };
        let mut request = Request::builder()
            .method(req.method())
            .uri(path)
            .header(header::HOST, host)
            .header(header::CONTENT_LENGTH, bytes.len());
        for (key, value) in req.headers() {
            if !hop(key)
                && !matches!(key.as_str(), "host" | "content-length" | "forwarded" | AUTH)
                && !key.as_str().starts_with("x-forwarded-")
            {
                request = request.header(key, value);
            }
        }
        if self.forwarded {
            request = request
                .header("x-forwarded-host", original)
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-for", peer.to_string());
        }
        let request = request
            .body(Payload(bytes.freeze()))
            .map_err(io::Error::other)?;
        let mut socket: BoxStream = Box::new(
            dial_tcp(&self.destination, std::time::Duration::from_secs(30))
                .await
                .map_err(io::Error::other)?,
        );
        if let Some(tls) = &self.tls {
            let ctx = DialContext::new(
                self.destination.clone(),
                tls.clone(),
                CancellationToken::new(),
            );
            socket = Client::prepare(&ctx)
                .await
                .map_err(io::Error::other)?
                .connect(socket)
                .await
                .map_err(io::Error::other)?;
        }
        let (mut client, conn) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .map_err(io::Error::other)?;
        let exchange = async {
            let response = client
                .send_request(request)
                .await
                .map_err(io::Error::other)?;
            let (mut parts, mut body) = response.into_parts();
            if parts.status.as_u16() == AUTH_OK || parts.status.is_informational() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            strip_hop(&mut parts.headers);
            let mut bytes = BytesMut::new();
            while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                    if data.len() > LIMIT - bytes.len() {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    bytes.extend_from_slice(&data);
                }
            }
            Ok(Response::from_parts(parts, bytes.freeze()))
        };
        tokio::pin!(exchange);
        tokio::select! {
            result = &mut exchange => result,
            result = conn => {
                result.map_err(io::Error::other)?;
                exchange.await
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

struct Payload(Bytes);

impl Body for Payload {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        Poll::Ready((!self.0.is_empty()).then(|| Ok(Frame::data(std::mem::take(&mut self.0)))))
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.len() as u64)
    }
}
