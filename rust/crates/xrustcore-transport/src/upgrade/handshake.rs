use std::{
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use httparse::{EMPTY_HEADER, Header};
use percent_encoding::percent_decode_str;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{Sleep, sleep},
};
use xrustcore_util::base64;

use super::{
    Settings, Upgrade,
    headers::{self, KEY, PROTOCOL, Request, VERSION},
    io_error,
};
use crate::{AsyncStream, BoxStream, StreamAddr, TransportError, tls::TlsInfo};
use TransportError::{HttpStatus, Upgrade as Invalid};

const MAX_FIELDS: usize = 128;

/// Both directions can receive payload in the same read as the HTTP header.
/// Keep it *below* WebSocket framing; decoded early data goes above it.
pub(super) struct Socket {
    stream: BoxStream,
    peer: Option<SocketAddr>,
    head: Vec<u8>,
    remaining: Bytes,
    deferred: Option<Pin<Box<Sleep>>>,
    failed: bool,
}

impl Socket {
    pub(super) fn new(stream: BoxStream) -> Self {
        Self {
            stream,
            peer: None,
            head: Vec::new(),
            remaining: Bytes::new(),
            deferred: None,
            failed: false,
        }
    }

    fn poll_head(
        &mut self,
        cx: &mut Context<'_>,
        limit: usize,
    ) -> Poll<Result<Vec<u8>, TransportError>> {
        let mut buf = [0; 2048];
        loop {
            let left = limit - self.head.len();
            if left == 0 {
                return Poll::Ready(Err(HttpStatus(431)));
            }
            let len = left.min(buf.len());
            let mut chunk = ReadBuf::new(&mut buf[..len]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut chunk))?;
            if chunk.filled().is_empty() {
                return Poll::Ready(Err(Invalid("truncated HTTP headers")));
            }
            let start = self.head.len().saturating_sub(3);
            self.head.extend_from_slice(chunk.filled());
            if let Some(pos) = self.head[start..].windows(4).position(|w| w == b"\r\n\r\n") {
                self.remaining = self.head.split_off(start + pos + 4).into();
                return Poll::Ready(Ok(std::mem::take(&mut self.head)));
            }
        }
    }

    pub(super) fn defer_response(&mut self, timeout: Duration) {
        self.deferred = Some(Box::pin(sleep(timeout)));
    }

    pub(super) async fn response(
        &mut self,
        protocol: Upgrade,
        request: Option<&Request>,
    ) -> Result<(), TransportError> {
        let head = poll_fn(|cx| self.poll_head(cx, protocol.header_limit())).await?;
        check_response(&head, protocol, request)
    }

    pub(super) async fn accept(&mut self, settings: &Settings) -> Result<Vec<u8>, TransportError> {
        let head = poll_fn(|cx| self.poll_head(cx, settings.protocol.header_limit())).await;
        let reply = head.and_then(|head| check_request(&head, settings));
        match reply {
            Ok(reply) => {
                self.peer = reply.peer;
                self.stream.write_all(reply.response.as_bytes()).await?;
                self.stream.flush().await?;
                Ok(reply.early)
            }
            Err(error) => {
                let status = match error {
                    HttpStatus(404) => "404 Not Found",
                    HttpStatus(431) => "431 Request Header Fields Too Large",
                    _ => "400 Bad Request",
                };
                let reply =
                    format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                let _ = self.stream.write_all(reply.as_bytes()).await;
                let _ = self.stream.shutdown().await;
                Err(error)
            }
        }
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let protocol = Upgrade::HttpUpgrade;
        let result = match self.poll_head(cx, protocol.header_limit()) {
            Poll::Ready(head) => head
                .and_then(|head| check_response(&head, protocol, None))
                .map_err(io_error),
            Poll::Pending => {
                if let Some(timer) = &mut self.deferred {
                    ready!(timer.as_mut().poll(cx));
                }
                Err(io::ErrorKind::TimedOut.into())
            }
        };
        self.deferred = None;
        self.failed = result.is_err();
        Poll::Ready(result)
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        }
        if self.deferred.is_some() {
            ready!(self.poll_response(cx))?;
        }
        if !self.remaining.is_empty() {
            let n = self.remaining.len().min(buf.remaining());
            buf.put_slice(&self.remaining.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncStream for Socket {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        match self.peer {
            Some(peer) => Ok(Some(StreamAddr::Ip(peer))),
            None => self.stream.peer_addr(),
        }
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.stream.local_addr()
    }
    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.stream.tls_info()
    }
    fn original_destination(&self) -> Option<xrustcore_net::Destination> {
        self.stream.original_destination()
    }
}

fn header<'a>(fields: &[Header<'a>], name: &str) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value)
}

fn check_fields(fields: &[Header<'_>], protocol: Upgrade) -> Result<(), TransportError> {
    for name in [
        "Host",
        "Upgrade",
        "Connection",
        "Content-Length",
        KEY,
        VERSION,
        PROTOCOL,
        "Sec-WebSocket-Accept",
    ] {
        if fields
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .nth(1)
            .is_some()
        {
            return Err(Invalid("duplicate HTTP upgrade header"));
        }
    }
    if header(fields, "Transfer-Encoding").is_some()
        || header(fields, "Content-Length").is_some_and(|v| v != b"0")
    {
        return Err(Invalid("unexpected HTTP body"));
    }
    let connection = header(fields, "Connection").unwrap_or_default();
    let upgrade = header(fields, "Upgrade").unwrap_or_default();
    let matches = |value: &[u8], token: &[u8]| match protocol {
        Upgrade::HttpUpgrade => value.eq_ignore_ascii_case(token),
        Upgrade::WebSocket => value
            .split(|b| *b == b',')
            .any(|v| v.trim_ascii().eq_ignore_ascii_case(token)),
    };
    if !matches(connection, b"upgrade") || !matches(upgrade, b"websocket") {
        return Err(Invalid("missing Connection: Upgrade or Upgrade: websocket"));
    }
    Ok(())
}

fn check_response(
    head: &[u8],
    protocol: Upgrade,
    request: Option<&Request>,
) -> Result<(), TransportError> {
    let mut fields = [EMPTY_HEADER; MAX_FIELDS];
    let mut reply = httparse::Response::new(&mut fields);
    if reply.parse(head) != Ok(httparse::Status::Complete(head.len())) {
        return Err(Invalid("malformed HTTP/1.1 response"));
    }
    let code = reply.code.ok_or(Invalid("missing status"))?;
    if code != 101 {
        return Err(HttpStatus(code));
    }
    if reply.version != Some(1) {
        return Err(Invalid("expected an HTTP/1.1 response"));
    }
    check_fields(reply.headers, protocol)?;
    if protocol == Upgrade::HttpUpgrade {
        if reply.reason != Some("Switching Protocols") {
            return Err(Invalid("expected 101 Switching Protocols"));
        }
        // Go ConnRF does not require or check Sec-WebSocket-Accept.
        return Ok(());
    }
    let request = request.ok_or(Invalid("missing WebSocket request"))?;
    let accept = headers::accept_key(request.key.as_bytes());
    if header(reply.headers, "Sec-WebSocket-Accept") != Some(accept.as_bytes()) {
        return Err(Invalid("bad Sec-WebSocket-Accept"));
    }
    if header(reply.headers, "Sec-WebSocket-Extensions").is_some() {
        return Err(Invalid("unsolicited WebSocket extensions"));
    }
    if let Some(selected) = header(reply.headers, PROTOCOL)
        && !request
            .protocol
            .as_ref()
            .is_some_and(|list| list.split(',').any(|s| s.trim().as_bytes() == selected))
    {
        return Err(Invalid("unsolicited WebSocket protocol"));
    }
    Ok(())
}

struct Reply {
    response: String,
    early: Vec<u8>,
    peer: Option<SocketAddr>,
}

fn check_request(head: &[u8], settings: &Settings) -> Result<Reply, TransportError> {
    let mut fields = [EMPTY_HEADER; MAX_FIELDS];
    let mut req = httparse::Request::new(&mut fields);
    if req.parse(head) != Ok(httparse::Status::Complete(head.len()))
        || req.method != Some("GET")
        || req.version != Some(1)
    {
        return Err(Invalid("expected HTTP/1.1 GET"));
    }
    let host = header(req.headers, "Host")
        .and_then(|v| str::from_utf8(v).ok())
        .and_then(headers::authority)
        .ok_or(Invalid("missing or invalid Host"))?;
    let path = req
        .path
        .filter(|p| p.starts_with('/'))
        .ok_or(Invalid("invalid request target"))?;
    let path = percent_decode_str(path.split('?').next().unwrap_or_default())
        .decode_utf8()
        .map_err(|_| Invalid("invalid HTTP path"))?;
    let expected = match settings.protocol {
        Upgrade::WebSocket => settings.path.split('?').next().unwrap_or_default(),
        Upgrade::HttpUpgrade => &settings.path,
    };
    if path != expected
        || (!settings.host.is_empty()
            && !headers::authority(&settings.host)
                .is_some_and(|h| host.host().eq_ignore_ascii_case(h.host())))
    {
        return Err(HttpStatus(404));
    }
    check_fields(req.headers, settings.protocol)?;
    for (name, value) in &settings.headers {
        let mut values = req
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        if values.next().map(|h| h.value) != Some(value.trim_matches([' ', '\t']).as_bytes())
            || values.next().is_some()
        {
            return Err(HttpStatus(404));
        }
    }
    let key = header(req.headers, KEY).unwrap_or_default();
    if settings.protocol == Upgrade::WebSocket
        && (header(req.headers, VERSION) != Some(b"13")
            || !str::from_utf8(key)
                .ok()
                .and_then(|s| base64::STANDARD.decode(s).ok())
                .is_some_and(|v| v.len() == 16))
    {
        return Err(Invalid("invalid WebSocket key or version"));
    }
    let mut response = String::from(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
    );
    if !key.is_empty() {
        response.push_str(&format!(
            "Sec-WebSocket-Accept: {}\r\n",
            headers::accept_key(key)
        ));
    }
    let mut early = Vec::new();
    if settings.protocol == Upgrade::WebSocket
        && let Some(s) = header(req.headers, PROTOCOL).and_then(|v| str::from_utf8(v).ok())
        && let Ok(data) =
            base64::URL_SAFE_NO_PAD.decode(&s.replace('+', "-").replace('/', "_").replace('=', ""))
        && !data.is_empty()
    {
        early = data;
        response.push_str(&format!("{PROTOCOL}: {s}\r\n"));
    }
    response.push_str("\r\n");
    let peer = forwarded(req.headers, &settings.trusted_xff);
    Ok(Reply {
        response,
        early,
        peer,
    })
}

fn forwarded(fields: &[Header<'_>], trusted: &[String]) -> Option<SocketAddr> {
    if !trusted.iter().any(|name| header(fields, name).is_some()) {
        return None;
    }
    let value = str::from_utf8(header(fields, "X-Forwarded-For")?).ok()?;
    let ip = value.split(',').next()?.trim().parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(ip, 0))
}
