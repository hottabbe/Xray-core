//! HTTP/3 framing only. SplitHTTP request construction, routing, queues and
//! the lifetime of a GET binding are shared with the Hyper transports.

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use futures_util::{StreamExt, stream::FuturesUnordered};
use h3::{client, error::Code, server};
use http::{HeaderMap, Request, Response, StatusCode, Version, header};
use hyper::body::Body as _;
use tokio::{
    sync::Notify,
    time::{Instant, timeout, timeout_at},
};

use super::{
    client::Reply,
    server::{HEADER_TIMEOUT, Server},
    stream::{Incoming, Outgoing},
};
use crate::{
    TransportError,
    http_common::Metadata,
    quic::{self, http3 as accept},
};

type Sender = client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type ClientRecv = client::RequestStream<h3_quinn::RecvStream, Bytes>;
type ServerRecv = server::RequestStream<accept::Read, Bytes>;

enum Recv {
    // Dropping the last SendRequest closes the connection, even with live
    // request streams. Keep a handle across pool eviction and xmux rotation.
    Client { rx: ClientRecv, _sender: Sender },
    Server(ServerRecv),
}

pub(super) struct Body {
    stream: Recv,
    pub(super) remaining: Option<u64>,
}

fn field_length(headers: &HeaderMap) -> io::Result<Option<u64>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    if [
        "connection",
        "transfer-encoding",
        "keep-alive",
        "proxy-connection",
        "upgrade",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
        || headers
            .get_all(header::TE)
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"trailers"))
    {
        return Err(invalid());
    }
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || !value.as_bytes().iter().all(u8::is_ascii_digit) {
        return Err(invalid());
    }
    value
        .to_str()
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Some)
        .ok_or_else(invalid)
}

fn bytes(mut data: impl Buf) -> Bytes {
    data.copy_to_bytes(data.remaining())
}

impl Body {
    pub(super) fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        let chunk = match &mut self.stream {
            Recv::Client { rx, .. } => ready!(rx.poll_recv_data(cx)).map(|d| d.map(bytes)),
            Recv::Server(rx) => ready!(rx.poll_recv_data(cx)).map(|d| d.map(bytes)),
        }
        .map_err(io::Error::other)?;
        if let Some(remaining) = &mut self.remaining {
            match &chunk {
                Some(data) => {
                    *remaining = remaining
                        .checked_sub(data.len() as u64)
                        .ok_or(io::ErrorKind::InvalidData)?
                }
                None if *remaining != 0 => {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                None => {}
            }
        }
        Poll::Ready(Ok(chunk))
    }
}

// For force-brutal share one application-byte pacer across all requests
// on this QUIC connection. BBR and Reno pass the entire chunk through.
async fn paced(rate: &quic::Rate, data: &mut Bytes) -> io::Result<Bytes> {
    let mut delay = None;
    let n = poll_fn(|cx| rate.write(cx, &mut delay, data.len(), |_, n| Poll::Ready(Ok(n)))).await?;
    Ok(data.split_to(n))
}

#[derive(Clone)]
pub(super) struct Channel {
    sender: Sender,
    conn: quinn::Connection,
    rate: Arc<quic::Rate>,
}

impl Channel {
    pub(super) async fn open(link: quic::Connected) -> Result<Self, TransportError> {
        let (mut driver, sender) = client::builder()
            .send_grease(false)
            .max_field_section_size(128 * 1024)
            .build(h3_quinn::Connection::new(link.conn.clone()))
            .await?;
        tokio::spawn(async move { driver.wait_idle().await });
        Ok(Self {
            sender,
            conn: link.conn,
            rate: link.rate,
        })
    }

    pub(super) fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    pub(super) async fn start(&mut self, req: Request<Outgoing>) -> Result<Reply, TransportError> {
        let (mut parts, body) = req.into_parts();
        parts.version = Version::HTTP_3;
        if let Outgoing::Fixed(data) = &body
            && !data.is_empty()
        {
            parts
                .headers
                .insert(header::CONTENT_LENGTH, data.len().into());
        }
        let stream = self
            .sender
            .send_request(Request::from_parts(parts, ()))
            .await?;
        let (mut tx, mut rx) = stream.split();
        match body {
            Outgoing::Fixed(mut data) => {
                while !data.is_empty() {
                    tx.send_data(paced(&self.rate, &mut data).await?).await?;
                }
                tx.finish().await?;
            }
            Outgoing::Stream {
                mut rx, cancelled, ..
            } => {
                // Upload and response headers are independent. In particular
                // the stream-up POST response may wait for application data.
                let channel = self.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = cancelled => tx.stop_stream(Code::H3_REQUEST_CANCELLED),
                        _ = channel.conn.closed() => (),
                        result = async {
                            while let Some(mut write) = rx.recv().await {
                                while !write.bytes.is_empty() {
                                    tx.send_data(paced(&channel.rate, &mut write.bytes).await?).await?;
                                }
                                let _ = write.done.send(Ok(()));
                            }
                            tx.finish().await?;
                            Ok::<_, TransportError>(())
                        } => if result.is_err() { tx.stop_stream(Code::H3_REQUEST_CANCELLED) },
                    }
                });
            }
            Outgoing::Padding { .. } => {
                return Err(TransportError::InvalidConfig("XHTTP padding request"));
            }
        }
        let sender = self.sender.clone();
        Ok(Box::pin(async move {
            let response = rx.recv_response().await?;
            let remaining = field_length(response.headers())?;
            Ok(response.map(|_| {
                Incoming::H3(Box::new(Body {
                    stream: Recv::Client {
                        rx,
                        _sender: sender,
                    },
                    remaining,
                }))
            }))
        }))
    }
}

impl Server {
    pub(super) async fn serve_h3(
        self: Arc<Self>,
        link: quic::Connected,
        deadline: Instant,
    ) -> Result<(), TransportError> {
        let metadata = Arc::new(Metadata::from_quic(&link));
        let mut builder = server::builder();
        builder
            .send_grease(false)
            .max_field_section_size(self.settings.max_headers as u64);
        let (transport, mut stops) = accept::observe(link.conn.clone());
        let mut http = timeout_at(deadline, builder.build(transport))
            .await
            .map_err(|_| TransportError::TimedOut(HEADER_TIMEOUT))??;
        let started = Notify::new();
        let mut requests = FuturesUnordered::new();
        let mut first = true;
        loop {
            tokio::select! {
                _ = link.conn.closed() => break,
                () = started.notified(), if first => first = false,
                () = tokio::time::sleep_until(deadline), if first => break,
                next = http.accept(), if requests.len() < 128 => {
                    let Some(resolver) = next? else { break };
                    let stopped = stops.try_recv().map_err(io::Error::other)?;
                    // Resolve headers concurrently: an incomplete POST must
                    // not stall the GET or unrelated streams on this socket.
                    let request = self.handle_h3(resolver, metadata.clone(), &link.rate, &started);
                    requests.push(async move {
                        tokio::select! {
                            () = stopped => (),
                            _ = request => (),
                        }
                    });
                }
                Some(_) = requests.next(), if !requests.is_empty() => (),
            }
        }
        Ok(())
    }

    async fn handle_h3(
        &self,
        resolver: server::RequestResolver<accept::Connection, Bytes>,
        metadata: Arc<Metadata>,
        rate: &quic::Rate,
        started: &Notify,
    ) -> Result<(), TransportError> {
        let (req, stream) = timeout(HEADER_TIMEOUT, resolver.resolve_request())
            .await
            .map_err(|_| TransportError::TimedOut(HEADER_TIMEOUT))??;
        // Opening a stream or sending only the frame type isn't a handshake.
        started.notify_one();
        let (mut tx, rx) = stream.split();
        let Ok(remaining) = field_length(req.headers()) else {
            let mut res = Response::new(());
            *res.status_mut() = StatusCode::BAD_REQUEST;
            tx.send_response(res).await?;
            tx.finish().await?;
            return Ok(());
        };
        let req = req.map(|_| {
            Incoming::H3(Box::new(Body {
                stream: Recv::Server(rx),
                remaining,
            }))
        });
        let (parts, mut body) = self.handle(req, metadata).await.into_parts();
        tx.send_response(Response::from_parts(parts, ())).await?;
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            let mut data = frame?.into_data().unwrap_or_default();
            while !data.is_empty() {
                tx.send_data(paced(rate, &mut data).await?).await?;
            }
        }
        tx.finish().await?;
        Ok(())
    }
}
