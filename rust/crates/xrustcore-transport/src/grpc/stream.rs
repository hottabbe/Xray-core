use std::{
    io,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll, ready},
};

use bytes::{Bytes, BytesMut};
use h2::{Reason, RecvStream, SendStream, client::ResponseFuture};
use http::{HeaderMap, HeaderValue, StatusCode};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
};
use tokio_util::sync::WaitForCancellationFutureOwned;
use xrustcore_session::CancellationToken;

use super::{
    MESSAGE, Mode, STATUS,
    connection::{Connection, Data},
    identity, status, valid_content,
};
use crate::{AsyncStream, BoxStream, StreamAddr, TransportError, tls::TlsInfo};

enum Inbound {
    Headers(ResponseFuture),
    Body(RecvStream),
    End,
    Failed,
}

// split() may give each half a separate task and waker.
type Cancel = Pin<Box<WaitForCancellationFutureOwned>>;

enum Side {
    Client { read: Cancel, write: Cancel },
    Server,
    Cancelled,
}

pub(super) struct Stream {
    shared: Arc<Connection>,
    peer: Option<StreamAddr>,
    side: Side,
    mode: Mode,
    inbound: Inbound,
    wire: BytesMut,
    decoded: Bytes,
    send: Option<SendStream<Data>>,
    flushing: Option<oneshot::Receiver<()>>,
}

impl Stream {
    pub(super) fn client(
        shared: Arc<Connection>,
        mode: Mode,
        response: ResponseFuture,
        send: SendStream<Data>,
        cancel: &CancellationToken,
    ) -> BoxStream {
        let wait = || Box::pin(cancel.clone().cancelled_owned());
        Self::open(
            shared,
            mode,
            Inbound::Headers(response),
            send,
            None,
            Side::Client {
                read: wait(),
                write: wait(),
            },
        )
    }

    pub(super) fn server(
        shared: Arc<Connection>,
        mode: Mode,
        body: RecvStream,
        send: SendStream<Data>,
        peer: Option<StreamAddr>,
    ) -> BoxStream {
        Self::open(shared, mode, Inbound::Body(body), send, peer, Side::Server)
    }

    fn open(
        shared: Arc<Connection>,
        mode: Mode,
        inbound: Inbound,
        send: SendStream<Data>,
        peer: Option<StreamAddr>,
        side: Side,
    ) -> BoxStream {
        if matches!(side, Side::Client { .. }) {
            shared.active.fetch_add(1, Ordering::Relaxed);
        }
        Box::new(Self {
            shared,
            peer,
            mode,
            inbound,
            side,
            wire: BytesMut::new(),
            decoded: Bytes::new(),
            send: Some(send),
            flushing: None,
        })
    }

    fn end_inbound(&mut self, state: Inbound) {
        if matches!(self.side, Side::Client { .. })
            && matches!(self.inbound, Inbound::Headers(_) | Inbound::Body(_))
        {
            self.shared.active.fetch_sub(1, Ordering::Relaxed);
            self.shared.available.notify_waiters();
        }
        self.inbound = state;
    }

    fn check_cancel(&mut self, cx: &mut Context<'_>, reading: bool) -> io::Result<()> {
        match &mut self.side {
            Side::Server => return Ok(()),
            Side::Cancelled => {}
            Side::Client { read, write } => {
                let wait = if reading { read } else { write };
                if wait.as_mut().poll(cx).is_pending() {
                    return Ok(());
                }
                if let Some(mut send) = self.send.take() {
                    send.send_reset(Reason::CANCEL);
                }
                self.end_inbound(Inbound::Failed);
                self.side = Side::Cancelled;
            }
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            TransportError::Cancelled,
        ))
    }

    fn poll_message(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, TransportError>> {
        loop {
            match &mut self.inbound {
                Inbound::End => return Poll::Ready(Ok(None)),
                Inbound::Failed => return Poll::Ready(Err(TransportError::Grpc("stream failed"))),
                Inbound::Headers(response) => {
                    let res = ready!(Pin::new(response).poll(cx))?;
                    if res.status() != StatusCode::OK {
                        if res.headers().contains_key(STATUS) {
                            status(res.headers())?;
                        }
                        return Poll::Ready(Err(TransportError::HttpStatus(res.status().as_u16())));
                    }
                    if !valid_content(res.headers()) || !identity(res.headers()) {
                        return Poll::Ready(Err(TransportError::Grpc("invalid response headers")));
                    }
                    if res.headers().contains_key(STATUS) {
                        status(res.headers())?;
                        if !res.body().is_end_stream() {
                            return Poll::Ready(Err(TransportError::Grpc("premature grpc-status")));
                        }
                        self.end_inbound(Inbound::End);
                    } else {
                        self.inbound = Inbound::Body(res.into_body());
                    }
                }
                Inbound::Body(body) => {
                    while let Some(bytes) = self.mode.next(&mut self.wire)? {
                        if !bytes.is_empty() {
                            return Poll::Ready(Ok(Some(bytes)));
                        }
                    }
                    if let Some(data) = ready!(body.poll_data(cx)) {
                        let data = data?;
                        // Release progressively: a single gRPC message can be
                        // larger than both HTTP/2 flow-control windows.
                        self.wire.extend_from_slice(&data);
                        body.flow_control().release_capacity(data.len())?;
                        continue;
                    }
                    if !self.wire.is_empty() {
                        return Poll::Ready(Err(TransportError::GrpcTruncated));
                    }
                    let trailers = ready!(body.poll_trailers(cx))?;
                    if matches!(self.side, Side::Client { .. }) {
                        status(&trailers.ok_or(TransportError::Grpc("missing trailers"))?)?;
                    }
                    self.end_inbound(Inbound::End);
                }
            }
        }
    }

    fn finish(&mut self, error: Option<&TransportError>) -> io::Result<()> {
        let Some(mut send) = self.send.take() else {
            return Ok(());
        };
        if matches!(self.side, Side::Client { .. }) {
            let end = Data::new(Bytes::new(), self.shared.clone(), None);
            send.send_data(end, true).map_err(h2_error)
        } else {
            let mut trailers = HeaderMap::new();
            let (code, message) = match error {
                None => ("0", None),
                Some(TransportError::GrpcStatus { code: 8, .. }) => {
                    ("8", Some("message exceeds 4 MiB"))
                }
                Some(_) => ("13", Some("malformed request stream")),
            };
            trailers.insert(STATUS, HeaderValue::from_static(code));
            if let Some(message) = message {
                trailers.insert(MESSAGE, HeaderValue::from_static(message));
            }
            send.send_trailers(trailers).map_err(h2_error)
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if matches!(self.side, Side::Server) {
            let _ = self.finish(None);
        }
        self.end_inbound(Inbound::End);
    }
}

impl AsyncStream for Stream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self
            .peer
            .clone()
            .or_else(|| self.shared.metadata.peer.clone()))
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.shared.metadata.local.clone())
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.shared.metadata.tls_info()
    }
    fn original_destination(&self) -> Option<xrustcore_net::Destination> {
        self.shared.metadata.original.clone()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.check_cancel(cx, true)?;
        if self.decoded.is_empty() {
            match ready!(self.poll_message(cx)) {
                Ok(Some(bytes)) => self.decoded = bytes,
                Ok(None) => return Poll::Ready(Ok(())),
                Err(error) => {
                    self.end_inbound(Inbound::Failed);
                    if matches!(self.side, Side::Server) {
                        let _ = self.finish(Some(&error));
                    }
                    let kind = match error {
                        TransportError::Http2(_) => io::ErrorKind::ConnectionReset,
                        TransportError::GrpcTruncated => io::ErrorKind::UnexpectedEof,
                        _ => io::ErrorKind::InvalidData,
                    };
                    return Poll::Ready(Err(io::Error::new(kind, error)));
                }
            }
        }
        let n = buf.remaining().min(self.decoded.len());
        buf.put_slice(&self.decoded.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_cancel(cx, false)?;
        let send = this.send.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        let n = buf.len().min(this.mode.chunk_size());
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        // A message may exceed the current window. Allow at most one such
        // message beyond the assigned capacity; h2 fragments it into DATA.
        send.reserve_capacity(n + 64);
        while send.capacity() == 0 {
            ready!(send.poll_capacity(cx))
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(h2_error)?;
        }
        let bytes = this.mode.encode(&buf[..n]);
        let (done, flushed) = oneshot::channel();
        let data = Data::new(bytes, this.shared.clone(), Some(done));
        send.send_data(data, false).map_err(h2_error)?;
        send.reserve_capacity(0);
        // DATA is ordered within an RPC; only its last completion is needed.
        this.flushing = Some(flushed);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_cancel(cx, false)?;
        if let Some(done) = &mut self.flushing {
            let result = ready!(Pin::new(done).poll(cx));
            self.flushing = None;
            result.map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Poll::Ready(self.finish(None))
    }
}

fn h2_error(e: h2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, TransportError::Http2(e))
}
