use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use hyper::body::{Body, Frame, SizeHint};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, mpsc, oneshot},
    time::{Instant, Sleep, sleep},
};
use tokio_util::sync::{DropGuard, WaitForCancellationFutureOwned};
use xrustcore_session::CancellationToken;

use super::{
    Range, browser, http3,
    session::{Binding, Queue, Upload},
};
use crate::{
    AsyncStream, BoxStream, StreamAddr, TransportError, http_common::Metadata, tls::TlsInfo,
};

type Cancel = Pin<Box<WaitForCancellationFutureOwned>>;

pub(super) struct Write {
    pub bytes: Bytes,
    pub done: oneshot::Sender<Result<(), TransportError>>,
}

/// Read directly from the HTTP stream so that application reads return
/// receive credit to the peer. Neither backend needs a body relay queue.
pub(super) enum Incoming {
    Hyper(hyper::body::Incoming),
    H2(xrustcore_util::http::h2::Incoming),
    H3(Box<http3::Body>),
}

impl Incoming {
    pub(super) fn length(&self) -> Option<u64> {
        match self {
            Self::Hyper(body) => body.size_hint().exact(),
            Self::H2(body) => body.size_hint().exact(),
            Self::H3(body) => body.remaining,
        }
    }

    pub(super) fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        match self {
            Self::H3(body) => body.poll_data(cx),
            Self::H2(body) => body.poll_data(cx).map(Option::transpose),
            Self::Hyper(body) => match ready!(Pin::new(body).poll_frame(cx)) {
                Some(Ok(frame)) => Poll::Ready(Ok(Some(frame.into_data().unwrap_or_default()))),
                Some(Err(e)) => Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
                None => Poll::Ready(Ok(None)),
            },
        }
    }
}

/// Each driver pulls one frame at a time, with its own HTTP flow control. The
/// long-lived stream-up response is padding only and never feeds AsyncRead.
pub(super) enum Outgoing {
    Fixed(Bytes),
    Stream {
        rx: mpsc::Receiver<Write>,
        _binding: Option<Binding>,
        cancelled: Cancel,
    },
    Padding {
        timer: Option<Pin<Box<Sleep>>>,
        period: Duration,
        size: Range,
        end: Cancel,
    },
}

impl Outgoing {
    pub(super) fn channel(
        rx: mpsc::Receiver<Write>,
        binding: Option<Binding>,
        cancel: CancellationToken,
    ) -> Self {
        Self::Stream {
            rx,
            _binding: binding,
            cancelled: Box::pin(cancel.cancelled_owned()),
        }
    }

    pub(super) fn padding(size: Range, seconds: usize, end: CancellationToken) -> Self {
        Self::Padding {
            timer: (seconds != 0).then(|| Box::pin(sleep(Duration::ZERO))),
            period: Duration::from_secs(seconds as u64),
            size,
            end: Box::pin(end.cancelled_owned()),
        }
    }
}

impl Body for Outgoing {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let bytes = match self.get_mut() {
            Self::Fixed(bytes) if bytes.is_empty() => return Poll::Ready(None),
            Self::Fixed(bytes) => std::mem::take(bytes),
            Self::Stream { rx, cancelled, .. } => {
                if cancelled.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Some(Err(io::ErrorKind::ConnectionAborted.into())));
                }
                let Some(write) = ready!(rx.poll_recv(cx)) else {
                    return Poll::Ready(None);
                };
                let _ = write.done.send(Ok(()));
                write.bytes
            }
            Self::Padding {
                timer,
                period,
                size,
                end,
            } => {
                if end.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                let Some(timer) = timer else {
                    return Poll::Pending;
                };
                ready!(timer.as_mut().poll(cx));
                timer.as_mut().reset(Instant::now() + *period);
                Bytes::from(vec![b'X'; size.pick()])
            }
        };
        Poll::Ready(Some(Ok(Frame::data(bytes))))
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Fixed(bytes) if bytes.is_empty())
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Fixed(bytes) => SizeHint::with_exact(bytes.len() as u64),
            _ => SizeHint::default(),
        }
    }
}

pub(super) enum Source {
    Http(Incoming),
    Browser(BoxStream),
    BrowserResponse(browser::Response),
    Split(Queue),
    End,
}

pub(super) struct Stream {
    metadata: Arc<Metadata>,
    peer: Option<StreamAddr>,
    source: Source,
    pending: Bytes,
    budget: Option<OwnedSemaphorePermit>,
    sender: Option<mpsc::Sender<Write>>,
    flushing: Option<oneshot::Receiver<Result<(), TransportError>>>,
    max_write: usize,
    read_cancel: Cancel,
    write_cancel: Cancel,
    cancel: CancellationToken,
    _client: Option<DropGuard>,
    pub(super) browser_upload: Option<browser::Upload>,
}

impl Stream {
    fn abort(&mut self) -> io::Error {
        self.source = Source::End;
        self.pending = Bytes::new();
        self.budget = None;
        self.sender = None;
        self.flushing = None;
        self.browser_error(io::ErrorKind::ConnectionAborted)
    }

    fn browser_error(&self, fallback: io::ErrorKind) -> io::Error {
        self.browser_upload
            .as_ref()
            .and_then(browser::Upload::error)
            .unwrap_or_else(|| fallback.into())
    }

    pub(super) fn new(
        metadata: Arc<Metadata>,
        peer: Option<StreamAddr>,
        source: Source,
        sender: mpsc::Sender<Write>,
        max_write: usize,
        cancel: CancellationToken,
        client: bool,
    ) -> Self {
        Self {
            metadata,
            peer,
            source,
            pending: Bytes::new(),
            budget: None,
            sender: Some(sender),
            flushing: None,
            max_write,
            // split() may give the halves different wakers.
            read_cancel: Box::pin(cancel.clone().cancelled_owned()),
            write_cancel: Box::pin(cancel.clone().cancelled_owned()),
            cancel: cancel.clone(),
            _client: client.then(|| cancel.drop_guard()),
            browser_upload: None,
        }
    }
}

impl AsyncStream for Stream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.peer.clone().or_else(|| self.metadata.peer.clone()))
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.metadata.local.clone())
    }
    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.metadata.tls_info()
    }
    fn original_destination(&self) -> Option<xrustcore_net::Destination> {
        self.metadata.original.clone()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.cancel.is_cancelled() || this.read_cancel.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(this.abort()));
        }
        while this.pending.is_empty() {
            match &mut this.source {
                Source::Http(body) => match ready!(body.poll_data(cx)) {
                    Ok(Some(data)) => this.pending = data,
                    Err(e) => {
                        this.source = Source::End;
                        return Poll::Ready(Err(e));
                    }
                    Ok(None) => this.source = Source::End,
                },
                Source::Browser(stream) => return Pin::new(stream).poll_read(cx, buf),
                Source::BrowserResponse(body) => match ready!(body.poll_data(cx)) {
                    Some(data) => this.pending = data,
                    None => {
                        this.source = Source::End;
                        if let Some(error) = this
                            .browser_upload
                            .as_ref()
                            .and_then(browser::Upload::error)
                        {
                            return Poll::Ready(Err(error));
                        }
                    }
                },
                Source::Split(queue) => match ready!(queue.poll_next(cx))? {
                    Upload::Packet(_, packet) => {
                        this.pending = packet.bytes;
                        this.budget = Some(packet.budget);
                    }
                    Upload::Stream(body) => this.source = Source::Http(body),
                },
                Source::End => return Poll::Ready(Ok(())),
            }
        }
        let n = this.pending.len().min(buf.remaining());
        buf.put_slice(&this.pending[..n]);
        this.pending.advance(n);
        if this.pending.is_empty() {
            this.budget = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Keep at most one unconsumed write. Packet mode acknowledges it only
        // after the entire HTTP response; streaming modes on hyper body pull.
        ready!(self.as_mut().poll_flush(cx))?;
        let sender = self
            .sender
            .as_ref()
            .ok_or_else(|| self.browser_error(io::ErrorKind::BrokenPipe))?;
        let n = self.max_write.min(buf.len());
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let (done, ack) = oneshot::channel();
        sender
            .try_send(Write {
                bytes: Bytes::copy_from_slice(&buf[..n]),
                done,
            })
            .map_err(|_| self.browser_error(io::ErrorKind::BrokenPipe))?;
        self.flushing = Some(ack);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(ack) = &mut self.flushing
            && let Poll::Ready(result) = Pin::new(ack).poll(cx)
        {
            self.flushing = None;
            result
                .map_err(|_| self.browser_error(io::ErrorKind::BrokenPipe))?
                .map_err(io::Error::other)?;
            return Poll::Ready(Ok(()));
        }
        if self.cancel.is_cancelled() || self.write_cancel.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(self.abort()));
        }
        if self.flushing.is_some() {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.sender.is_some() {
            ready!(self.as_mut().poll_flush(cx))?;
            self.sender = None;
        }
        if let Some(upload) = &mut self.browser_upload
            && let Some(shutdown) = &mut upload.shutdown
        {
            let result = Pin::new(shutdown).poll(cx);
            match result {
                Poll::Ready(Ok(())) => upload.shutdown = None,
                Poll::Ready(Err(_)) => {
                    upload.shutdown = None;
                    return Poll::Ready(Err(self.browser_error(io::ErrorKind::BrokenPipe)));
                }
                Poll::Pending => {
                    if self.write_cancel.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(self.abort()));
                    }
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}
