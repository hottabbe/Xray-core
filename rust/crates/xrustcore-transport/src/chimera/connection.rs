use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use futures_util::stream::BoxStream as ByteStream;
use hyper::body::{Body, Frame, SizeHint};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, Take},
    sync::{mpsc, oneshot},
    time::{Sleep, sleep},
};
use tokio_util::sync::WaitForCancellationFutureOwned;
use xrustcore_session::CancellationToken;

use super::{h2::Incoming, traffic::Reservation};
use crate::{AsyncStream, BoxStream, StreamAddr, http_common::Metadata, tls::TlsInfo};

const DATA: usize = (16 << 10) - 9;
const DELAY: Duration = Duration::from_millis(1);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(250);
type Cancel = Pin<Box<WaitForCancellationFutureOwned>>;

/// Metadata and cancellation belong to the logical stream, never to the
/// pooled socket. Separate waiters support independently polled halves.
struct Connection<S> {
    io: S,
    meta: Arc<Metadata>,
    peer: Option<StreamAddr>,
    read_cancel: Cancel,
    write_cancel: Cancel,
    _reservation: Option<Reservation>,
}

pub(super) fn connection(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    meta: Arc<Metadata>,
    peer: Option<StreamAddr>,
    cancel: CancellationToken,
    reservation: Option<Reservation>,
) -> BoxStream {
    Box::new(Connection {
        io,
        meta,
        peer,
        read_cancel: Box::pin(cancel.clone().cancelled_owned()),
        write_cancel: Box::pin(cancel.cancelled_owned()),
        _reservation: reservation,
    })
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for Connection<S> {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.peer.clone().or_else(|| self.meta.peer.clone()))
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.meta.local.clone())
    }
    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.meta.tls_info()
    }
    fn original_destination(&self) -> Option<xrustcore_net::Destination> {
        self.meta.original.clone()
    }
}

fn check(cancel: &mut Cancel, cx: &mut Context<'_>) -> io::Result<()> {
    if cancel.as_mut().poll(cx).is_ready() {
        Err(io::ErrorKind::ConnectionAborted.into())
    } else {
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Connection<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        check(&mut self.read_cancel, cx)?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Connection<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        check(&mut self.write_cancel, cx)?;
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        check(&mut self.write_cancel, cx)?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        check(&mut self.write_cancel, cx)?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

type Write = (Bytes, oneshot::Sender<()>);

pub(super) struct Writer {
    tx: Option<mpsc::Sender<Write>>,
    pending: Option<oneshot::Receiver<()>>,
    shutdown: Option<Pin<Box<Sleep>>>,
    cancel: CancellationToken,
}

impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().poll_flush(cx))?;
        let tx = self.tx.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        let n = buf.len().min(DATA);
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let (done, pending) = oneshot::channel();
        tx.try_send((Bytes::copy_from_slice(&buf[..n]), done))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.pending = Some(pending);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(ack) = &mut self.pending {
            let result = ready!(Pin::new(ack).poll(cx));
            self.pending = None;
            result.map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx.is_none() {
            return Poll::Ready(Ok(()));
        }
        if self.as_mut().poll_flush(cx)?.is_pending() {
            let timer = self
                .shutdown
                .get_or_insert_with(|| Box::pin(sleep(CLOSE_TIMEOUT)));
            ready!(timer.as_mut().poll(cx));
            self.cancel.cancel();
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}

enum Pending {
    First(Bytes),
    Combined(BytesMut),
}

impl Pending {
    fn is_empty(&self) -> bool {
        match self {
            Self::First(bytes) => bytes.is_empty(),
            Self::Combined(bytes) => bytes.is_empty(),
        }
    }

    fn take(&mut self) -> Bytes {
        match self {
            Self::First(bytes) => std::mem::take(bytes),
            Self::Combined(bytes) => bytes.split().freeze(),
        }
    }

    fn append(&mut self, next: &[u8]) {
        match self {
            Self::First(bytes) => {
                let mut combined = BytesMut::from(std::mem::take(bytes));
                combined.extend_from_slice(next);
                *self = Self::Combined(combined);
            }
            Self::Combined(bytes) => bytes.extend_from_slice(next),
        }
    }
}

pub(super) struct Frames {
    rx: mpsc::Receiver<Write>,
    pending: Pending,
    timer: Option<Pin<Box<Sleep>>>,
    upload: bool,
    bulk: bool,
    cancel: CancellationToken,
    cancelled: Cancel,
    cancel_on_drop: bool,
}

impl Drop for Frames {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.cancel.cancel();
        }
    }
}

pub(super) fn pipe(upload: bool, cancel: CancellationToken) -> (Writer, Frames) {
    let (tx, rx) = mpsc::channel(1);
    let writer = Writer {
        tx: Some(tx),
        pending: None,
        shutdown: None,
        cancel: cancel.clone(),
    };
    let frames = Frames {
        rx,
        pending: Pending::First(Bytes::new()),
        timer: None,
        upload,
        bulk: false,
        cancel_on_drop: true,
        cancelled: Box::pin(cancel.clone().cancelled_owned()),
        cancel,
    };
    (writer, frames)
}

impl Frames {
    /// Once the send half belongs to h2, a peer reset is observed by
    /// RecvStream as well. In particular NO_ERROR after END_STREAM must
    /// leave already buffered response DATA readable (RFC 9113 §8.1).
    pub(super) fn managed_by_h2(&mut self) {
        self.cancel_on_drop = false;
    }

    pub(super) fn cancelled(&mut self, cx: &mut Context<'_>) -> bool {
        self.cancelled.as_mut().poll(cx).is_ready()
    }

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        if self.cancelled(cx) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        loop {
            if let Pending::Combined(bytes) = &mut self.pending
                && bytes.len() >= DATA
            {
                self.timer = None;
                return Poll::Ready(Ok(Some(bytes.split_to(DATA).freeze())));
            }
            if !self.pending.is_empty() {
                let timer = self.timer.get_or_insert_with(|| Box::pin(sleep(DELAY)));
                if timer.as_mut().poll(cx).is_ready() {
                    self.timer = None;
                    return Poll::Ready(Ok(Some(self.pending.take())));
                }
            }
            let Some((bytes, done)) = ready!(self.rx.poll_recv(cx)) else {
                self.cancel_on_drop = false;
                return Poll::Ready(Ok((!self.pending.is_empty()).then(|| self.pending.take())));
            };
            let _ = done.send(());
            // Only upload keeps coalescing short tails after a full frame.
            self.bulk |= self.upload && bytes.len() >= 4096;
            if self.pending.is_empty() {
                if bytes.len() == DATA || (!self.bulk && bytes.len() < 4096) {
                    return Poll::Ready(Ok(Some(bytes)));
                }
                // The writer's buffer already owns this first portion.
                self.pending = Pending::First(bytes);
            } else {
                self.pending.append(&bytes);
            }
        }
    }
}

pub(super) fn post(
    input: Incoming,
    meta: Arc<Metadata>,
    peer: Option<StreamAddr>,
    cancel: CancellationToken,
) -> (BoxStream, Outgoing) {
    let (writer, frames) = pipe(false, cancel.clone());
    (
        connection(tokio::io::join(input, writer), meta, peer, cancel, None),
        Outgoing::Stream(frames),
    )
}

pub(super) fn client_stream(
    input: Incoming,
    writer: Writer,
    meta: Arc<Metadata>,
    cancel: CancellationToken,
    reservation: Reservation,
) -> BoxStream {
    connection(
        tokio::io::join(input, writer),
        meta,
        None,
        cancel,
        Some(reservation),
    )
}

pub(super) enum Outgoing {
    Fixed(Bytes),
    Stream(Frames),
    File(Take<tokio::fs::File>),
    Multipart(ByteStream<'static, io::Result<Bytes>>, u64),
}

impl Outgoing {
    pub(super) fn file(file: std::fs::File, size: u64) -> Self {
        Self::File(tokio::fs::File::from_std(file).take(size))
    }
}

impl Body for Outgoing {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let bytes = match &mut *self {
            Self::Fixed(bytes) if bytes.is_empty() => None,
            Self::Fixed(bytes) => Some(std::mem::take(bytes)),
            Self::Stream(frames) => ready!(frames.poll_data(cx))?,
            Self::File(file) if file.limit() == 0 => None,
            Self::File(file) => {
                let mut buf = vec![0; DATA];
                let mut read = ReadBuf::new(&mut buf);
                ready!(Pin::new(file).poll_read(cx, &mut read))?;
                let n = read.filled().len();
                if n == 0 {
                    return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
                }
                buf.truncate(n);
                Some(Bytes::from(buf))
            }
            Self::Multipart(stream, remaining) => {
                let Some(bytes) = ready!(stream.as_mut().poll_next(cx)) else {
                    return Poll::Ready(None);
                };
                let bytes = bytes?;
                *remaining -= bytes.len() as u64;
                Some(bytes)
            }
        };
        Poll::Ready(bytes.map(|b| Ok(Frame::data(b))))
    }

    fn is_end_stream(&self) -> bool {
        self.size_hint().exact() == Some(0)
    }
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Fixed(b) => SizeHint::with_exact(b.len() as u64),
            Self::Stream(_) => SizeHint::default(),
            Self::File(f) => SizeHint::with_exact(f.limit()),
            Self::Multipart(_, remaining) => SizeHint::with_exact(*remaining),
        }
    }
}
