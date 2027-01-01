//! h3-quinn doesn't expose `SendStream::stopped()`. A GET can be idle
//! indefinitely while other requests keep the connection alive. Observe
//! STOP_SENDING even then, without polling or sending periodic DATA frames.
//! Keep accepted receive streams directly accessible too, so stopping uploads
//! works even while a read is pending. h3-quinn owns the control streams.

use std::{
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use futures_util::{FutureExt, StreamExt, future::BoxFuture, stream};
use h3::{
    error::Code,
    quic::{
        self, ConnectionErrorIncoming as ConnectionError, OpenStreams,
        StreamErrorIncoming as Error, StreamId, WriteBuf,
    },
};
use quinn::{RecvStream, SendStream, VarInt};
use tokio::sync::mpsc;

pub(crate) type Stopped = BoxFuture<'static, ()>;
type Accepted = Result<Bidi, quinn::ConnectionError>;

pub(crate) struct Connection {
    conn: quinn::Connection,
    control: h3_quinn::Connection,
    incoming: stream::BoxStream<'static, Accepted>,
    stops: mpsc::Sender<Stopped>,
}

pub(crate) fn observe(conn: quinn::Connection) -> (Connection, mpsc::Receiver<Stopped>) {
    // Each successful http.accept() consumes exactly one bidirectional
    // stream. Pass its cancellation future alongside the opaque resolver.
    let (tx, rx) = mpsc::channel(1);
    (Connection::new(conn, tx), rx)
}

impl Connection {
    fn new(conn: quinn::Connection, stops: mpsc::Sender<Stopped>) -> Self {
        let incoming = stream::unfold(conn.clone(), |conn| async {
            let next = conn.accept_bi().await.map(|(tx, rx)| Stream {
                tx,
                rx,
                prefix: None,
                pending: None,
            });
            Some((next, conn))
        });
        Self {
            control: h3_quinn::Connection::new(conn.clone()),
            conn,
            incoming: incoming.boxed(),
            stops,
        }
    }

    /// Once the application takes over QUIC accepts, keep driving h3 control
    /// streams and request completion on just the forwarded requests.
    pub(crate) fn handoff(
        &mut self,
        ready: impl Future<Output = ()> + Send + 'static,
    ) -> mpsc::Sender<Bidi> {
        let (tx, rx) = mpsc::channel(16);
        let direct = std::mem::replace(&mut self.incoming, stream::empty().boxed());
        let forwarded = stream::unfold(
            rx,
            |mut rx| async move { rx.recv().await.map(|s| (Ok(s), rx)) },
        );
        self.incoming = direct.take_until(ready).chain(forwarded).boxed();
        tx
    }
}

impl quic::Connection<Bytes> for Connection {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = Self;

    fn opener(&self) -> Self {
        Self::new(self.conn.clone(), self.stops.clone())
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionError>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.control, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionError>> {
        let Some(next) = ready!(self.incoming.poll_next_unpin(cx)) else {
            return Poll::Ready(Err(ConnectionError::InternalError(
                "QUIC accept ended".into(),
            )));
        };
        let stream = next.map_err(|e| ConnectionError::Undefined(Arc::new(e)))?;
        self.stops
            .try_send(stream.tx.stopped().map(drop).boxed())
            .map_err(|_| {
                ConnectionError::InternalError("missing HTTP/3 request resolver".into())
            })?;
        Poll::Ready(Ok(stream))
    }
}

impl OpenStreams<Bytes> for Connection {
    type BidiStream = Bidi;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(&mut self, _: &mut Context<'_>) -> Poll<Result<Self::BidiStream, Error>> {
        // HTTP/3 servers cannot initiate request streams.
        Poll::Ready(Err(Error::StreamTerminated {
            error_code: Code::H3_STREAM_CREATION_ERROR.value(),
        }))
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::SendStream, Error>> {
        self.control.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        OpenStreams::<Bytes>::close(&mut self.control, code, reason);
    }
}

pub(crate) struct Stream<T, R> {
    tx: T,
    rx: R,
    prefix: Option<Bytes>,
    pending: Option<WriteBuf<Bytes>>,
}

pub(crate) type Bidi = Stream<SendStream, RecvStream>;
pub(crate) type Read = Stream<(), RecvStream>;

impl Bidi {
    /// Return a classified HTTP request to h3, including its initial frame type.
    pub(crate) fn prefixed(tx: SendStream, rx: RecvStream, prefix: Bytes) -> Self {
        Self {
            tx,
            rx,
            prefix: Some(prefix),
            pending: None,
        }
    }
}

impl quic::BidiStream<Bytes> for Stream<SendStream, RecvStream> {
    type SendStream = Stream<SendStream, ()>;
    type RecvStream = Read;

    fn split(self) -> (Self::SendStream, Read) {
        (
            Stream {
                tx: self.tx,
                rx: (),
                prefix: None,
                pending: self.pending,
            },
            Stream {
                tx: (),
                rx: self.rx,
                prefix: self.prefix,
                pending: None,
            },
        )
    }
}

fn id(stream: quinn::StreamId) -> StreamId {
    u64::from(stream)
        .try_into()
        .expect("QUIC stream ID is a varint")
}

impl<T> quic::RecvStream for Stream<T, RecvStream> {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, Error>> {
        if let Some(prefix) = self.prefix.take() {
            return Poll::Ready(Ok(Some(prefix)));
        }
        // read_chunk is cancellation safe and stores the waker on the stream.
        pin!(self.rx.read_chunk(usize::MAX, true))
            .poll(cx)
            .map_ok(|chunk| chunk.map(|c| c.bytes))
            .map_err(|e| match e {
                quinn::ReadError::Reset(code) => Error::StreamTerminated {
                    error_code: code.into(),
                },
                _ => Error::Unknown(Box::new(e)),
            })
    }

    fn stop_sending(&mut self, code: u64) {
        let _ = self.rx.stop(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
    }

    fn recv_id(&self) -> StreamId {
        id(self.rx.id())
    }
}

impl<R> quic::SendStream<Bytes> for Stream<SendStream, R> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if let Some(buf) = &mut self.pending {
            while buf.has_remaining() {
                let n = ready!(Pin::new(&mut self.tx).poll_write(cx, buf.chunk())).map_err(
                    |e| match e {
                        quinn::WriteError::Stopped(code) => Error::StreamTerminated {
                            error_code: code.into(),
                        },
                        _ => Error::Unknown(Box::new(e)),
                    },
                )?;
                buf.advance(n);
            }
            self.pending = None;
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<D: Into<WriteBuf<Bytes>>>(&mut self, data: D) -> Result<(), Error> {
        if self.pending.is_some() {
            return Err(Error::Unknown("unflushed HTTP/3 frame".into()));
        }
        self.pending = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(self.tx.finish().map_err(|e| Error::Unknown(Box::new(e))))
    }

    fn reset(&mut self, code: u64) {
        let _ = self.tx.reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        id(self.tx.id())
    }
}
