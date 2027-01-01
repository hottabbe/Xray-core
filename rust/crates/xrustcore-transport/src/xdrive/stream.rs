use std::{
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, mpsc, oneshot},
};
use tokio_util::sync::PollSender;
use xrustcore_session::CancellationToken;

use super::{PLACEHOLDER, Params, Store, drive, wal};
use crate::{AsyncStream, BoxStream, StreamAddr, TransportError};

pub(super) enum Command {
    Data(Bytes),
    Flush(oneshot::Sender<()>),
}

struct Stream {
    input: mpsc::Receiver<Bytes>,
    pending: Bytes,
    eof: bool,
    output: PollSender<Command>,
    flushing: Option<oneshot::Receiver<()>>,
    shutdown: Option<oneshot::Receiver<()>>,
    error: Arc<OnceLock<Arc<TransportError>>>,
    cancel: CancellationToken,
}

enum Driver {
    Wal {
        store: Store,
        read: String,
        write: String,
        server: bool,
    },
    Slots(Box<drive::Session>),
}

pub(super) fn slots(
    session: drive::Session,
    p: Params,
    cancel: CancellationToken,
    lease: Option<Arc<()>>,
) -> BoxStream {
    spawn(Driver::Slots(Box::new(session)), p, cancel, lease)
}

pub(super) fn start(
    store: Store,
    id: &str,
    p: Params,
    cancel: CancellationToken,
    lease: Option<Arc<()>>,
) -> BoxStream {
    let server = lease.is_some();
    let store = if server {
        store.session().unwrap_or(store)
    } else {
        store
    };
    let (read, write) = if server {
        ("c2s", "s2c")
    } else {
        ("s2c", "c2s")
    };
    let read = format!("streams/{id}/{read}");
    let write = format!("streams/{id}/{write}");
    spawn(
        Driver::Wal {
            store,
            read,
            write,
            server,
        },
        p,
        cancel,
        lease,
    )
}

fn spawn(
    driver: Driver,
    p: Params,
    cancel: CancellationToken,
    lease: Option<Arc<()>>,
) -> BoxStream {
    let (incoming, input) = mpsc::channel(1);
    let (output, mut outgoing) = mpsc::channel(4);
    let (done, shutdown) = oneshot::channel();
    let error = Arc::new(OnceLock::new());
    let stream = Stream {
        input,
        pending: Bytes::new(),
        eof: false,
        output: PollSender::new(output),
        flushing: None,
        shutdown: Some(shutdown),
        error: error.clone(),
        cancel: cancel.clone(),
    };
    tokio::spawn(async move {
        let _lease = lease;
        let wake = Notify::new();
        let receive = async {
            match &driver {
                Driver::Wal {
                    store,
                    read,
                    server,
                    ..
                } => {
                    tokio::select! {
                        r = wal::receive(&**store, read, p, *server, &incoming, &wake) => r,
                        () = incoming.closed() => Ok(()),
                    }
                }
                Driver::Slots(session) => session.receive(p, &incoming, &wake).await,
            }
        };
        let mut done = Some(done);
        let send = async {
            match &driver {
                Driver::Wal { store, write, .. } => {
                    wal::send(&**store, write, p, &mut outgoing, &wake).await?
                }
                Driver::Slots(session) => session.send(p, &mut outgoing, &wake).await?,
            }
            if let Some(done) = done.take() {
                let _ = done.send(());
            }
            Ok(())
        };
        // Drop drains accepted writes and publishes END. A cancelled owner
        // interrupts both directions immediately, including blocked requests.
        let drain = async {
            incoming.closed().await;
            match &driver {
                Driver::Wal { .. } => tokio::time::sleep(Duration::from_secs(60)).await,
                Driver::Slots(session) => session.drain_stalled().await,
            }
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => (),
            () = drain => (),
            result = async { tokio::try_join!(receive, send) } => {
                if let Err(e) = result {
                    let _ = error.set(Arc::new(e));
                }
            }
        }
    });
    Box::new(stream)
}

impl Stream {
    fn check(&self) -> io::Result<()> {
        if self.cancel.is_cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if let Some(error) = self.error.get() {
            let kind = match error.as_ref() {
                TransportError::Io(e) => e.kind(),
                TransportError::TimedOut(_) => io::ErrorKind::TimedOut,
                _ => io::ErrorKind::Other,
            };
            return Err(io::Error::new(kind, error.clone()));
        }
        Ok(())
    }

    fn closed(&self) -> io::Error {
        self.check()
            .err()
            .unwrap_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.cancel.is_cancelled() {
            return Poll::Ready(Err(self.closed()));
        }
        if self.pending.is_empty() {
            let Some(data) = ready!(self.input.poll_recv(cx)) else {
                return Poll::Ready(Err(self.closed()));
            };
            // Only an ordered WAL or Drive END can enqueue this sentinel.
            if data.is_empty() {
                self.eof = true;
                return Poll::Ready(Ok(()));
            }
            self.pending = data;
        }
        let n = buf.remaining().min(self.pending.len());
        buf.put_slice(&self.pending[..n]);
        self.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.output.poll_reserve(cx)).map_err(|_| self.closed())?;
        let n = data.len().min(64 << 10);
        self.output
            .send_item(Command::Data(Bytes::copy_from_slice(&data[..n])))
            .map_err(|_| self.closed())?;
        // A cancelled flush only covered the earlier prefix.
        self.flushing = None;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        if self.output.is_closed() {
            return self.poll_shutdown(cx);
        }
        if self.flushing.is_none() {
            ready!(self.output.poll_reserve(cx)).map_err(|_| self.closed())?;
            let (done, rx) = oneshot::channel();
            self.output
                .send_item(Command::Flush(done))
                .map_err(|_| self.closed())?;
            self.flushing = Some(rx);
        }
        if let Some(done) = &mut self.flushing {
            let result = ready!(Pin::new(done).poll(cx));
            self.flushing = None;
            if result.is_err() {
                // A failed PUT can drop the flush reply before the driver
                // records its cause. The shutdown sender outlives that step.
                return self.poll_shutdown(cx);
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.output.abort_send();
        self.output.close();
        if let Some(done) = &mut self.shutdown {
            let result = ready!(Pin::new(done).poll(cx));
            self.shutdown = None;
            result.map_err(|_| self.closed())?;
        }
        Poll::Ready(self.check())
    }
}

impl AsyncStream for Stream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(PLACEHOLDER))
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(PLACEHOLDER))
    }
}
