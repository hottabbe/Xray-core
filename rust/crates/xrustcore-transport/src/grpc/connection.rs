//! One h2 driver per socket. Keepalive observes actual inbound traffic
//! (including control frames), independently of application reads.

use std::{
    future::pending,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use h2::{Ping, PingPong};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, oneshot},
    time::{Instant, sleep_until, timeout},
};

use super::Config;
use crate::{BoxStream, SecurityType, TransportError, http_common::Metadata};

pub(super) struct Connection {
    pub metadata: Metadata,
    pub active: AtomicUsize,
    pub available: Notify,
    start: Instant,
    last_read_ms: AtomicU64,
    flush: Mutex<Vec<oneshot::Sender<()>>>,
}

impl Connection {
    pub(super) fn new(
        socket: BoxStream,
        security: SecurityType,
    ) -> Result<(Arc<Self>, Socket), TransportError> {
        let metadata = Metadata::from_socket(&*socket);
        // Xray's REALITY server sends no ALPN; gRPC uses h2 prior knowledge.
        if let Some(tls) = metadata.tls_info()
            && tls.alpn != Some(b"h2")
            && !(security == SecurityType::Reality && tls.alpn.is_none())
        {
            return Err(TransportError::Grpc("expected h2 ALPN"));
        }
        let shared = Arc::new(Self {
            metadata,
            active: AtomicUsize::new(0),
            available: Notify::new(),
            start: Instant::now(),
            last_read_ms: AtomicU64::new(0),
            flush: Mutex::default(),
        });
        Ok((
            shared.clone(),
            Socket {
                inner: socket,
                shared,
            },
        ))
    }

    fn last_read(&self) -> Instant {
        self.start + Duration::from_millis(self.last_read_ms.load(Ordering::Relaxed))
    }

    fn flush_queue(&self) -> std::sync::MutexGuard<'_, Vec<oneshot::Sender<()>>> {
        self.flush.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(super) struct Socket {
    inner: BoxStream,
    shared: Arc<Connection>,
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.shared.last_read_ms.store(
                self.shared.start.elapsed().as_millis() as u64,
                Ordering::Relaxed,
            );
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        for done in self.shared.flush_queue().drain(..) {
            let _ = done.send(());
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.shared.flush_queue().clear();
        self.shared.available.notify_waiters();
    }
}

// h2::send_data only queues bytes. The last byte may still be waiting on a
// WINDOW_UPDATE. Mark the write for acknowledgement only when h2 consumes
// the entire Buf, then acknowledge it on the underlying socket's next flush.
pub(super) struct Data {
    bytes: Bytes,
    done: Option<oneshot::Sender<()>>,
    shared: Arc<Connection>,
}

impl Data {
    pub(super) fn new(
        bytes: Bytes,
        shared: Arc<Connection>,
        done: Option<oneshot::Sender<()>>,
    ) -> Self {
        Self {
            bytes,
            shared,
            done,
        }
    }
}

impl Buf for Data {
    fn remaining(&self) -> usize {
        self.bytes.len()
    }

    fn chunk(&self) -> &[u8] {
        &self.bytes
    }

    fn advance(&mut self, n: usize) {
        self.bytes.advance(n);
        if self.bytes.is_empty()
            && let Some(done) = self.done.take()
            && !done.is_closed()
        {
            self.shared.flush_queue().push(done);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Keepalive {
    interval: Duration,
    timeout: Duration,
    without_stream: bool,
}

impl Keepalive {
    pub(super) fn new(config: &Config, server: bool) -> Self {
        let idle = config.idle_timeout.max(0) as u64;
        let health = config.health_check_timeout.max(0) as u64;
        let interval = if server {
            if idle == 0 { 7200 } else { idle }
        } else if idle > 0 || health > 0 || config.permit_without_stream {
            idle.max(10) // grpc-go WithKeepaliveParams
        } else {
            0
        };
        Self {
            interval: Duration::from_secs(interval),
            timeout: Duration::from_secs(if health == 0 { 20 } else { health }),
            without_stream: server || config.permit_without_stream,
        }
    }

    /// Completion means that the connection is no longer usable.
    pub(super) async fn monitor(self, ping: Option<PingPong>, shared: Arc<Connection>) {
        let Some(mut ping) = ping.filter(|_| !self.interval.is_zero()) else {
            return pending().await;
        };
        loop {
            sleep_until(shared.last_read() + self.interval).await;
            if !self.without_stream && shared.active.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(self.interval).await;
                continue;
            }
            if shared.last_read().elapsed() < self.interval {
                continue;
            }
            if !matches!(
                timeout(self.timeout, ping.ping(Ping::opaque())).await,
                Ok(Ok(_))
            ) {
                return;
            }
        }
    }
}
