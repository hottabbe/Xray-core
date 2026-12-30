use std::{
    fmt, io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    task::AbortHandle,
    time::{Instant, sleep_until},
};
use tokio_rustls::client::TlsStream;
use xrustcore_net::Destination;

use crate::DnsStream;

/// A pooled plain TCP or DNS-over-TLS stream.
pub(crate) enum PooledStream {
    Plain(Box<dyn DnsStream>),
    Tls(TlsStream<Box<dyn DnsStream>>),
}

impl fmt::Debug for PooledStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Plain(_) => "PooledStream::Plain",
            Self::Tls(_) => "PooledStream::Tls",
        })
    }
}

impl AsyncRead for PooledStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PooledStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.as_mut().get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Idle TCP connection limits per configured DNS nameserver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpPoolConfig {
    /// Maximum idle connections. Zero disables reuse.
    pub max_idle: usize,
    /// Maximum time an unused connection is held. Zero disables reuse.
    pub idle_ttl: Duration,
}

impl Default for TcpPoolConfig {
    fn default() -> Self {
        Self {
            max_idle: 4,
            idle_ttl: Duration::from_secs(30),
        }
    }
}

struct Idle {
    destination: Destination,
    stream: PooledStream,
    expires: Instant,
}

#[derive(Default)]
struct State {
    // Ordered by release time (and thus expiry), oldest first.
    idle: Vec<Idle>,
    timer: Option<AbortHandle>,
}

pub(crate) struct TcpPool {
    config: TcpPoolConfig,
    state: Arc<Mutex<State>>,
    changed: Arc<Notify>,
}

impl fmt::Debug for TcpPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let idle = self
            .state
            .lock()
            .map(|state| state.idle.len())
            .unwrap_or_default();
        f.debug_struct("TcpPool")
            .field("config", &self.config)
            .field("idle", &idle)
            .finish()
    }
}

impl TcpPool {
    pub(crate) fn new(config: TcpPoolConfig) -> Self {
        Self {
            config,
            state: Arc::new(Mutex::new(State::default())),
            changed: Arc::new(Notify::new()),
        }
    }

    pub(crate) fn acquire(&self, destination: &Destination) -> Option<PooledStream> {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let had_idle = !state.idle.is_empty();
        let now = Instant::now();
        state.idle.retain(|entry| entry.expires > now);
        let stream = state
            .idle
            .iter()
            .rposition(|entry| &entry.destination == destination)
            .map(|index| state.idle.remove(index).stream);
        if had_idle && state.idle.is_empty() {
            self.changed.notify_one();
        }
        stream
    }

    pub(crate) fn release(&self, destination: Destination, stream: PooledStream) {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let now = Instant::now();
        state.idle.retain(|entry| entry.expires > now);
        if state.idle.len() >= self.config.max_idle || self.config.idle_ttl.is_zero() {
            return;
        }
        let Some(expires) = now.checked_add(self.config.idle_ttl) else {
            return;
        };
        let was_empty = state.idle.is_empty();
        state.idle.push(Idle {
            destination,
            stream,
            expires,
        });
        if state.timer.as_ref().is_none_or(AbortHandle::is_finished) {
            let weak = Arc::downgrade(&self.state);
            state.timer =
                Some(tokio::spawn(expire_idle(weak, self.changed.clone())).abort_handle());
        } else if was_empty {
            self.changed.notify_one();
        }
    }
}

// One worker per pool, started on the first release and parked without a timer
// while empty. Each entry has its own deadline; appending a later one to a
// nonempty pool doesn't require resetting the timer.
async fn expire_idle(weak: Weak<Mutex<State>>, changed: Arc<Notify>) {
    loop {
        let deadline = {
            let Some(state) = weak.upgrade() else {
                return;
            };
            let mut state = state.lock().unwrap_or_else(|err| err.into_inner());
            let now = Instant::now();
            state.idle.retain(|entry| entry.expires > now);
            state.idle.first().map(|entry| entry.expires)
        };
        if let Some(deadline) = deadline {
            tokio::select! {
                () = changed.notified() => {}
                () = sleep_until(deadline) => {}
            }
        } else {
            changed.notified().await;
        }
    }
}

impl TcpPool {
    pub(crate) fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(timer) = state.timer.take() {
            timer.abort();
        }
        state.idle.clear();
    }
}

impl Drop for TcpPool {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn acquire_is_lifo_and_never_uses_another_endpoint() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address_a = a.local_addr().unwrap();
        let address_b = b.local_addr().unwrap();
        let endpoint_a: Destination = address_a.to_string().parse().unwrap();
        let endpoint_b: Destination = address_b.to_string().parse().unwrap();
        let first = TcpStream::connect(address_a).await.unwrap();
        let second = TcpStream::connect(address_a).await.unwrap();
        let other = TcpStream::connect(address_b).await.unwrap();
        let pool = TcpPool::new(TcpPoolConfig::default());
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (listener, marker) in [(&a, 1), (&a, 2), (&b, 3)] {
            listener
                .accept()
                .await
                .unwrap()
                .0
                .write_u8(marker)
                .await
                .unwrap();
        }
        pool.release(endpoint_a.clone(), PooledStream::Plain(Box::new(first)));
        pool.release(endpoint_a.clone(), PooledStream::Plain(Box::new(second)));
        pool.release(endpoint_b.clone(), PooledStream::Plain(Box::new(other)));
        let plain = |stream: PooledStream| match stream {
            PooledStream::Plain(stream) => stream,
            PooledStream::Tls(_) => panic!("expected a plain stream"),
        };
        assert_eq!(
            plain(pool.acquire(&endpoint_a).unwrap())
                .read_u8()
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            plain(pool.acquire(&endpoint_a).unwrap())
                .read_u8()
                .await
                .unwrap(),
            1
        );
        assert!(pool.acquire(&endpoint_a).is_none());
        assert_eq!(
            plain(pool.acquire(&endpoint_b).unwrap())
                .read_u8()
                .await
                .unwrap(),
            3
        );
    }
}
