use std::{
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use tokio::{
    net::TcpStream,
    sync::Notify,
    task::AbortHandle,
    time::{Instant, sleep_until},
};
use xrustcore_net::Destination;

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

#[derive(Debug)]
struct Idle {
    destination: Destination,
    stream: TcpStream,
    expires: Instant,
}

#[derive(Debug, Default)]
struct State {
    // Ordered by release time (and thus expiry), oldest first.
    idle: Vec<Idle>,
    timer: Option<AbortHandle>,
}

#[derive(Debug)]
pub(crate) struct TcpPool {
    config: TcpPoolConfig,
    state: Arc<Mutex<State>>,
    changed: Arc<Notify>,
}

impl TcpPool {
    pub(crate) fn new(config: TcpPoolConfig) -> Self {
        Self {
            config,
            state: Arc::new(Mutex::new(State::default())),
            changed: Arc::new(Notify::new()),
        }
    }

    pub(crate) fn acquire(&self, destination: &Destination) -> Option<TcpStream> {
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

    pub(crate) fn release(&self, destination: Destination, stream: TcpStream) {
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

impl Drop for TcpPool {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(timer) = state.timer.take() {
            timer.abort();
        }
        state.idle.clear();
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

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
        let first_local = first.local_addr().unwrap();
        let second_local = second.local_addr().unwrap();
        let pool = TcpPool::new(TcpPoolConfig::default());
        pool.release(endpoint_a.clone(), first);
        pool.release(endpoint_a.clone(), second);
        pool.release(endpoint_b.clone(), other);
        assert_eq!(
            pool.acquire(&endpoint_a).unwrap().local_addr().unwrap(),
            second_local
        );
        assert_eq!(
            pool.acquire(&endpoint_a).unwrap().local_addr().unwrap(),
            first_local
        );
        assert!(pool.acquire(&endpoint_a).is_none());
        assert_eq!(
            pool.acquire(&endpoint_b).unwrap().peer_addr().unwrap(),
            address_b
        );
    }
}
