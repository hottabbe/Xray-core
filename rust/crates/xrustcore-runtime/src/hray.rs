use std::{
    collections::VecDeque,
    future::Future,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::{Instant, sleep, sleep_until, timeout},
};
use xrustcore_apps::log::Level;
use xrustcore_core::CancellationToken;
use xrustcore_net::{Address, Destination};
use xrustcore_proxy::{BoxStream, ProxyError};
use xrustcore_transport::TransportError;

use crate::log::RuntimeLogger;

pub(crate) async fn retry_transport<T, F>(
    fast: bool,
    logger: &RuntimeLogger,
    cancel: &CancellationToken,
    mut dial: impl FnMut() -> F,
) -> Result<T, ProxyError>
where
    F: Future<Output = Result<T, ProxyError>> + Send,
{
    let attempts = if fast {
        let _ = logger.log(Level::Debug, "hray.dial.fast");
        3
    } else {
        5
    };
    let operation = async {
        for attempt in 0..attempts - 1 {
            match dial().await {
                Ok(stream) => return Ok(stream),
                // Do not multiply a transport's own retry/timeout budget.
                Err(ProxyError::Io(error))
                    if error
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<TransportError>())
                        .is_some_and(|e| {
                            matches!(e, TransportError::HttpStatus(401 | 403))
                                || xrustcore_transport::chimera::no_retry(e)
                        }) =>
                {
                    return Err(error.into());
                }
                Err(_) => {}
            }
            // Go's ExponentialBackoff increases the delay linearly, from zero.
            if attempt != 0 {
                sleep(Duration::from_millis(200 * attempt)).await;
            }
        }
        dial().await
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted).into()),
        result = operation => result,
    }
}

pub(crate) struct FlowLog {
    logger: Arc<RuntimeLogger>,
    start: Instant,
    target: Destination,
    via: Destination,
    pub(crate) rx: std::sync::atomic::AtomicU64,
    pub(crate) tx: std::sync::atomic::AtomicU64,
}

impl FlowLog {
    pub(crate) fn new(logger: Arc<RuntimeLogger>, target: Destination, via: Destination) -> Self {
        Self {
            logger,
            start: Instant::now(),
            target,
            via,
            rx: Default::default(),
            tx: Default::default(),
        }
    }
}

impl Drop for FlowLog {
    fn drop(&mut self) {
        let endpoint = |dest: &Destination| match dest.address {
            Address::Domain(_) => format!("{}:<domain>:{}", dest.network, dest.port),
            _ => dest.to_string(),
        };
        let _ = self.logger.log(
            Level::Info,
            format_args!(
                "hray.flow target={} via={} dur_ms={} rx={} tx={}",
                endpoint(&self.target),
                endpoint(&self.via),
                self.start.elapsed().as_millis(),
                self.rx.get_mut(),
                self.tx.get_mut(),
            ),
        );
    }
}

pub(crate) const WARM_TAG: &str = "hray-telegram-warm";
const WARM_COUNT: usize = 3;
pub(crate) const WARM_TIMEOUT: Duration = Duration::from_secs(3);
const WARM_TTL: Duration = Duration::from_secs(20);
const WARM_WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
struct WarmState {
    ready: VecDeque<(Instant, BoxStream)>,
    window_end: Option<Instant>,
    next_miss: Option<Instant>,
    queued: usize,
    inflight: usize,
}

#[derive(Default)]
struct Shared {
    state: Mutex<WarmState>,
    notify: Notify,
    cancel: CancellationToken,
}

/// One-use, transport-only connections. The worker owns all dial futures and
/// the expiry timer; taking a connection never waits for a dial to finish.
pub(crate) struct WarmPool {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
    refill: bool,
}

impl WarmPool {
    pub(crate) fn new(refill: bool) -> Self {
        Self {
            shared: Arc::default(),
            worker: Mutex::default(),
            refill,
        }
    }

    pub(crate) fn start<F>(
        &self,
        logger: Arc<RuntimeLogger>,
        dial: impl Fn() -> F + Send + Sync + 'static,
    ) where
        F: Future<Output = Result<BoxStream, ProxyError>> + Send + 'static,
    {
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.window_end.is_some() || self.shared.cancel.is_cancelled() {
            return;
        }
        state.window_end = Some(Instant::now() + WARM_WINDOW);
        state.queued = WARM_COUNT;
        *worker = Some(tokio::spawn(self.shared.clone().run(logger, dial)));
    }

    pub(crate) fn take(&self, logger: &RuntimeLogger) -> Option<BoxStream> {
        let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.shared.cancel.is_cancelled() {
            return None;
        }
        let now = Instant::now();
        state.ready.retain(|(expires, _)| *expires > now);
        let stream = state.ready.pop_front().map(|(_, stream)| stream);
        if self.refill && state.window_end.is_some_and(|end| now < end) {
            let miss = stream.is_none()
                && state.queued + state.inflight == 0
                && state.next_miss.is_none_or(|next| now >= next);
            if miss {
                state.next_miss = Some(now + WARM_TIMEOUT);
            }
            if stream.is_some() || miss {
                state.queued += 1;
                let _ = logger.log(Level::Debug, "hray.warm.refill");
                self.shared.notify.notify_one();
            }
        }
        if stream.is_some() {
            let _ = logger.log(Level::Debug, "hray.warm.hit");
        }
        stream
    }

    pub(crate) fn close(&self) {
        self.shared.cancel.cancel();
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ready
            .clear();
    }

    pub(crate) async fn shutdown(&self) {
        self.close();
        let worker = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(worker) = worker {
            let _ = worker.await;
        }
    }
}

impl Drop for WarmPool {
    fn drop(&mut self) {
        self.close();
    }
}

impl Shared {
    async fn run<F>(self: Arc<Self>, logger: Arc<RuntimeLogger>, dial: impl Fn() -> F + Send + Sync)
    where
        F: Future<Output = Result<BoxStream, ProxyError>> + Send,
    {
        let mut pending = FuturesUnordered::new();
        loop {
            let expires = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if self.cancel.is_cancelled() {
                    return;
                }
                let now = Instant::now();
                state.ready.retain(|(expires, _)| *expires > now);
                let queued = std::mem::take(&mut state.queued);
                state.inflight += queued;
                for _ in 0..queued {
                    pending.push(timeout(WARM_TIMEOUT, dial()));
                }
                state.ready.front().map(|(expires, _)| *expires)
            };
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return,
                Some(result) = pending.next() => {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.inflight -= 1;
                    if self.cancel.is_cancelled() {
                        return;
                    }
                    if let Ok(Ok(stream)) = result {
                        state.ready.push_back((Instant::now() + WARM_TTL, stream));
                        let _ = logger.log(Level::Debug, "hray.warm.ready");
                    } else {
                        let _ = logger.log(Level::Debug, "hray.warm.unavailable");
                    }
                }
                () = self.notify.notified() => {}
                () = async {
                    if let Some(expires) = expires {
                        sleep_until(expires).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        task::yield_now,
        time::advance,
    };
    use xrustcore_net::{default_dial_timeout_with_env, hray_fast_dial};
    use xrustcore_util::PlatformEnv;

    #[tokio::test(start_paused = true)]
    async fn transport_attempts_follow_instance_flags() {
        for (flags, attempts, seconds) in [
            (vec![], 5, 16),
            (vec![("HRAY_DIAL_FAST", "true")], 3, 6),
            (vec![("XRAY_HRAY_DIAL_FAST", "true")], 3, 6),
            (
                vec![("hray.dial.fast", "true"), ("xray.hray.dial.fast", "false")],
                5,
                16,
            ),
        ] {
            let env: PlatformEnv = flags.into_iter().collect();
            assert_eq!(
                default_dial_timeout_with_env(&env),
                Duration::from_secs(seconds)
            );
            let mut dials = 0;
            let result = retry_transport(
                hray_fast_dial(&env),
                &RuntimeLogger::default(),
                &CancellationToken::new(),
                || {
                    dials += 1;
                    std::future::ready(Err::<(), _>(
                        io::Error::from(io::ErrorKind::ConnectionRefused).into(),
                    ))
                },
            )
            .await;
            assert!(result.is_err());
            assert_eq!(dials, attempts);
        }
    }

    async fn ready_dial(endpoint: SocketAddr) -> Result<BoxStream, ProxyError> {
        Ok(Box::new(TcpStream::connect(endpoint).await?))
    }

    #[tokio::test(start_paused = true)]
    async fn warm_idle_sockets_expire_without_foreground_use() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let logger = Arc::new(RuntimeLogger::default());
        let pool = WarmPool::new(false);
        pool.start(logger.clone(), move || ready_dial(addr));
        let mut sockets = Vec::new();
        for _ in 0..WARM_COUNT {
            sockets.push(listener.accept().await.unwrap().0);
        }
        while pool.shared.state.lock().unwrap().ready.len() < WARM_COUNT {
            yield_now().await;
        }
        advance(WARM_TTL - Duration::from_secs(1)).await;
        for socket in &sockets {
            assert_eq!(
                socket.try_read(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        advance(Duration::from_secs(1)).await;
        for mut socket in sockets {
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        }
        assert!(pool.take(&logger).is_none());
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn warm_miss_refill_has_a_cooldown_and_startup_window() {
        let pool = WarmPool::new(true);
        let logger = Arc::new(RuntimeLogger::default());
        let count = Arc::new(AtomicUsize::new(0));
        pool.start(logger.clone(), {
            let count = count.clone();
            move || {
                count.fetch_add(1, Ordering::Relaxed);
                std::future::ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused).into()))
            }
        });
        yield_now().await;
        assert_eq!(count.load(Ordering::Relaxed), WARM_COUNT);
        for expected in [4, 5] {
            assert!(pool.take(&logger).is_none());
            yield_now().await;
            assert!(pool.take(&logger).is_none());
            yield_now().await;
            assert_eq!(count.load(Ordering::Relaxed), expected);
            advance(WARM_TIMEOUT).await;
        }
        advance(WARM_WINDOW).await;
        assert!(pool.take(&logger).is_none());
        pool.shutdown().await;
        assert_eq!(count.load(Ordering::Relaxed), 5);
    }
}
