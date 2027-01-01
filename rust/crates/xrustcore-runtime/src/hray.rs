use std::{
    collections::VecDeque,
    future::Future,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::{
    sync::{Notify, oneshot},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until, timeout},
};
use xrustcore_apps::log::Level;
use xrustcore_core::CancellationToken;
use xrustcore_net::{Address, Destination};
use xrustcore_proxy::{BoxStream, ProxyError};
use xrustcore_transport::TransportError;

use crate::log::RuntimeLogger;

#[cfg(target_os = "linux")]
mod tcp_info;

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
            let error = match dial().await {
                Ok(stream) => return Ok(stream),
                Err(error) => error,
            };
            // Do not multiply a transport's own retry/timeout budget.
            let no_retry = matches!(
                &error,
                ProxyError::Io(error)
                    if error
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<TransportError>())
                        .is_some_and(|e| {
                            matches!(e, TransportError::HttpStatus(401 | 403))
                                || xrustcore_transport::chimera::no_retry(e)
                        })
            );
            if no_retry {
                crate::dial_debug::emit(
                    logger,
                    "retry",
                    "stopped",
                    &format!(
                        "attempt={}/{} reason=no_retry error={error}",
                        attempt + 1,
                        attempts
                    ),
                );
                return Err(error);
            }
            crate::dial_debug::emit(
                logger,
                "retry",
                "attempt_failed",
                &format!("attempt={}/{} error={error}", attempt + 1, attempts),
            );
            // Go's ExponentialBackoff increases the delay linearly, from zero.
            if attempt != 0 {
                sleep(Duration::from_millis(200 * attempt)).await;
            }
        }
        match dial().await {
            Ok(stream) => Ok(stream),
            Err(error) => {
                crate::dial_debug::emit(
                    logger,
                    "retry",
                    "exhausted",
                    &format!("attempts={attempts} error={error}"),
                );
                Err(error)
            }
        }
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => {
            crate::dial_debug::emit(logger, "retry", "cancelled", "reason=cancel");
            Err(io::Error::from(io::ErrorKind::Interrupted).into())
        },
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
    #[cfg(target_os = "linux")]
    socket: Option<tcp_info::Socket>,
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
            #[cfg(target_os = "linux")]
            socket: None,
        }
    }

    pub(crate) fn observe_transport(&mut self, stream: &dyn xrustcore_transport::AsyncStream) {
        if !self.logger.info_enabled() {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            self.socket = stream.tcp_socket().and_then(tcp_info::Socket::new);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = stream;
    }

    pub(crate) fn sample_transport(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(socket) = &mut self.socket {
            socket.sample();
        }
    }
}

impl Drop for FlowLog {
    fn drop(&mut self) {
        let endpoint = |dest: &Destination| match dest.address {
            Address::Domain(_) => format!("{}:<domain>:{}", dest.network, dest.port),
            _ => dest.to_string(),
        };
        #[cfg(target_os = "linux")]
        let info = tcp_info::Display(self.socket.as_ref());
        #[cfg(not(target_os = "linux"))]
        let info = "";
        let _ = self.logger.log(
            Level::Info,
            format_args!(
                "hray.flow target={} via={} dur_ms={} rx={} tx={}{}",
                endpoint(&self.target),
                endpoint(&self.via),
                self.start.elapsed().as_millis(),
                self.rx.get_mut(),
                self.tx.get_mut(),
                info,
            ),
        );
    }
}

pub(crate) const WARM_TAG: &str = "hray-telegram-warm";
const MAX_TESTPRE_SLOTS: u32 = 128;
const PRECONNECT_TTL: Duration = Duration::from_secs(120);
const PRECONNECT_DELAY: Duration = Duration::from_millis(200);

struct Preconnected {
    stream: BoxStream,
    expires: Instant,
    taken: oneshot::Sender<()>,
}

#[derive(Default)]
struct PreconnectState {
    ready: Mutex<VecDeque<Preconnected>>,
    notify: Notify,
    cancel: CancellationToken,
}

/// One idle transport per slot. Workers start on the first checkout and
/// wait for a consumer before dialing a replacement. No VLESS bytes are sent.
pub(crate) struct PreconnectPool {
    count: u32,
    state: Arc<PreconnectState>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl PreconnectPool {
    pub(crate) fn new(count: u32) -> Self {
        Self {
            count,
            state: Arc::default(),
            worker: Mutex::default(),
        }
    }

    pub(crate) async fn take<F>(
        &self,
        cancel: &CancellationToken,
        logger: Arc<RuntimeLogger>,
        dial: impl Fn() -> F + Send + Sync + 'static,
    ) -> Result<BoxStream, ProxyError>
    where
        F: Future<Output = Result<BoxStream, ProxyError>> + Send + 'static,
    {
        if !cancel.is_cancelled() && !self.state.cancel.is_cancelled() {
            let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
            if worker.is_none() && !self.state.cancel.is_cancelled() {
                let state = self.state.clone();
                let count = self.count.min(MAX_TESTPRE_SLOTS);
                if count < self.count {
                    let _ = logger.log(
                        Level::Warning,
                        format_args!(
                            "VLESS testpre={} capped at {count} live preconnect slots",
                            self.count
                        ),
                    );
                }
                *worker = Some(tokio::spawn(async move {
                    let mut slots: FuturesUnordered<_> = (0..count)
                        .map(|_| state.fill_slot(&logger, &dial))
                        .collect();
                    tokio::select! {
                        biased;
                        () = state.cancel.cancelled() => {}
                        _ = slots.next() => {}
                    }
                }));
            }
        }
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if cancel.is_cancelled() || self.state.cancel.is_cancelled() {
                return Err(io::Error::from(io::ErrorKind::Interrupted).into());
            }
            let entry = self
                .state
                .ready
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front();
            if let Some(entry) = entry {
                let _ = entry.taken.send(());
                if Instant::now() < entry.expires {
                    return Ok(entry.stream);
                }
                continue;
            }
            tokio::select! {
                () = cancel.cancelled() => {}
                () = self.state.cancel.cancelled() => {}
                () = notified => {}
            }
        }
    }

    pub(crate) fn close(&self) {
        self.state.cancel.cancel();
        self.state
            .ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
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

impl Drop for PreconnectPool {
    fn drop(&mut self) {
        self.close();
    }
}

impl PreconnectState {
    async fn fill_slot<F>(&self, logger: &RuntimeLogger, dial: &impl Fn() -> F)
    where
        F: Future<Output = Result<BoxStream, ProxyError>>,
    {
        loop {
            match dial().await {
                Ok(stream) => {
                    let (taken, received) = oneshot::channel();
                    {
                        let mut ready = self.ready.lock().unwrap_or_else(|e| e.into_inner());
                        if self.cancel.is_cancelled() {
                            return;
                        }
                        ready.push_back(Preconnected {
                            stream,
                            expires: Instant::now() + PRECONNECT_TTL,
                            taken,
                        });
                    }
                    self.notify.notify_waiters();
                    let _ = received.await;
                }
                Err(error) => {
                    let _ = logger.log(Level::Warning, format_args!("pre-connect failed: {error}"));
                }
            }
            // Go uses 200 ms after a handoff. Also pace failures so a local
            // refusal cannot turn the workers into a hot retry loop.
            sleep(PRECONNECT_DELAY).await;
        }
    }
}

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
    use xrustcore_transport::AsyncStream;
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

    #[tokio::test]
    async fn testpre_uint32_request_limits_actual_slots() {
        let pool = Arc::new(PreconnectPool::new(u32::MAX));
        let dials = Arc::new(AtomicUsize::new(0));
        let checkout = {
            let pool = pool.clone();
            let dials = dials.clone();
            tokio::spawn(async move {
                pool.take(
                    &CancellationToken::new(),
                    Arc::new(RuntimeLogger::default()),
                    move || {
                        dials.fetch_add(1, Ordering::Relaxed);
                        std::future::pending()
                    },
                )
                .await
            })
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            while dials.load(Ordering::Relaxed) < MAX_TESTPRE_SLOTS as usize {
                yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(dials.load(Ordering::Relaxed), MAX_TESTPRE_SLOTS as usize);
        assert_eq!(pool.count, u32::MAX);
        pool.shutdown().await;
        assert!(checkout.await.unwrap().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn testpre_discards_expired_connections_and_closes_idle_slots() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let logger = Arc::new(RuntimeLogger::default());
        let cancel = CancellationToken::new();
        let pool = PreconnectPool::new(1);
        drop(
            pool.take(&cancel, logger.clone(), move || ready_dial(addr))
                .await
                .unwrap(),
        );
        let (mut first, _) = listener.accept().await.unwrap();
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);

        advance(PRECONNECT_DELAY).await;
        let (mut expired, expired_addr) = listener.accept().await.unwrap();
        while pool.state.ready.lock().unwrap().is_empty() {
            yield_now().await;
        }
        advance(PRECONNECT_TTL).await;
        let replacement = pool
            .take(&cancel, logger.clone(), move || ready_dial(addr))
            .await
            .unwrap();
        assert_eq!(expired.read(&mut [0]).await.unwrap(), 0);
        assert_ne!(
            replacement.tcp_socket().unwrap().local_addr().unwrap(),
            expired_addr
        );
        listener.accept().await.unwrap();
        advance(PRECONNECT_DELAY).await;
        let (mut idle, _) = listener.accept().await.unwrap();
        pool.shutdown().await;
        assert_eq!(idle.read(&mut [0]).await.unwrap(), 0);
        assert!(
            pool.take(&cancel, logger, move || ready_dial(addr))
                .await
                .is_err()
        );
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
