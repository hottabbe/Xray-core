//! Public reverse portal: accepts `Rvs` mux clients and dispatches user
//! connections to the least loaded active intranet worker.

use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    task::JoinHandle,
    time::MissedTickBehavior,
};
use xrustcore_mux::{CancellationToken, FrameEndpoints};
use xrustcore_net::Destination;

use super::{
    ControlState, ReverseError,
    control::{encode_control, random_control},
    mux::{
        CarrierConfig, CarrierInner, CloseReason, MAX_PAYLOAD, ReverseSessionStream,
        ReverseUdpSocket, SessionKind, control_destination, spawn_client_tasks,
    },
};

const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_DRAIN_THRESHOLD: u64 = 256;
const DEFAULT_WORKER_INACTIVITY: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_CARRIER_IDLE: Duration = Duration::from_secs(16);
const DEFAULT_MAX_STREAMS_PER_WORKER: usize = 4096;
const DEFAULT_STREAM_QUEUE: usize = 32;
const DEFAULT_GLOBAL_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_WRITE_QUEUE: usize = 128;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Configuration of one public reverse portal (Go account `reverse.tag` on a
/// VLESS inbound user).
#[derive(Clone, Debug)]
pub struct PublicConfig {
    /// Reverse tag: matches `VlessUser::reverse_tag` and the portal map key.
    pub tag: String,
    /// Heartbeat tick interval (Go `2s`).
    pub heartbeat_interval: Duration,
    /// Re-send an `ACTIVE` Control every N heartbeat ticks (Go every 5th tick,
    /// i.e. 10 s with the default 2 s interval). The initial `ACTIVE` is sent
    /// when the carrier is accepted.
    pub heartbeat_active_every: u32,
    /// Send `DRAIN` and close the control session once the carrier's total
    /// admitted session count exceeds this value (Go `> 256`).
    pub drain_threshold: u64,
    /// Close the worker when no control message has been written for this
    /// duration (Go `ActivityTimer` 24 h; it is refreshed by every control
    /// write). Zero disables the inactivity timer.
    pub worker_inactivity_timeout: Duration,
    /// Close a carrier after this much inactivity with no active sessions
    /// (Go client carrier idle timeout is 16 s).
    pub carrier_idle_timeout: Duration,
    /// Maximum concurrently registered mux sessions on one worker carrier.
    pub max_streams_per_worker: usize,
    /// Per-session inbound frame queue capacity (frames).
    pub stream_queue_capacity: usize,
    /// Global budget for queued inbound payload bytes across the carrier.
    pub global_queue_bytes: usize,
    /// Bounded carrier write queue capacity (frames).
    pub write_queue_capacity: usize,
}

impl Default for PublicConfig {
    fn default() -> Self {
        Self {
            tag: String::new(),
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            heartbeat_active_every: 5,
            drain_threshold: DEFAULT_DRAIN_THRESHOLD,
            worker_inactivity_timeout: DEFAULT_WORKER_INACTIVITY,
            carrier_idle_timeout: DEFAULT_CARRIER_IDLE,
            max_streams_per_worker: DEFAULT_MAX_STREAMS_PER_WORKER,
            stream_queue_capacity: DEFAULT_STREAM_QUEUE,
            global_queue_bytes: DEFAULT_GLOBAL_QUEUE_BYTES,
            write_queue_capacity: DEFAULT_WRITE_QUEUE,
        }
    }
}

impl PublicConfig {
    /// Creates a portal configuration with Go default timings and `tag`.
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            ..Self::default()
        }
    }

    /// Builds a public portal configuration from the VLESS account
    /// `Reverse` proto. Inbound reverse accounts may not carry `sniffing`
    /// (validated by Go `infra/conf/vless.go` and the Rust schema).
    pub fn from_proto(
        reverse: &xrustcore_proto::xray::proxy::vless::Reverse,
    ) -> Result<Self, ReverseError> {
        if reverse.tag.is_empty() {
            return Err(ReverseError::Config(
                "VLESS inbound reverse tag must not be empty".into(),
            ));
        }
        if reverse.sniffing.is_some() {
            return Err(ReverseError::Config(
                "VLESS inbound reverse cannot have sniffing".into(),
            ));
        }
        Ok(Self::new(reverse.tag.clone()))
    }

    /// Sets the heartbeat tick interval.
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    /// Sets the drain threshold.
    pub fn with_drain_threshold(mut self, threshold: u64) -> Self {
        self.drain_threshold = threshold;
        self
    }

    /// Sets the carrier idle timeout.
    pub fn with_carrier_idle_timeout(mut self, timeout: Duration) -> Self {
        self.carrier_idle_timeout = timeout;
        self
    }

    fn carrier_config(&self) -> CarrierConfig {
        CarrierConfig {
            idle_timeout: Some(self.carrier_idle_timeout),
            write_queue_capacity: self.write_queue_capacity,
            stream_queue_capacity: self.stream_queue_capacity,
            global_queue_bytes: self.global_queue_bytes,
            max_sessions: self.max_streams_per_worker,
        }
    }
}

struct PublicWorker {
    carrier: Arc<CarrierInner>,
    /// 0 = ACTIVE, 1 = DRAIN (Go `Control_State`).
    state: AtomicU8,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl PublicWorker {
    fn state_rank(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    fn active_connections(&self) -> usize {
        self.carrier.active_sessions()
    }

    fn is_closed(&self) -> bool {
        self.carrier.is_closed()
    }

    fn close(&self) {
        self.carrier.close();
    }

    async fn shutdown_tasks(&self) {
        let tasks = {
            let mut guard = lock(&self.tasks);
            std::mem::take(&mut *guard)
        };
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
}

struct PortalState {
    closed: bool,
    workers: Vec<Arc<PublicWorker>>,
}

/// Summary of a [`PublicPortal`]'s worker pool.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PublicPortalStats {
    /// Workers currently registered (including draining workers).
    pub workers: usize,
    /// Registered workers whose state is DRAIN.
    pub draining_workers: usize,
    /// Total `Rvs` workers accepted over the portal lifetime.
    pub accepted_workers: u64,
    /// Total workers removed/closed over the portal lifetime.
    pub closed_workers: u64,
    /// Currently registered logical sessions across all workers (including
    /// control sessions).
    pub active_sessions: usize,
}

/// Public reverse endpoint for one reverse tag.
///
/// Incoming `Rvs` VLESS connections call [`Self::accept_rvs`] (after the VLESS
/// handshake and response header). User traffic routed to this tag calls
/// [`Self::dispatch`] or [`Self::dispatch_with_cancel`], which opens a logical
/// mux session on a live worker and bridges the user stream to it.
pub struct PublicPortal {
    config: PublicConfig,
    cancel: CancellationToken,
    state: Mutex<PortalState>,
    accepted_workers: AtomicU64,
    closed_workers: AtomicU64,
    total_sessions: AtomicU64,
}

impl PublicPortal {
    /// Creates a public portal for `config.tag`.
    pub fn new(config: PublicConfig) -> Self {
        Self {
            config,
            cancel: CancellationToken::new(),
            state: Mutex::new(PortalState {
                closed: false,
                workers: Vec::new(),
            }),
            accepted_workers: AtomicU64::new(0),
            closed_workers: AtomicU64::new(0),
            total_sessions: AtomicU64::new(0),
        }
    }

    /// Builds a public portal from the VLESS `Reverse` proto.
    pub fn from_proto(
        reverse: &xrustcore_proto::xray::proxy::vless::Reverse,
    ) -> Result<Self, ReverseError> {
        Ok(Self::new(PublicConfig::from_proto(reverse)?))
    }

    /// Returns the reverse tag of this portal.
    pub fn tag(&self) -> &str {
        &self.config.tag
    }

    /// Returns the portal configuration.
    pub fn config(&self) -> &PublicConfig {
        &self.config
    }

    /// Reports whether [`Self::close`] was called.
    pub fn is_closed(&self) -> bool {
        lock(&self.state).closed
    }

    /// Returns a snapshot of worker/session counters.
    pub fn stats(&self) -> PublicPortalStats {
        let state = lock(&self.state);
        let draining_workers = state
            .workers
            .iter()
            .filter(|worker| worker.state_rank() != 0)
            .count();
        let active_sessions = state
            .workers
            .iter()
            .map(|worker| worker.active_connections())
            .sum();
        PublicPortalStats {
            workers: state.workers.len(),
            draining_workers,
            accepted_workers: self.accepted_workers.load(Ordering::Acquire),
            closed_workers: self.closed_workers.load(Ordering::Acquire),
            active_sessions,
        }
    }

    /// Number of currently registered workers.
    pub fn worker_count(&self) -> usize {
        lock(&self.state).workers.len()
    }

    /// Number of user sessions opened through this portal.
    pub fn total_sessions(&self) -> u64 {
        self.total_sessions.load(Ordering::Acquire)
    }

    /// Stops accepting new workers/user sessions, closes all carriers and
    /// marks the portal closed. In-flight accept tasks finish cleanup
    /// asynchronously.
    pub fn close(&self) {
        let workers = {
            let mut state = lock(&self.state);
            if state.closed {
                return;
            }
            state.closed = true;
            self.cancel.cancel();
            std::mem::take(&mut state.workers)
        };
        for worker in &workers {
            worker.close();
        }
        if !workers.is_empty() {
            self.closed_workers
                .fetch_add(workers.len() as u64, Ordering::AcqRel);
        }
    }

    fn unregister(&self, worker: &Arc<PublicWorker>) {
        let removed = {
            let mut state = lock(&self.state);
            let before = state.workers.len();
            state
                .workers
                .retain(|current| !Arc::ptr_eq(current, worker));
            before != state.workers.len()
        };
        if removed {
            self.closed_workers.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Accepts one intranet `Rvs` carrier after the VLESS handshake and
    /// response header. Resolves when the carrier closes.
    pub async fn accept_rvs<S>(&self, stream: S) -> Result<(), crate::ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if self.is_closed() {
            return Err(ReverseError::Rejected("public portal is closed".into()).into());
        }
        let config = self.config.clone();
        let (carrier, tasks) = spawn_client_tasks(
            stream,
            &config.carrier_config(),
            Some(self.cancel.child_token()),
        );
        let _cancel_on_drop = carrier.cancel.clone().drop_guard();

        let initial_control = match random_control(ControlState::Active) {
            Ok(message) => encode_control(&message),
            Err(error) => {
                carrier.close();
                abort_tasks(tasks).await;
                return Err(error.into());
            }
        };
        let control = match carrier
            .open_session(
                control_destination(),
                None,
                Some(&initial_control),
                SessionKind::Control,
            )
            .await
        {
            Ok(stream) => stream,
            Err(error) => {
                carrier.close();
                abort_tasks(tasks).await;
                return Err(error.into());
            }
        };

        let worker = Arc::new(PublicWorker {
            carrier: Arc::clone(&carrier),
            state: AtomicU8::new(0),
            tasks: Mutex::new(tasks),
        });
        let rejected = {
            let mut state = lock(&self.state);
            if state.closed {
                true
            } else {
                state.workers.push(Arc::clone(&worker));
                false
            }
        };
        if rejected {
            worker.close();
            worker.shutdown_tasks().await;
            return Err(ReverseError::Rejected("public portal is closed".into()).into());
        }
        self.accepted_workers.fetch_add(1, Ordering::AcqRel);

        let mut guard = RegistrationGuard {
            portal: self,
            worker: Arc::clone(&worker),
            active: true,
        };
        let heartbeat = tokio::spawn(run_heartbeat(control, Arc::clone(&worker), config));

        carrier.closed().await;

        heartbeat.abort();
        let _ = heartbeat.await;
        guard.release();
        worker.shutdown_tasks().await;

        match carrier.close_reason() {
            Some(reason) if !reason.is_clean() => Err(worker_close_error(reason).into()),
            _ => Ok(()),
        }
    }

    /// Opens one logical reverse mux session to `target` on a live worker,
    /// preferring ACTIVE workers and then the least loaded one (Go
    /// `PublicEndpoint.Admit`). `endpoints` carries optional reverse-mode
    /// source/local metadata placed in the mux `New` frame.
    pub async fn open_stream(
        &self,
        target: Destination,
        endpoints: Option<FrameEndpoints>,
    ) -> Result<ReverseSessionStream, crate::ProxyError> {
        let candidates = self.session_candidates()?;

        let mut session = None;
        let mut last_error = None;
        for worker in candidates {
            match worker
                .carrier
                .open_session(target.clone(), endpoints.clone(), None, SessionKind::Stream)
                .await
            {
                Ok(stream) => {
                    session = Some(stream);
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        let Some(session) = session else {
            let error =
                last_error.unwrap_or_else(|| ReverseError::NoWorkers(self.config.tag.clone()));
            return Err(error.into());
        };
        self.total_sessions.fetch_add(1, Ordering::AcqRel);
        Ok(session)
    }

    fn session_candidates(&self) -> Result<Vec<Arc<PublicWorker>>, crate::ProxyError> {
        let state = lock(&self.state);
        if state.closed {
            return Err(ReverseError::Rejected("public portal is closed".into()).into());
        }
        let mut candidates: Vec<_> = state
            .workers
            .iter()
            .filter(|worker| !worker.is_closed())
            .cloned()
            .collect();
        candidates.sort_by_key(|worker| (worker.state_rank(), worker.active_connections()));
        if candidates.is_empty() {
            return Err(ReverseError::NoWorkers(self.config.tag.clone()).into());
        }
        Ok(candidates)
    }

    /// Opens one logical reverse UDP session to `target` on a live worker.
    ///
    /// The first datagram emits the mux `New` frame with reverse endpoints
    /// (Go reverse mux wire format) or, when no endpoints are available, the
    /// optional 8-byte XUDP GlobalID.
    pub async fn open_udp_session(
        &self,
        target: Destination,
        global_id: Option<[u8; 8]>,
        endpoints: Option<FrameEndpoints>,
    ) -> Result<ReverseUdpSocket, crate::ProxyError> {
        let mut session = None;
        let mut last_error = None;
        for worker in self.session_candidates()? {
            match worker
                .carrier
                .reserve_udp_session(target.clone(), endpoints.clone(), global_id)
            {
                Ok(socket) => {
                    session = Some(socket);
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        let Some(session) = session else {
            let error =
                last_error.unwrap_or_else(|| ReverseError::NoWorkers(self.config.tag.clone()));
            return Err(error.into());
        };
        self.total_sessions.fetch_add(1, Ordering::AcqRel);
        Ok(session)
    }

    /// Opens one user logical session to `target` through the worker pool,
    /// optionally attaching the reverse-mode source/local endpoints.
    pub async fn dispatch<S>(
        &self,
        target: Destination,
        stream: S,
        endpoints: Option<FrameEndpoints>,
    ) -> Result<(), crate::ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.dispatch_with_cancel(target, stream, endpoints, None)
            .await
    }

    /// Like [`Self::dispatch`], cancelling the bridge when `cancel` fires.
    pub async fn dispatch_with_cancel<S>(
        &self,
        target: Destination,
        stream: S,
        endpoints: Option<FrameEndpoints>,
        cancel: Option<CancellationToken>,
    ) -> Result<(), crate::ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let session = self.open_stream(target, endpoints).await?;

        let (mut user_reader, mut user_writer) = split(stream);
        let (mut mux_reader, mut mux_writer) = split(session);
        let mut user_buffer = vec![0u8; MAX_PAYLOAD];
        let mut mux_buffer = vec![0u8; MAX_PAYLOAD];
        loop {
            tokio::select! {
                biased;
                _ = wait_cancel(cancel.as_ref()) => {
                    let _ = mux_writer.shutdown().await;
                    return Ok(());
                }
                result = user_reader.read(&mut user_buffer) => {
                    match result {
                        Ok(0) => {
                            let _ = mux_writer.shutdown().await;
                            return Ok(());
                        }
                        Ok(read) => {
                            if let Err(error) = mux_writer.write_all(&user_buffer[..read]).await {
                                return Err(ReverseError::Io(error).into());
                            }
                        }
                        Err(error) => return Err(ReverseError::Io(error).into()),
                    }
                }
                result = mux_reader.read(&mut mux_buffer) => {
                    match result {
                        Ok(0) => {
                            let _ = user_writer.shutdown().await;
                            return Ok(());
                        }
                        Ok(read) => {
                            if let Err(error) = user_writer.write_all(&mux_buffer[..read]).await {
                                return Err(ReverseError::Io(error).into());
                            }
                        }
                        Err(error) => {
                            let _ = user_writer.shutdown().await;
                            return Err(ReverseError::Io(error).into());
                        }
                    }
                }
            }
        }
    }
}

impl Drop for PublicPortal {
    fn drop(&mut self) {
        self.close();
    }
}

struct RegistrationGuard<'a> {
    portal: &'a PublicPortal,
    worker: Arc<PublicWorker>,
    active: bool,
}

impl RegistrationGuard<'_> {
    fn release(&mut self) {
        if self.active {
            self.active = false;
            self.portal.unregister(&self.worker);
        }
    }
}

impl Drop for RegistrationGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            self.worker.close();
            self.portal.unregister(&self.worker);
        }
    }
}

async fn abort_tasks(tasks: Vec<JoinHandle<()>>) {
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let _ = task.await;
    }
}

fn worker_close_error(reason: CloseReason) -> ReverseError {
    match reason {
        CloseReason::Protocol(message) => ReverseError::Protocol(message),
        CloseReason::Io(message) => ReverseError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            message,
        )),
        other => ReverseError::Closed(other.to_string()),
    }
}

async fn wait_cancel(token: Option<&CancellationToken>) {
    match token {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

async fn run_heartbeat(
    mut control: ReverseSessionStream,
    worker: Arc<PublicWorker>,
    config: PublicConfig,
) {
    let carrier = Arc::clone(&worker.carrier);
    let interval = if config.heartbeat_interval.is_zero() {
        Duration::from_millis(1)
    } else {
        config.heartbeat_interval
    };
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await;

    let inactivity = if config.worker_inactivity_timeout.is_zero() {
        Duration::from_secs(100 * 365 * 24 * 60 * 60)
    } else {
        config.worker_inactivity_timeout
    };
    let mut inactivity_timer = std::pin::pin!(tokio::time::sleep(inactivity));
    let active_every = u64::from(config.heartbeat_active_every.max(1));
    let mut ticks: u64 = 0;

    loop {
        tokio::select! {
            biased;
            _ = carrier.closed() => break,
            _ = inactivity_timer.as_mut() => {
                carrier.fail(CloseReason::IdleTimeout);
                break;
            }
            _ = ticker.tick() => {
                ticks = ticks.wrapping_add(1);
                let drain = carrier.total_connections() > config.drain_threshold;
                let state = if drain {
                    ControlState::Drain
                } else if ticks.is_multiple_of(active_every) {
                    ControlState::Active
                } else {
                    continue;
                };
                if drain {
                    worker.state.store(1, Ordering::Release);
                }
                let message = match random_control(state) {
                    Ok(message) => message,
                    Err(_) => {
                        carrier.close();
                        break;
                    }
                };
                let wire = encode_control(&message);
                if control.send_message(&wire).await.is_err() {
                    if !drain {
                        carrier.close();
                    }
                    break;
                }
                inactivity_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + inactivity);
                if drain {
                    let _ = control.shutdown().await;
                    drop(control);
                    // Go keeps PublicWorker's 24 h inactivity timer after the
                    // control stream closes; the carrier idle timer handles
                    // cleanup once active sessions drain.
                    tokio::select! {
                        biased;
                        _ = carrier.closed() => {}
                        _ = inactivity_timer.as_mut() => {
                            carrier.fail(CloseReason::IdleTimeout);
                        }
                    }
                    break;
                }
            }
        }
    }
}
