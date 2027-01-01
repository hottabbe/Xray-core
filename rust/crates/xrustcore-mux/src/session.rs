//! Shared mux.cool async session machinery: options, errors, framing, carrier,
//! bounded queues and the [`MuxStream`] byte-stream implementation.

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use xrustcore_net::{Destination, Network};

use crate::frame::{
    FrameMetadata, FrameOption, MAX_FRAME_PAYLOAD_SIZE, MAX_METADATA_SIZE, MuxError, SessionStatus,
    encode_frame,
};

/// A bidirectional byte stream returned by a [`MuxConnector`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

/// A boxed stream returned by [`MuxConnector::connect`].
pub type BoxStream = Box<dyn AsyncStream>;

/// Opens a target byte stream for one mux.cool logical stream.
///
/// The mux crate keeps this abstraction independent from `xrustcore-proxy` and
/// `xrustcore-transport`; future runtime integration can adapt its outbound
/// connector with a small wrapper.
#[async_trait]
pub trait MuxConnector: Send + Sync {
    /// Opens a stream to `dest`. Dropping the future cancels the dial.
    async fn connect(&self, dest: Destination) -> Result<BoxStream, MuxSessionError>;

    /// Dial with access to one logical TCP uplink. Append any bytes read
    /// from it to `prefix` so the mux relay can replay them in order.
    async fn connect_with_payload(
        &self,
        dest: Destination,
        _uplink: &mut (dyn AsyncRead + Unpin + Send),
        _prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, MuxSessionError> {
        self.connect(dest).await
    }
}

/// Default per-flow request/response mailbox byte budget matching Go policy
/// (`PerConnection = 512 KiB` on x86-64).
pub const DEFAULT_XUDP_BUFFER_BYTES: usize = 512 * 1024;

/// Policy for UDP/443 when routed through mux/XUDP (`xudpProxyUDP443` in Go).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum XudpProxyUdp443 {
    /// Reject UDP/443 through mux with a policy error (Go default).
    #[default]
    Reject,
    /// Allow UDP/443 through mux/XUDP.
    Allow,
    /// Signal that UDP/443 must bypass mux (Go `skip`).
    Skip,
}

impl XudpProxyUdp443 {
    /// Parses the Go/Hray configuration string.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "" | "reject" => Some(Self::Reject),
            "allow" => Some(Self::Allow),
            "skip" => Some(Self::Skip),
            _ => None,
        }
    }
}

/// Configuration for [`crate::MuxClient`] and [`crate::serve_mux`].
#[derive(Clone, Debug)]
pub struct MuxOptions {
    /// Maximum concurrent logical streams on one carrier (1..=65535).
    pub max_streams: usize,
    /// Bounded per-stream inbound frame queue capacity (in frames).
    pub stream_queue_capacity: usize,
    /// Global budget for queued inbound payload bytes across all streams.
    pub global_queue_bytes: usize,
    /// Bounded carrier write queue capacity (in frames/control messages).
    pub write_queue_capacity: usize,
    /// Close the carrier after this much inactivity while no streams are active.
    pub idle_timeout: Option<Duration>,
    /// Optional periodic `KeepAlive` heartbeat interval.
    pub keepalive_interval: Option<Duration>,
    /// Optional timeout for server target connects.
    pub connect_timeout: Option<Duration>,
    /// Optional parent cancellation token; dropping/cancelling it closes the carrier.
    pub cancel: Option<CancellationToken>,
    /// Hray `hrayNoUdpMux`: forbid opening UDP/XUDP sessions through mux.
    ///
    /// In Go/Hray this flag makes the outbound skip mux for UDP (so UDP uses a
    /// separate connection); at this crate boundary it is reported as
    /// [`MuxSessionError::UdpMuxDisabled`] so callers can take the non-mux path.
    /// TCP mux streams are unaffected.
    pub hray_no_udp_mux: bool,
    /// Go/Hray `xudpProxyUDP443` policy for UDP/443 through mux.
    pub xudp_proxy_udp_443: XudpProxyUdp443,
    /// How long a detached server-side XUDP GlobalID association is retained
    /// before the lazy sweep expires it (Go `XUDPManager` uses one minute).
    pub xudp_expire: Duration,
    /// Sweep interval for detached server-side XUDP associations. The sweep
    /// task is only armed while the association table is non-empty.
    pub xudp_sweep_interval: Duration,
    /// Per-flow request/response mailbox byte limit for server-side XUDP
    /// associations. `Some(n)` mirrors Go's `PerConnection` buffer policy;
    /// `None` means unlimited. Defaults to 512 KiB.
    pub xudp_buffer_bytes: Option<usize>,
}

impl Default for MuxOptions {
    fn default() -> Self {
        Self {
            max_streams: 256,
            stream_queue_capacity: 32,
            global_queue_bytes: 4 * 1024 * 1024,
            write_queue_capacity: 128,
            idle_timeout: Some(Duration::from_secs(60)),
            keepalive_interval: None,
            connect_timeout: None,
            cancel: None,
            hray_no_udp_mux: false,
            xudp_proxy_udp_443: XudpProxyUdp443::Reject,
            xudp_expire: Duration::from_secs(60),
            xudp_sweep_interval: Duration::from_secs(60),
            xudp_buffer_bytes: Some(DEFAULT_XUDP_BUFFER_BYTES),
        }
    }
}

impl MuxOptions {
    /// Client defaults matching the Go client carrier idle interval (16 s).
    pub fn client_default() -> Self {
        Self {
            idle_timeout: Some(Duration::from_secs(16)),
            ..Self::default()
        }
    }

    /// Server defaults matching the Go server carrier idle interval (60 s).
    pub fn server_default() -> Self {
        Self::default()
    }

    /// Sets a parent cancellation token.
    pub fn with_cancel(mut self, token: CancellationToken) -> Self {
        self.cancel = Some(token);
        self
    }
}

/// Errors returned by the async mux session layer.
#[derive(Debug, thiserror::Error)]
pub enum MuxSessionError {
    /// Wire framing or metadata failed validation.
    #[error(transparent)]
    Codec(#[from] MuxError),
    /// Underlying transport I/O failed.
    #[error("mux I/O error: {0}")]
    Io(#[from] io::Error),
    /// The carrier is closed or shutting down.
    #[error("mux connection is closed: {0}")]
    Closed(String),
    /// `max_streams` concurrent logical streams are already active.
    #[error("mux stream limit reached ({0})")]
    StreamLimit(usize),
    /// No unused 16-bit session identifier remains.
    #[error("mux session id space exhausted")]
    SessionIdExhausted,
    /// Only TCP logical streams are implemented in this layer.
    #[error("unsupported mux target network {0}")]
    UnsupportedNetwork(Network),
    /// A peer sent a frame that is invalid in the current session state.
    #[error("mux protocol error: {0}")]
    Protocol(String),
    /// Opening the target stream failed or timed out.
    #[error("mux target connect failed: {0}")]
    Connect(String),
    /// Hray `hrayNoUdpMux` forbids UDP/XUDP sessions through mux.
    #[error("UDP over mux is disabled by hrayNoUdpMux; use a separate UDP path")]
    UdpMuxDisabled,
    /// `xudpProxyUDP443=reject` (Go default) rejected UDP/443.
    #[error("XUDP policy rejected UDP/443 traffic")]
    Udp443Rejected,
    /// `xudpProxyUDP443=skip` requires UDP/443 to bypass mux.
    #[error("XUDP policy skipped UDP/443 traffic (bypass mux)")]
    Udp443Skipped,
    /// A UDP datagram was empty or exceeded the XUDP payload limit.
    #[error("invalid UDP datagram: {0}")]
    InvalidDatagram(String),
}

impl MuxSessionError {
    fn from_close(reason: &MuxCloseReason) -> Self {
        match reason {
            MuxCloseReason::Protocol(message) => Self::Protocol(message.clone()),
            MuxCloseReason::Io(message) => Self::Io(io::Error::new(
                io::ErrorKind::ConnectionReset,
                message.clone(),
            )),
            other => Self::Closed(other.to_string()),
        }
    }
}

/// Why a mux carrier closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MuxCloseReason {
    /// Local graceful or immediate shutdown.
    LocalShutdown,
    /// Carrier idle timer expired with no active streams.
    IdleTimeout,
    /// Peer closed the underlying byte stream cleanly between frames.
    PeerEof,
    /// Carrier-level I/O failure.
    Io(String),
    /// Malformed frame or session-state violation.
    Protocol(String),
    /// Parent cancellation token fired.
    Cancelled,
}

impl fmt::Display for MuxCloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalShutdown => f.write_str("local shutdown"),
            Self::IdleTimeout => f.write_str("idle timeout"),
            Self::PeerEof => f.write_str("peer closed the underlying stream"),
            Self::Io(message) => write!(f, "I/O error: {message}"),
            Self::Protocol(message) => write!(f, "protocol error: {message}"),
            Self::Cancelled => f.write_str("cancelled"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StreamFailure {
    pub(crate) kind: io::ErrorKind,
    pub(crate) message: String,
}

impl StreamFailure {
    pub(crate) fn new(kind: io::ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn to_io_error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }

    fn from_close_reason(reason: &MuxCloseReason) -> Self {
        let message = format!("mux connection closed: {reason}");
        match reason {
            MuxCloseReason::IdleTimeout => Self::new(io::ErrorKind::TimedOut, message),
            MuxCloseReason::PeerEof => Self::new(io::ErrorKind::UnexpectedEof, message),
            MuxCloseReason::Protocol(_) => Self::new(io::ErrorKind::InvalidData, message),
            MuxCloseReason::Io(_) => Self::new(io::ErrorKind::ConnectionReset, message),
            MuxCloseReason::LocalShutdown | MuxCloseReason::Cancelled => {
                Self::new(io::ErrorKind::ConnectionAborted, message)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum RemoteState {
    Open,
    End,
    Error(StreamFailure),
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionKind {
    Tcp,
    Udp,
}

#[derive(Clone, Debug)]
/// Shared, downward-adjustable cap on concurrent logical streams in one
/// carrier. The client starts it at its local `MuxOptions::max_streams`; a
/// negotiated server hint may lower it while in-flight streams continue.
#[derive(Clone, Debug)]
pub struct StreamLimit(Arc<AtomicUsize>);

impl StreamLimit {
    /// Creates a limit clamped to the mux.cool 16-bit stream-ID range.
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(AtomicUsize::new(
            limit.clamp(1, usize::from(u16::MAX)),
        )))
    }

    /// Returns the current limit.
    pub fn get(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }

    /// Lowers the limit, never raising it. Zero is ignored. Returns the new
    /// limit.
    pub fn lower(&self, limit: usize) -> usize {
        if limit == 0 {
            return self.get();
        }
        let limit = limit.clamp(1, usize::from(u16::MAX));
        self.0.fetch_min(limit, Ordering::AcqRel).min(limit)
    }
}

pub(crate) struct Limits {
    pub(crate) max_streams: usize,
    pub(crate) stream_queue_capacity: usize,
    pub(crate) global_queue_bytes: usize,
    pub(crate) write_queue_capacity: usize,
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) keepalive_interval: Option<Duration>,
    pub(crate) connect_timeout: Option<Duration>,
    pub(crate) hray_no_udp_mux: bool,
    pub(crate) xudp_proxy_udp_443: XudpProxyUdp443,
    pub(crate) xudp_expire: Duration,
    pub(crate) xudp_sweep_interval: Duration,
    pub(crate) xudp_buffer_bytes: Option<usize>,
}

impl Limits {
    pub(crate) fn from_options(options: &MuxOptions) -> Self {
        Self {
            max_streams: options.max_streams.clamp(1, usize::from(u16::MAX)),
            stream_queue_capacity: options.stream_queue_capacity.max(1),
            global_queue_bytes: options.global_queue_bytes.max(MAX_FRAME_PAYLOAD_SIZE),
            write_queue_capacity: options.write_queue_capacity.max(1),
            idle_timeout: options.idle_timeout,
            keepalive_interval: options.keepalive_interval.filter(|value| !value.is_zero()),
            connect_timeout: options.connect_timeout,
            hray_no_udp_mux: options.hray_no_udp_mux,
            xudp_proxy_udp_443: options.xudp_proxy_udp_443,
            xudp_expire: options.xudp_expire,
            xudp_sweep_interval: if options.xudp_sweep_interval.is_zero() {
                Duration::from_millis(1)
            } else {
                options.xudp_sweep_interval
            },
            xudp_buffer_bytes: options.xudp_buffer_bytes,
        }
    }
}

pub(crate) struct InboundChunk {
    pub(crate) data: Vec<u8>,
    pub(crate) target: Option<Destination>,
    _permit: Option<OwnedSemaphorePermit>,
}

pub(crate) struct SessionEntry {
    pub(crate) id: u16,
    pub(crate) cancel: CancellationToken,
    pub(crate) kind: SessionKind,
    inbound_tx: Mutex<Option<mpsc::Sender<InboundChunk>>>,
    remote: Mutex<RemoteState>,
    end_queued: AtomicBool,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl SessionEntry {
    fn new(
        id: u16,
        cancel: CancellationToken,
        tx: mpsc::Sender<InboundChunk>,
        kind: SessionKind,
    ) -> Self {
        Self {
            id,
            cancel,
            kind,
            inbound_tx: Mutex::new(Some(tx)),
            remote: Mutex::new(RemoteState::Open),
            end_queued: AtomicBool::new(false),
            task: Mutex::new(None),
        }
    }

    pub(crate) const fn is_udp(&self) -> bool {
        matches!(self.kind, SessionKind::Udp)
    }

    pub(crate) fn tx_clone(&self) -> Option<mpsc::Sender<InboundChunk>> {
        lock(&self.inbound_tx).clone()
    }

    pub(crate) fn remote_state(&self) -> RemoteState {
        lock(&self.remote).clone()
    }

    pub(crate) fn set_remote_end(&self) {
        {
            let mut remote = lock(&self.remote);
            if matches!(*remote, RemoteState::Open) {
                *remote = RemoteState::End;
            }
        }
        self.close_inbound();
    }

    pub(crate) fn set_remote_error(&self, failure: StreamFailure) {
        {
            let mut remote = lock(&self.remote);
            if !matches!(*remote, RemoteState::Error(_)) {
                *remote = RemoteState::Error(failure);
            }
        }
        self.close_inbound();
        self.cancel.cancel();
    }

    pub(crate) fn close_inbound(&self) {
        let _ = lock(&self.inbound_tx).take();
    }

    pub(crate) fn end_queued(&self) -> bool {
        self.end_queued.load(Ordering::Acquire)
    }

    pub(crate) fn swap_end_queued(&self, value: bool) -> bool {
        self.end_queued.swap(value, Ordering::AcqRel)
    }

    pub(crate) fn mark_end_queued(&self) {
        self.end_queued.store(true, Ordering::Release);
    }

    pub(crate) fn set_task(&self, handle: JoinHandle<()>) {
        *lock(&self.task) = Some(handle);
    }

    pub(crate) fn abort_task(&self) {
        if let Some(handle) = lock(&self.task).take() {
            handle.abort();
        }
    }
}

pub(crate) enum OutboundMessage {
    Frame {
        bytes: Vec<u8>,
        ack: Option<oneshot::Sender<Result<(), StreamFailure>>>,
    },
    Flush {
        ack: oneshot::Sender<Result<(), StreamFailure>>,
    },
}

struct CarrierState {
    close_reason: Option<MuxCloseReason>,
    closing: bool,
    sessions: HashMap<u16, Arc<SessionEntry>>,
    stream_release_notify: Option<Arc<Notify>>,
    next_id: u32,
    /// Session IDs with a pending bounded `End` response for unknown `Keep`
    /// frames (Go `carrier.ready[id] == nil`, capped at 16).
    unknown_ends: std::collections::VecDeque<u16>,
}

pub(crate) struct Carrier {
    pub(crate) limits: Limits,
    stream_limit: StreamLimit,
    cancel: CancellationToken,
    state: Mutex<CarrierState>,
    write_tx: mpsc::Sender<OutboundMessage>,
    global_budget: Arc<Semaphore>,
    active: AtomicUsize,
    last_activity: Mutex<Instant>,
    unknown_notify: Notify,
}

impl Carrier {
    pub(crate) fn new(options: &MuxOptions) -> (Arc<Self>, mpsc::Receiver<OutboundMessage>) {
        let limits = Limits::from_options(options);
        let stream_limit = StreamLimit::new(limits.max_streams);
        Self::new_inner(options, stream_limit)
    }

    pub(crate) fn new_with_limit(
        options: &MuxOptions,
        stream_limit: StreamLimit,
    ) -> (Arc<Self>, mpsc::Receiver<OutboundMessage>) {
        Self::new_inner(options, stream_limit)
    }

    fn new_inner(
        options: &MuxOptions,
        stream_limit: StreamLimit,
    ) -> (Arc<Self>, mpsc::Receiver<OutboundMessage>) {
        let limits = Limits::from_options(options);
        let cancel = options
            .cancel
            .as_ref()
            .map_or_else(CancellationToken::new, CancellationToken::child_token);
        let (write_tx, write_rx) = mpsc::channel(limits.write_queue_capacity);
        let carrier = Arc::new(Self {
            limits: limits.clone(),
            stream_limit,
            cancel,
            state: Mutex::new(CarrierState {
                close_reason: None,
                closing: false,
                sessions: HashMap::new(),
                stream_release_notify: None,
                next_id: 1,
                unknown_ends: std::collections::VecDeque::new(),
            }),
            write_tx,
            global_budget: Arc::new(Semaphore::new(limits.global_queue_bytes)),
            active: AtomicUsize::new(0),
            last_activity: Mutex::new(Instant::now()),
            unknown_notify: Notify::new(),
        });
        (carrier, write_rx)
    }

    pub(crate) fn stream_limit(&self) -> &StreamLimit {
        &self.stream_limit
    }

    pub(crate) fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub(crate) fn touch_activity(&self) {
        *lock(&self.last_activity) = Instant::now();
    }

    fn last_activity(&self) -> Instant {
        *lock(&self.last_activity)
    }

    pub(crate) fn close_reason(&self) -> Option<MuxCloseReason> {
        lock(&self.state).close_reason.clone()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }

    pub(crate) fn active_streams(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) fn set_stream_release_notify(&self, notify: Arc<Notify>) {
        lock(&self.state).stream_release_notify = Some(notify);
    }

    pub(crate) fn closed_error(&self) -> MuxSessionError {
        match self.close_reason() {
            Some(reason) => MuxSessionError::from_close(&reason),
            None => MuxSessionError::Closed("cancelled".into()),
        }
    }

    pub(crate) fn begin_shutdown(&self) {
        lock(&self.state).closing = true;
    }

    pub(crate) fn fail(&self, reason: MuxCloseReason) {
        let (sessions, effective) = {
            let mut state = lock(&self.state);
            let effective = match state.close_reason.clone() {
                Some(existing) => existing,
                None => {
                    state.close_reason = Some(reason.clone());
                    reason
                }
            };
            state.closing = true;
            state.unknown_ends.clear();
            let sessions = std::mem::take(&mut state.sessions);
            (sessions, effective)
        };
        self.active.store(0, Ordering::Release);
        self.cancel.cancel();
        self.unknown_notify.notify_waiters();
        if sessions.is_empty() {
            return;
        }
        let failure = StreamFailure::from_close_reason(&effective);
        for entry in sessions.values() {
            entry.set_remote_error(failure.clone());
            entry.abort_task();
        }
    }

    pub(crate) fn get_session(&self, id: u16) -> Option<Arc<SessionEntry>> {
        lock(&self.state).sessions.get(&id).cloned()
    }

    pub(crate) fn session_snapshot(&self) -> Vec<(u16, Arc<SessionEntry>)> {
        lock(&self.state)
            .sessions
            .iter()
            .map(|(id, entry)| (*id, Arc::clone(entry)))
            .collect()
    }

    pub(crate) fn remove_session(&self, id: u16, entry: &Arc<SessionEntry>) -> bool {
        let notify = {
            let mut state = lock(&self.state);
            if !state
                .sessions
                .get(&id)
                .is_some_and(|current| Arc::ptr_eq(current, entry))
            {
                return false;
            }
            state.sessions.remove(&id);
            self.active.fetch_sub(1, Ordering::AcqRel);
            state.stream_release_notify.clone()
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
        entry.close_inbound();
        self.touch_activity();
        true
    }

    pub(crate) fn take_session(&self, id: u16) -> Option<Arc<SessionEntry>> {
        let entry = lock(&self.state).sessions.remove(&id)?;
        self.active.fetch_sub(1, Ordering::AcqRel);
        entry.set_remote_error(StreamFailure::new(
            io::ErrorKind::ConnectionAborted,
            "mux session replaced",
        ));
        entry.abort_task();
        self.touch_activity();
        Some(entry)
    }

    pub(crate) fn insert_stream(
        &self,
    ) -> Result<(u16, Arc<SessionEntry>, mpsc::Receiver<InboundChunk>), MuxSessionError> {
        self.insert_stream_with_kind(SessionKind::Tcp)
    }

    pub(crate) fn insert_udp_stream(
        &self,
    ) -> Result<(u16, Arc<SessionEntry>, mpsc::Receiver<InboundChunk>), MuxSessionError> {
        self.insert_stream_with_kind(SessionKind::Udp)
    }

    /// Registers a UDP logical stream with a fixed session ID (used for Go's
    /// `singleXUDP` session ID zero).
    pub(crate) fn insert_fixed_udp_stream(
        &self,
        id: u16,
    ) -> Result<(u16, Arc<SessionEntry>, mpsc::Receiver<InboundChunk>), MuxSessionError> {
        let mut state = lock(&self.state);
        if let Some(reason) = &state.close_reason {
            return Err(MuxSessionError::from_close(reason));
        }
        if state.closing {
            return Err(MuxSessionError::Closed(
                "mux connection is shutting down".into(),
            ));
        }
        let stream_limit = self.stream_limit.get();
        if state.sessions.len() >= stream_limit {
            return Err(MuxSessionError::StreamLimit(stream_limit));
        }
        if state.sessions.contains_key(&id) {
            return Err(MuxSessionError::Protocol(format!(
                "duplicate mux session id {id}"
            )));
        }
        self.invalidate_unknown_locked(&mut state, id);
        let (tx, rx) = mpsc::channel(self.limits.stream_queue_capacity);
        let entry = Arc::new(SessionEntry::new(
            id,
            self.cancel.child_token(),
            tx,
            SessionKind::Udp,
        ));
        state.sessions.insert(id, Arc::clone(&entry));
        self.active.fetch_add(1, Ordering::AcqRel);
        drop(state);
        self.touch_activity();
        Ok((id, entry, rx))
    }

    fn insert_stream_with_kind(
        &self,
        kind: SessionKind,
    ) -> Result<(u16, Arc<SessionEntry>, mpsc::Receiver<InboundChunk>), MuxSessionError> {
        let mut state = lock(&self.state);
        if let Some(reason) = &state.close_reason {
            return Err(MuxSessionError::from_close(reason));
        }
        if state.closing {
            return Err(MuxSessionError::Closed(
                "mux connection is shutting down".into(),
            ));
        }
        let stream_limit = self.stream_limit.get();
        if state.sessions.len() >= stream_limit {
            return Err(MuxSessionError::StreamLimit(stream_limit));
        }
        let start = if state.next_id == 0 { 1 } else { state.next_id };
        let mut chosen = None;
        for offset in 0..u32::from(u16::MAX) {
            let candidate = ((start - 1 + offset) % u32::from(u16::MAX)) + 1;
            let Ok(id) = u16::try_from(candidate) else {
                continue;
            };
            if !state.sessions.contains_key(&id) {
                chosen = Some(id);
                state.next_id = if candidate == u32::from(u16::MAX) {
                    1
                } else {
                    candidate + 1
                };
                break;
            }
        }
        let Some(id) = chosen else {
            return Err(MuxSessionError::SessionIdExhausted);
        };
        self.invalidate_unknown_locked(&mut state, id);
        let (tx, rx) = mpsc::channel(self.limits.stream_queue_capacity);
        let entry = Arc::new(SessionEntry::new(id, self.cancel.child_token(), tx, kind));
        state.sessions.insert(id, Arc::clone(&entry));
        self.active.fetch_add(1, Ordering::AcqRel);
        drop(state);
        self.touch_activity();
        Ok((id, entry, rx))
    }

    pub(crate) fn insert_server_session(
        &self,
        id: u16,
        kind: SessionKind,
    ) -> Result<(Arc<SessionEntry>, mpsc::Receiver<InboundChunk>), MuxSessionError> {
        let mut state = lock(&self.state);
        if let Some(reason) = &state.close_reason {
            return Err(MuxSessionError::from_close(reason));
        }
        if state.closing {
            return Err(MuxSessionError::Closed(
                "mux connection is shutting down".into(),
            ));
        }
        let stream_limit = self.stream_limit.get();
        if state.sessions.len() >= stream_limit {
            return Err(MuxSessionError::StreamLimit(stream_limit));
        }
        if state.sessions.contains_key(&id) {
            return Err(MuxSessionError::Protocol(format!(
                "duplicate mux session id {id}"
            )));
        }
        self.invalidate_unknown_locked(&mut state, id);
        let (tx, rx) = mpsc::channel(self.limits.stream_queue_capacity);
        let entry = Arc::new(SessionEntry::new(id, self.cancel.child_token(), tx, kind));
        state.sessions.insert(id, Arc::clone(&entry));
        self.active.fetch_add(1, Ordering::AcqRel);
        drop(state);
        self.touch_activity();
        Ok((entry, rx))
    }

    fn invalidate_unknown_locked(&self, state: &mut CarrierState, id: u16) {
        let before = state.unknown_ends.len();
        state.unknown_ends.retain(|value| *value != id);
        if state.unknown_ends.len() != before {
            self.unknown_notify.notify_waiters();
        }
    }

    /// Queues one graceful `End` for an unknown `Keep` session ID, mirroring
    /// Go `carrier.unknownEnd`: at most 16 pending IDs and no response when a
    /// session with the same ID is registered concurrently.
    pub(crate) async fn unknown_end(&self, id: u16) {
        loop {
            let notified = self.unknown_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.close_reason.is_some()
                    || state.closing
                    || state.sessions.contains_key(&id)
                    || state.unknown_ends.contains(&id)
                {
                    return;
                }
                if state.unknown_ends.len() < 16 {
                    state.unknown_ends.push_back(id);
                    break;
                }
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return,
                _ = &mut notified => {}
            }
        }
        let result = match encode_end_frame(id, false) {
            Ok(bytes) => self.send_frame_bytes(bytes).await,
            Err(error) => Err(error),
        };
        {
            let mut state = lock(&self.state);
            state.unknown_ends.retain(|value| *value != id);
            drop(state);
            self.unknown_notify.notify_waiters();
        }
        let _ = result;
    }

    pub(crate) async fn send_message(
        &self,
        message: OutboundMessage,
    ) -> Result<(), MuxSessionError> {
        if self.is_closed() {
            return Err(self.closed_error());
        }
        let result = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(self.closed_error()),
            result = self.write_tx.send(message) => result,
        };
        match result {
            Ok(()) => {
                self.touch_activity();
                Ok(())
            }
            Err(_) => Err(self.closed_error()),
        }
    }

    pub(crate) async fn send_frame_bytes(&self, bytes: Vec<u8>) -> Result<(), MuxSessionError> {
        self.send_message(OutboundMessage::Frame { bytes, ack: None })
            .await
    }

    pub(crate) fn try_send_frame(&self, bytes: Vec<u8>) -> Result<(), Vec<u8>> {
        if self.is_closed() {
            return Err(bytes);
        }
        match self
            .write_tx
            .try_send(OutboundMessage::Frame { bytes, ack: None })
        {
            Ok(()) => {
                self.touch_activity();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(OutboundMessage::Frame { bytes, .. }))
            | Err(mpsc::error::TrySendError::Closed(OutboundMessage::Frame { bytes, .. })) => {
                Err(bytes)
            }
            Err(mpsc::error::TrySendError::Full(_)) | Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(Vec::new())
            }
        }
    }

    pub(crate) async fn flush(&self) -> Result<(), MuxSessionError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.send_message(OutboundMessage::Flush { ack: ack_tx })
            .await?;
        let result = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return Err(self.closed_error()),
            result = ack_rx => result,
        };
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(failure)) => Err(MuxSessionError::Io(failure.to_io_error())),
            Err(_) => Err(self.closed_error()),
        }
    }
}

pub(crate) fn encode_new_frame(id: u16, target: &Destination) -> Result<Vec<u8>, MuxSessionError> {
    let metadata = FrameMetadata {
        session_id: id,
        status: SessionStatus::New,
        option: FrameOption::NONE,
        target: Some(target.clone()),
        global_id: None,
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, None, &mut output)?;
    Ok(output)
}

pub(crate) fn encode_data_frame(id: u16, payload: &[u8]) -> Result<Vec<u8>, MuxSessionError> {
    let metadata = FrameMetadata {
        session_id: id,
        status: SessionStatus::Keep,
        option: FrameOption::DATA,
        target: None,
        global_id: None,
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, Some(payload), &mut output)?;
    Ok(output)
}

pub(crate) fn encode_new_udp_frame(
    id: u16,
    target: &Destination,
    global_id: [u8; 8],
    payload: &[u8],
) -> Result<Vec<u8>, MuxSessionError> {
    let metadata = FrameMetadata {
        session_id: id,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        target: Some(target.clone()),
        global_id: Some(global_id),
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, Some(payload), &mut output)?;
    Ok(output)
}

pub(crate) fn encode_udp_keep_frame(
    id: u16,
    target: Option<&Destination>,
    payload: &[u8],
) -> Result<Vec<u8>, MuxSessionError> {
    let metadata = FrameMetadata {
        session_id: id,
        status: SessionStatus::Keep,
        option: FrameOption::DATA,
        target: target.cloned(),
        global_id: None,
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, Some(payload), &mut output)?;
    Ok(output)
}

pub(crate) fn encode_end_frame(id: u16, failed: bool) -> Result<Vec<u8>, MuxSessionError> {
    let metadata = FrameMetadata {
        session_id: id,
        status: SessionStatus::End,
        option: if failed {
            FrameOption::ERROR
        } else {
            FrameOption::NONE
        },
        target: None,
        global_id: None,
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, None, &mut output)?;
    Ok(output)
}

fn encode_keepalive_frame() -> Result<Vec<u8>, MuxSessionError> {
    let metadata = FrameMetadata {
        session_id: 0,
        status: SessionStatus::KeepAlive,
        option: FrameOption::NONE,
        target: None,
        global_id: None,
        endpoints: None,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, None, &mut output)?;
    Ok(output)
}

pub(crate) async fn send_end_once(
    carrier: &Carrier,
    id: u16,
    entry: &SessionEntry,
    failed: bool,
) -> Result<(), MuxSessionError> {
    if entry.swap_end_queued(true) {
        return Ok(());
    }
    let bytes = match encode_end_frame(id, failed) {
        Ok(bytes) => bytes,
        Err(error) => {
            entry.swap_end_queued(false);
            return Err(error);
        }
    };
    if let Err(error) = carrier.send_frame_bytes(bytes).await {
        entry.swap_end_queued(false);
        return Err(error);
    }
    Ok(())
}

pub(crate) async fn send_end_best_effort(carrier: &Carrier, entry: &SessionEntry, failed: bool) {
    let _ = send_end_once(carrier, entry.id, entry, failed).await;
}

pub(crate) async fn enqueue_data(
    carrier: &Arc<Carrier>,
    entry: &Arc<SessionEntry>,
    payload: Vec<u8>,
) -> bool {
    enqueue_inbound(carrier, entry, payload, None).await
}

pub(crate) async fn enqueue_datagram(
    carrier: &Arc<Carrier>,
    entry: &Arc<SessionEntry>,
    payload: Vec<u8>,
    target: Option<Destination>,
) -> bool {
    enqueue_inbound(carrier, entry, payload, target).await
}

async fn enqueue_inbound(
    carrier: &Arc<Carrier>,
    entry: &Arc<SessionEntry>,
    payload: Vec<u8>,
    target: Option<Destination>,
) -> bool {
    if payload.is_empty() {
        return true;
    }
    if entry.cancel.is_cancelled() || entry.tx_clone().is_none() {
        return false;
    }
    let Some(tx) = entry.tx_clone() else {
        return false;
    };
    let Ok(permits) = u32::try_from(payload.len()) else {
        return false;
    };
    let budget = Arc::clone(&carrier.global_budget);
    let carrier_cancel = carrier.cancel_token();
    let permit = tokio::select! {
        biased;
        _ = entry.cancel.cancelled() => return false,
        _ = carrier_cancel.cancelled() => return false,
        permit = budget.acquire_many_owned(permits) => match permit {
            Ok(permit) => permit,
            Err(_) => return false,
        },
    };
    let chunk = InboundChunk {
        data: payload,
        target,
        _permit: Some(permit),
    };
    tokio::select! {
        biased;
        _ = entry.cancel.cancelled() => false,
        _ = carrier_cancel.cancelled() => false,
        result = tx.send(chunk) => result.is_ok(),
    }
}

pub(crate) struct OwnedFrame {
    pub(crate) metadata: FrameMetadata,
    pub(crate) payload: Option<Vec<u8>>,
}

async fn read_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<bool, MuxSessionError> {
    let mut filled = 0;
    while filled < buffer.len() {
        let read = reader.read(&mut buffer[filled..]).await?;
        if read == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(MuxSessionError::Codec(MuxError::Truncated));
        }
        filled += read;
    }
    Ok(true)
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<OwnedFrame>, MuxSessionError> {
    let mut length_bytes = [0u8; 2];
    if !read_into(reader, &mut length_bytes).await? {
        return Ok(None);
    }
    let metadata_len = usize::from(u16::from_be_bytes(length_bytes));
    if metadata_len > MAX_METADATA_SIZE {
        return Err(MuxSessionError::Codec(MuxError::MetadataTooLarge(
            metadata_len,
        )));
    }
    let mut body = vec![0u8; metadata_len];
    if !read_into(reader, &mut body).await? {
        return Err(MuxSessionError::Codec(MuxError::Truncated));
    }
    let mut metadata_bytes = Vec::with_capacity(2 + metadata_len);
    metadata_bytes.extend_from_slice(&length_bytes);
    metadata_bytes.extend_from_slice(&body);
    let (metadata, _) = crate::frame::decode_metadata(&metadata_bytes, false)?;
    let payload = if metadata.option.has_data() {
        let mut length_bytes = [0u8; 2];
        if !read_into(reader, &mut length_bytes).await? {
            return Err(MuxSessionError::Codec(MuxError::Truncated));
        }
        let payload_len = usize::from(u16::from_be_bytes(length_bytes));
        if payload_len > MAX_FRAME_PAYLOAD_SIZE {
            return Err(MuxSessionError::Codec(MuxError::PacketTooLarge(
                payload_len,
            )));
        }
        let mut payload = vec![0u8; payload_len];
        if !read_into(reader, &mut payload).await? {
            return Err(MuxSessionError::Codec(MuxError::Truncated));
        }
        Some(payload)
    } else {
        None
    };
    Ok(Some(OwnedFrame { metadata, payload }))
}

enum OutboundOutcome {
    Ok,
    Cancelled,
    Failed(io::Error),
}

async fn process_outbound<S>(
    write_half: &mut WriteHalf<S>,
    cancel: &CancellationToken,
    message: OutboundMessage,
) -> OutboundOutcome
where
    S: AsyncWrite + Unpin,
{
    match message {
        OutboundMessage::Frame { bytes, ack } => {
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => return OutboundOutcome::Cancelled,
                result = async {
                    write_half.write_all(&bytes).await?;
                    write_half.flush().await
                } => result,
            };
            match result {
                Ok(()) => {
                    if let Some(ack) = ack {
                        let _ = ack.send(Ok(()));
                    }
                    OutboundOutcome::Ok
                }
                Err(error) => {
                    if let Some(ack) = ack {
                        let _ = ack.send(Err(StreamFailure::new(error.kind(), error.to_string())));
                    }
                    OutboundOutcome::Failed(error)
                }
            }
        }
        OutboundMessage::Flush { ack } => {
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => return OutboundOutcome::Cancelled,
                result = write_half.flush() => result,
            };
            match result {
                Ok(()) => {
                    let _ = ack.send(Ok(()));
                    OutboundOutcome::Ok
                }
                Err(error) => {
                    let _ = ack.send(Err(StreamFailure::new(error.kind(), error.to_string())));
                    OutboundOutcome::Failed(error)
                }
            }
        }
    }
}

async fn process_outbound_no_cancel<S>(
    write_half: &mut WriteHalf<S>,
    message: OutboundMessage,
) -> bool
where
    S: AsyncWrite + Unpin,
{
    match message {
        OutboundMessage::Frame { bytes, ack } => {
            let result = async {
                write_half.write_all(&bytes).await?;
                write_half.flush().await
            }
            .await;
            match result {
                Ok(()) => {
                    if let Some(ack) = ack {
                        let _ = ack.send(Ok(()));
                    }
                    true
                }
                Err(error) => {
                    if let Some(ack) = ack {
                        let _ = ack.send(Err(StreamFailure::new(error.kind(), error.to_string())));
                    }
                    false
                }
            }
        }
        OutboundMessage::Flush { ack } => {
            let result = write_half.flush().await;
            match result {
                Ok(()) => {
                    let _ = ack.send(Ok(()));
                    true
                }
                Err(error) => {
                    let _ = ack.send(Err(StreamFailure::new(error.kind(), error.to_string())));
                    false
                }
            }
        }
    }
}

pub(crate) async fn writer_task<S>(
    mut write_half: WriteHalf<S>,
    mut write_rx: mpsc::Receiver<OutboundMessage>,
    carrier: Arc<Carrier>,
) where
    S: AsyncWrite + Unpin + Send,
{
    let cancel = carrier.cancel_token();
    loop {
        let message = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let drain = async {
                    while let Ok(message) = write_rx.try_recv() {
                        if !process_outbound_no_cancel(&mut write_half, message).await {
                            break;
                        }
                    }
                };
                let _ = tokio::time::timeout(Duration::from_millis(50), drain).await;
                break;
            }
            message = write_rx.recv() => match message {
                Some(message) => message,
                None => break,
            },
        };
        match process_outbound(&mut write_half, &cancel, message).await {
            OutboundOutcome::Ok => {}
            OutboundOutcome::Cancelled => break,
            OutboundOutcome::Failed(error) => {
                carrier.fail(MuxCloseReason::Io(error.to_string()));
                break;
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(50), write_half.shutdown()).await;
}

pub(crate) async fn idle_task(carrier: Arc<Carrier>, timeout: Duration) {
    let cancel = carrier.cancel_token();
    loop {
        let now = Instant::now();
        let last = carrier.last_activity();
        let active = carrier.active_streams();
        let deadline = if active == 0 {
            last + timeout
        } else {
            now + timeout
        };
        let wait = deadline.saturating_duration_since(now);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(wait) => {}
        }
        if cancel.is_cancelled() {
            break;
        }
        if carrier.active_streams() == 0
            && Instant::now().saturating_duration_since(carrier.last_activity()) >= timeout
        {
            carrier.fail(MuxCloseReason::IdleTimeout);
            break;
        }
    }
}

pub(crate) async fn keepalive_task(carrier: Arc<Carrier>, interval: Duration) {
    let cancel = carrier.cancel_token();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(interval) => {}
        }
        if cancel.is_cancelled() {
            break;
        }
        let Ok(bytes) = encode_keepalive_frame() else {
            break;
        };
        if carrier.send_frame_bytes(bytes).await.is_err() {
            break;
        }
    }
}

/// One logical mux.cool stream.
///
/// Writes are encoded as `Keep` frames with `OptionData`; the first frame for
/// the stream was already sent as `New` by [`crate::MuxClient::open_stream`].
/// Reads are fed from the bounded per-stream queue filled by the carrier
/// demultiplexer. `shutdown` sends a graceful `End` frame (half-close) and
/// continues to allow reads until the peer sends `End` or the carrier closes.
pub struct MuxStream {
    id: u16,
    carrier: Arc<Carrier>,
    entry: Arc<SessionEntry>,
    rx: mpsc::Receiver<InboundChunk>,
    current: Option<InboundChunk>,
    current_offset: usize,
    pending_write: Option<Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>>,
    pending_flush: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    pending_shutdown: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    end_started: bool,
    write_closed: bool,
    shutdown_complete: bool,
}

impl MuxStream {
    pub(crate) fn new(
        id: u16,
        carrier: Arc<Carrier>,
        entry: Arc<SessionEntry>,
        rx: mpsc::Receiver<InboundChunk>,
    ) -> Self {
        Self {
            id,
            carrier,
            entry,
            rx,
            current: None,
            current_offset: 0,
            pending_write: None,
            pending_flush: None,
            pending_shutdown: None,
            end_started: false,
            write_closed: false,
            shutdown_complete: false,
        }
    }

    /// Returns the 16-bit mux.cool session identifier.
    pub const fn session_id(&self) -> u16 {
        self.id
    }

    fn remove_if_finished(&self) {
        let remote_finished = matches!(
            self.entry.remote_state(),
            RemoteState::End | RemoteState::Error(_)
        );
        if remote_finished && self.write_closed {
            self.carrier.remove_session(self.id, &self.entry);
        }
    }
}

async fn send_message_future(
    tx: mpsc::Sender<OutboundMessage>,
    cancel: CancellationToken,
    message: OutboundMessage,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "mux connection closed",
        )),
        result = tx.send(message) => result.map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "mux writer closed")
        }),
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let RemoteState::Error(failure) = this.entry.remote_state() {
                return Poll::Ready(Err(failure.to_io_error()));
            }
            if let Some(chunk) = this.current.as_ref() {
                if this.current_offset < chunk.data.len() {
                    let remaining = &chunk.data[this.current_offset..];
                    let count = remaining.len().min(buf.remaining());
                    buf.put_slice(&remaining[..count]);
                    this.current_offset += count;
                    if this.current_offset >= chunk.data.len() {
                        this.current = None;
                        this.current_offset = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                this.current = None;
                this.current_offset = 0;
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if chunk.data.is_empty() {
                        continue;
                    }
                    this.current = Some(chunk);
                    this.current_offset = 0;
                }
                Poll::Ready(None) => {
                    return match this.entry.remote_state() {
                        RemoteState::Error(failure) => Poll::Ready(Err(failure.to_io_error())),
                        RemoteState::Open => Poll::Ready(Ok(())),
                        RemoteState::End => {
                            if this.write_closed {
                                this.carrier.remove_session(this.id, &this.entry);
                            }
                            Poll::Ready(Ok(()))
                        }
                    };
                }
                Poll::Pending => {
                    if let RemoteState::Error(failure) = this.entry.remote_state() {
                        return Poll::Ready(Err(failure.to_io_error()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream write half is closed",
            )));
        }
        match this.entry.remote_state() {
            RemoteState::Error(failure) => return Poll::Ready(Err(failure.to_io_error())),
            RemoteState::End => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux stream ended by peer",
                )));
            }
            RemoteState::Open => {}
        }
        if let Some(reason) = this.carrier.close_reason() {
            let failure = StreamFailure::from_close_reason(&reason);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                failure.message,
            )));
        }
        if this.pending_write.is_none() {
            let count = buf.len().min(MAX_FRAME_PAYLOAD_SIZE);
            let bytes = match encode_data_frame(this.id, &buf[..count]) {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        error.to_string(),
                    )));
                }
            };
            let tx = this.carrier.write_tx.clone();
            let cancel = this.carrier.cancel_token();
            this.pending_write = Some(Box::pin(async move {
                send_message_future(tx, cancel, OutboundMessage::Frame { bytes, ack: None })
                    .await
                    .map(|()| count)
            }));
        }
        let Some(future) = this.pending_write.as_mut() else {
            return Poll::Ready(Err(io::Error::other("mux write state missing")));
        };
        match future.as_mut().poll(cx) {
            Poll::Ready(result) => {
                this.pending_write = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_complete {
            return Poll::Ready(Ok(()));
        }
        if let Some(reason) = this.carrier.close_reason() {
            let failure = StreamFailure::from_close_reason(&reason);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                failure.message,
            )));
        }
        if this.pending_flush.is_none() {
            let tx = this.carrier.write_tx.clone();
            let cancel = this.carrier.cancel_token();
            this.pending_flush = Some(Box::pin(async move {
                let (ack_tx, ack_rx) = oneshot::channel();
                send_message_future(tx, cancel.clone(), OutboundMessage::Flush { ack: ack_tx })
                    .await?;
                let result = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "mux connection closed",
                        ));
                    }
                    result = ack_rx => result,
                };
                match result {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(failure)) => Err(failure.to_io_error()),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mux writer closed",
                    )),
                }
            }));
        }
        let Some(future) = this.pending_flush.as_mut() else {
            return Poll::Ready(Err(io::Error::other("mux flush state missing")));
        };
        match future.as_mut().poll(cx) {
            Poll::Ready(result) => {
                this.pending_flush = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_complete {
            return Poll::Ready(Ok(()));
        }
        if this.pending_shutdown.is_none() {
            if let RemoteState::Error(failure) = this.entry.remote_state() {
                this.write_closed = true;
                return Poll::Ready(Err(failure.to_io_error()));
            }
            if this.end_started {
                return Poll::Ready(Ok(()));
            }
            this.end_started = true;
            let id = this.id;
            let tx = this.carrier.write_tx.clone();
            let cancel = this.carrier.cancel_token();
            let entry = Arc::clone(&this.entry);
            let carrier = Arc::clone(&this.carrier);
            this.pending_shutdown = Some(Box::pin(async move {
                if !entry.end_queued() {
                    let bytes = encode_end_frame(id, false)
                        .map_err(|error| io::Error::other(error.to_string()))?;
                    let (ack_tx, ack_rx) = oneshot::channel();
                    send_message_future(
                        tx,
                        cancel.clone(),
                        OutboundMessage::Frame {
                            bytes,
                            ack: Some(ack_tx),
                        },
                    )
                    .await?;
                    entry.mark_end_queued();
                    let result = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "mux connection closed",
                            ));
                        }
                        result = ack_rx => result,
                    };
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(failure)) => return Err(failure.to_io_error()),
                        Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "mux writer closed",
                            ));
                        }
                    }
                }
                if carrier.is_closed() {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "mux connection closed",
                    ));
                }
                Ok(())
            }));
        }
        let Some(future) = this.pending_shutdown.as_mut() else {
            return Poll::Ready(Err(io::Error::other("mux shutdown state missing")));
        };
        match future.as_mut().poll(cx) {
            Poll::Ready(result) => {
                this.pending_shutdown = None;
                this.shutdown_complete = true;
                this.write_closed = true;
                if result.is_ok() {
                    this.remove_if_finished();
                }
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(crate) fn drop_session_best_effort(carrier: &Arc<Carrier>, id: u16, entry: &Arc<SessionEntry>) {
    carrier.remove_session(id, entry);
    if entry.end_queued() || carrier.is_closed() {
        return;
    }
    if entry.swap_end_queued(true) {
        return;
    }
    let failed = matches!(entry.remote_state(), RemoteState::Error(_));
    let Ok(bytes) = encode_end_frame(id, failed) else {
        return;
    };
    let bytes = match carrier.try_send_frame(bytes) {
        Ok(()) => return,
        Err(bytes) => bytes,
    };
    if bytes.is_empty() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let tx = carrier.write_tx.clone();
    let cancel = carrier.cancel_token();
    handle.spawn(async move {
        let _ = tokio::time::timeout(Duration::from_millis(200), async {
            let _ =
                send_message_future(tx, cancel, OutboundMessage::Frame { bytes, ack: None }).await;
        })
        .await;
    });
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        drop_session_best_effort(&self.carrier, self.id, &self.entry);
    }
}

pub(crate) async fn client_dispatch_frame(
    carrier: &Arc<Carrier>,
    frame: OwnedFrame,
) -> Result<(), MuxSessionError> {
    let OwnedFrame { metadata, payload } = frame;
    match metadata.status {
        SessionStatus::New => Ok(()),
        SessionStatus::Keep => {
            let Some(session) = carrier.get_session(metadata.session_id) else {
                return Ok(());
            };
            if metadata.target.is_some() && !session.is_udp() {
                return Err(MuxSessionError::Protocol(
                    "Keep frame with a UDP target on a TCP mux stream".into(),
                ));
            }
            if let Some(data) = payload
                && !data.is_empty()
            {
                if session.is_udp() {
                    let _ = enqueue_datagram(carrier, &session, data, metadata.target).await;
                } else {
                    let _ = enqueue_data(carrier, &session, data).await;
                }
            }
            Ok(())
        }
        SessionStatus::End => {
            let Some(entry) = carrier.get_session(metadata.session_id) else {
                return Ok(());
            };
            if metadata.option.contains(FrameOption::ERROR) {
                entry.set_remote_error(StreamFailure::new(
                    io::ErrorKind::ConnectionReset,
                    "mux stream ended with error",
                ));
                carrier.remove_session(metadata.session_id, &entry);
            } else {
                entry.set_remote_end();
            }
            Ok(())
        }
        SessionStatus::KeepAlive => Ok(()),
    }
}

pub(crate) async fn run_client_reader<S>(mut read_half: ReadHalf<S>, carrier: Arc<Carrier>)
where
    S: AsyncRead + Unpin,
{
    let cancel = carrier.cancel_token();
    loop {
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = read_frame(&mut read_half) => result,
        };
        match result {
            Ok(Some(frame)) => {
                carrier.touch_activity();
                if let Err(error) = client_dispatch_frame(&carrier, frame).await {
                    carrier.fail(MuxCloseReason::Protocol(error.to_string()));
                    break;
                }
            }
            Ok(None) => {
                carrier.fail(MuxCloseReason::PeerEof);
                break;
            }
            Err(MuxSessionError::Io(error)) => {
                carrier.fail(MuxCloseReason::Io(error.to_string()));
                break;
            }
            Err(error) => {
                carrier.fail(MuxCloseReason::Protocol(error.to_string()));
                break;
            }
        }
    }
    if !carrier.is_closed() {
        carrier.fail(MuxCloseReason::Cancelled);
    }
}
