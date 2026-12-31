//! XUDP datagram sessions over mux.cool.
//!
//! The client side exposes [`MuxUdpSocket`], opened from
//! [`crate::MuxClient::open_udp_session`] or
//! [`crate::MuxClient::open_single_udp_session`]. On the wire a UDP session
//! uses the same mux.cool frames as Go: the first datagram is a `New` frame
//! with `OptionData`, a UDP target and the eight-byte GlobalID; later datagrams
//! are `Keep` frames that carry a target only when the destination changes.
//!
//! The server side routes datagrams through the abstract [`UdpConnector`] /
//! [`UdpSession`] traits so this crate stays independent of
//! `xrustcore-proxy`. Non-zero GlobalIDs are associated with a persistent
//! [`XudpFlow`]: it owns the backend UDP session, bounded request/response
//! mailboxes, a driver task independent from any physical carrier, and a
//! binding that can be transferred to a new mux session/carrier. Replies that
//! arrive while detached remain in the bounded mailbox and are drained after a
//! carrier rebinds (or released when the detached association expires). The
//! cleanup timer is armed lazily only while associations exist.

use std::{
    collections::{HashMap, VecDeque},
    fmt, io,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, OnceCell, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use xrustcore_net::{Destination, Network};

use crate::{
    session::{
        Carrier, DEFAULT_XUDP_BUFFER_BYTES, InboundChunk, Limits, MuxSessionError, RemoteState,
        SessionEntry, SessionKind, StreamFailure, XudpProxyUdp443, drop_session_best_effort,
        encode_end_frame, encode_new_udp_frame, encode_udp_keep_frame, enqueue_datagram, lock,
        send_end_best_effort, send_end_once,
    },
    xudp::MAX_XUDP_PAYLOAD,
};

static NEXT_XUDP_BINDING_ID: AtomicU64 = AtomicU64::new(1);

/// Allocates a process-unique identifier for one XUDP carrier binding.
pub fn new_xudp_binding_id() -> u64 {
    NEXT_XUDP_BINDING_ID.fetch_add(1, Ordering::Relaxed)
}

/// Carrier-side endpoint used to attach an external mux carrier (for example
/// the VLESS reverse mux) to a shared [`XudpManager`] flow.
///
/// `failed` must synchronously fail the bound logical session and make a
/// best-effort `End(Error)` available; `send_reply` enqueues one downlink
/// datagram as a `Keep` frame with `source` metadata.
#[async_trait]
pub trait XudpEndpoint: Send + Sync {
    /// Unique binding identifier (allocate with [`new_xudp_binding_id`]).
    fn binding_id(&self) -> u64;
    /// Logical mux session identifier.
    fn session_id(&self) -> u16;
    /// Cancellation token fired when the logical session ends.
    fn cancel_token(&self) -> CancellationToken;
    /// Fails the bound logical session and requests a terminal `End(Error)`.
    fn failed(&self, message: &str);
    /// Sends one downlink datagram to the logical session.
    async fn send_reply(&self, source: &Destination, payload: Vec<u8>) -> bool;
}

/// Datagram endpoint used by the mux server for one UDP/XUDP flow.
///
/// `send_to` sends one datagram to the destination carried by the mux frame
/// metadata; `recv_from` waits for one reply and reports its source address.
/// Implementations should be cancel-safe: dropping a `recv_from` future must
/// not lose a datagram.
#[async_trait]
pub trait UdpSession: Send + Sync {
    /// Sends one datagram to `target`.
    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), MuxSessionError>;

    /// Receives one datagram and its source destination.
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), MuxSessionError>;
}

/// A boxed datagram session returned by [`UdpConnector::connect_udp`].
pub type BoxUdpSession = Box<dyn UdpSession>;

/// Opens datagram sessions for UDP/XUDP mux flows on the server.
#[async_trait]
pub trait UdpConnector: Send + Sync {
    /// Opens a datagram session for a flow whose initial destination is
    /// `initial_target`.
    async fn connect_udp(
        &self,
        initial_target: Destination,
    ) -> Result<BoxUdpSession, MuxSessionError>;

    /// An authenticated account generation, shared by its carriers. A
    /// retained XUDP association expires immediately if this token is cancelled.
    fn xudp_account(&self) -> Option<Arc<CancellationToken>> {
        None
    }
}

pub(crate) fn validate_udp_target(
    limits: &Limits,
    target: &Destination,
) -> Result<(), MuxSessionError> {
    if target.network != Network::Udp {
        return Err(MuxSessionError::UnsupportedNetwork(target.network));
    }
    if target.port.get() == 443 {
        match limits.xudp_proxy_udp_443 {
            XudpProxyUdp443::Reject => return Err(MuxSessionError::Udp443Rejected),
            XudpProxyUdp443::Skip => return Err(MuxSessionError::Udp443Skipped),
            XudpProxyUdp443::Allow => {}
        }
    }
    if limits.hray_no_udp_mux {
        return Err(MuxSessionError::UdpMuxDisabled);
    }
    Ok(())
}

fn validate_udp_payload(payload: &[u8]) -> Result<(), MuxSessionError> {
    if payload.is_empty() {
        return Err(MuxSessionError::InvalidDatagram("empty UDP payload".into()));
    }
    if payload.len() > MAX_XUDP_PAYLOAD {
        return Err(MuxSessionError::InvalidDatagram(format!(
            "UDP payload length {} exceeds XUDP limit {MAX_XUDP_PAYLOAD}",
            payload.len()
        )));
    }
    Ok(())
}

struct SendState {
    started: bool,
    last_target: Option<Destination>,
}

struct RecvState {
    rx: mpsc::Receiver<InboundChunk>,
    last_source: Option<Destination>,
}

/// Client-side XUDP/UDP datagram socket over one mux.cool session.
///
/// The socket allocates a 16-bit mux session ID when opened (or uses ID zero
/// for Go's `singleXUDP` helper), but the first `New` frame is written lazily
/// by the first [`Self::send_to`] (matching Go's mux session behavior). All
/// methods take `&self`, so sending and receiving can run concurrently on
/// separate tasks; the receive queue is bounded by
/// `MuxOptions::stream_queue_capacity` and `global_queue_bytes`.
pub struct MuxUdpSocket {
    id: u16,
    global_id: [u8; 8],
    carrier: Arc<Carrier>,
    entry: Arc<SessionEntry>,
    initial_target: Destination,
    recv: AsyncMutex<RecvState>,
    send: AsyncMutex<SendState>,
    closed: AtomicBool,
}

impl MuxUdpSocket {
    pub(crate) fn new(
        id: u16,
        global_id: [u8; 8],
        carrier: Arc<Carrier>,
        entry: Arc<SessionEntry>,
        rx: mpsc::Receiver<InboundChunk>,
        initial_target: Destination,
    ) -> Self {
        Self {
            id,
            global_id,
            carrier,
            entry,
            initial_target,
            recv: AsyncMutex::new(RecvState {
                rx,
                last_source: None,
            }),
            send: AsyncMutex::new(SendState {
                started: false,
                last_target: None,
            }),
            closed: AtomicBool::new(false),
        }
    }

    /// Returns the 16-bit mux.cool session identifier.
    pub const fn session_id(&self) -> u16 {
        self.id
    }

    /// Returns the eight-byte XUDP GlobalID carried by the first frame.
    pub const fn global_id(&self) -> [u8; 8] {
        self.global_id
    }

    /// Returns true once the socket was closed locally or its carrier closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.carrier.is_closed()
    }

    fn check_local_state(&self) -> Result<(), MuxSessionError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MuxSessionError::Closed("UDP mux socket is closed".into()));
        }
        if self.carrier.close_reason().is_some() {
            return Err(self.carrier.closed_error());
        }
        match self.entry.remote_state() {
            RemoteState::Error(failure) => {
                return Err(MuxSessionError::Io(failure.to_io_error()));
            }
            RemoteState::End => {
                return Err(MuxSessionError::Closed(
                    "UDP mux session ended by peer".into(),
                ));
            }
            RemoteState::Open => {}
        }
        Ok(())
    }

    /// Sends one UDP datagram to `target`.
    ///
    /// Empty payloads and payloads larger than `MAX_XUDP_PAYLOAD` (7526 bytes)
    /// are rejected before touching the wire. The first datagram uses a `New`
    /// frame carrying `target` and the session GlobalID; subsequent datagrams
    /// are `Keep` frames that include `target` only when it changed.
    pub async fn send_to(
        &self,
        target: Destination,
        payload: &[u8],
    ) -> Result<(), MuxSessionError> {
        self.check_local_state()?;
        if target.network != Network::Udp {
            return Err(MuxSessionError::UnsupportedNetwork(target.network));
        }
        validate_udp_payload(payload)?;

        let mut state = self.send.lock().await;
        self.check_local_state()?;
        if !state.started {
            // Go's mux client checks the UDP/443 policy when dispatching the
            // association's initial target. Once the session is open, later
            // datagrams may switch targets on the same link via Keep frames.
            validate_udp_target(&self.carrier.limits, &target)?;
        }
        let bytes = if !state.started {
            encode_new_udp_frame(self.id, &target, self.global_id, payload)?
        } else if state.last_target.as_ref() == Some(&target) {
            encode_udp_keep_frame(self.id, None, payload)?
        } else {
            encode_udp_keep_frame(self.id, Some(&target), payload)?
        };
        self.carrier.send_frame_bytes(bytes).await?;
        state.started = true;
        state.last_target = Some(target);
        Ok(())
    }

    /// Alias for [`Self::send_to`] matching packet-oriented naming.
    pub async fn send_packet(
        &self,
        target: Destination,
        payload: &[u8],
    ) -> Result<(), MuxSessionError> {
        self.send_to(target, payload).await
    }

    /// Receives one datagram as `(source, payload)`.
    ///
    /// Returns `Ok(None)` after a graceful peer `End`, local shutdown, or if
    /// the receive queue closed cleanly. Peer errors and carrier failures are
    /// returned as `Err` (for example `MuxSessionError::Io` with
    /// `ConnectionReset`/`TimedOut`). Datagrams queued before an error may be
    /// discarded.
    pub async fn recv_packet(&self) -> Result<Option<(Destination, Vec<u8>)>, MuxSessionError> {
        let mut state = self.recv.lock().await;
        loop {
            if let RemoteState::Error(failure) = self.entry.remote_state() {
                return Err(MuxSessionError::Io(failure.to_io_error()));
            }
            if self.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            match state.rx.recv().await {
                Some(chunk) => {
                    if chunk.data.is_empty() {
                        continue;
                    }
                    if let Some(target) = chunk.target {
                        state.last_source = Some(target);
                    }
                    let source = state
                        .last_source
                        .clone()
                        .unwrap_or_else(|| self.initial_target.clone());
                    return Ok(Some((source, chunk.data)));
                }
                None => {
                    return match self.entry.remote_state() {
                        RemoteState::Error(failure) => {
                            Err(MuxSessionError::Io(failure.to_io_error()))
                        }
                        RemoteState::End | RemoteState::Open => Ok(None),
                    };
                }
            }
        }
    }

    /// Receives one datagram into `buf`, returning `(bytes_written, source)`.
    ///
    /// Datagrams larger than `buf` are truncated to `buf.len()` like a UDP
    /// socket; the rest of the datagram is discarded.
    pub async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> Result<Option<(usize, Destination)>, MuxSessionError> {
        let Some((source, payload)) = self.recv_packet().await? else {
            return Ok(None);
        };
        let count = payload.len().min(buf.len());
        if let Some(destination) = buf.get_mut(..count) {
            destination.copy_from_slice(&payload[..count]);
        }
        Ok(Some((count, source)))
    }

    /// Sends a graceful `End` frame once and removes the logical session.
    pub async fn shutdown(&self) -> Result<(), MuxSessionError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let result = if self.carrier.is_closed() {
            Err(self.carrier.closed_error())
        } else {
            send_end_once(&self.carrier, self.id, &self.entry, false).await
        };
        self.carrier.remove_session(self.id, &self.entry);
        self.entry.cancel.cancel();
        result
    }

    /// Alias for [`Self::shutdown`].
    pub async fn close(&self) -> Result<(), MuxSessionError> {
        self.shutdown().await
    }
}

impl Drop for MuxUdpSocket {
    fn drop(&mut self) {
        drop_session_best_effort(&self.carrier, self.id, &self.entry);
    }
}

// ---------------------------------------------------------------------------
// Server side: XUDP GlobalID associations and UDP session tasks.
// ---------------------------------------------------------------------------

/// Configuration for a shared [`XudpManager`] table.
#[derive(Clone, Debug)]
pub struct XudpManagerConfig {
    /// How long a detached association is retained (Go: one minute).
    pub expire: Duration,
    /// Lazy cleanup interval while the table is non-empty.
    pub sweep_interval: Duration,
    /// Per-mailbox byte limit (Go policy `PerConnection`). `None` is
    /// unlimited.
    pub buffer_bytes: Option<usize>,
}

impl Default for XudpManagerConfig {
    fn default() -> Self {
        Self {
            expire: Duration::from_secs(60),
            sweep_interval: Duration::from_secs(60),
            buffer_bytes: Some(DEFAULT_XUDP_BUFFER_BYTES),
        }
    }
}

/// Shared server-side XUDP association table (`GlobalID -> flow`).
///
/// Cloning this handle shares one table, allowing VLESS and VMess handlers and
/// multiple physical carriers to transfer associations exactly like Go's
/// package-level `XUDPManager`. Calling [`Self::close`] or dropping the last
/// handle cancels all driver/pump tasks and releases backend UDP sessions.
#[derive(Clone)]
pub struct XudpManager {
    inner: Arc<XudpManagerInner>,
}

impl fmt::Debug for XudpManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XudpManager")
            .field("flows", &self.flow_count())
            .field("closed", &self.inner.cancel.is_cancelled())
            .finish()
    }
}

struct XudpManagerInner {
    state: Mutex<XudpState>,
    cancel: CancellationToken,
    expire: Duration,
    sweep_interval: Duration,
    buffer_bytes: Option<usize>,
}

struct XudpState {
    flows: HashMap<XudpKey, Arc<XudpFlow>>,
    sweep_armed: bool,
    sweep_cancel: Option<CancellationToken>,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct XudpKey {
    global_id: [u8; 8],
    account: Option<usize>,
}

struct XudpFlow {
    key: XudpKey,
    account: Option<Arc<CancellationToken>>,
    udp: OnceCell<BoxUdpSession>,
    state: Mutex<FlowState>,
    notify: Notify,
    cancel: CancellationToken,
    manager: Weak<XudpManagerInner>,
    driver_started: AtomicBool,
    buffer_bytes: Option<usize>,
}

struct FlowState {
    binding: Option<UdpBinding>,
    endpoint: Option<Arc<dyn XudpEndpoint>>,
    expire_at: Option<Instant>,
    request: VecDeque<RequestPacket>,
    request_bytes: usize,
    response: VecDeque<ReplyPacket>,
    response_bytes: usize,
    closed: bool,
}

impl FlowState {
    fn binding_matches(&self, entry: &Arc<SessionEntry>, session_id: u16) -> bool {
        self.binding.as_ref().is_some_and(|binding| {
            binding.session_id == session_id && Arc::ptr_eq(&binding.entry, entry)
        })
    }

    fn endpoint_matches(&self, endpoint: &Arc<dyn XudpEndpoint>) -> bool {
        self.endpoint
            .as_ref()
            .is_some_and(|current| current.binding_id() == endpoint.binding_id())
    }
}

struct RequestPacket {
    target: Destination,
    payload: Vec<u8>,
}

struct ReplyPacket {
    source: Destination,
    payload: Vec<u8>,
}

struct UdpBinding {
    session_id: u16,
    carrier: Weak<Carrier>,
    entry: Arc<SessionEntry>,
}

impl Drop for XudpManagerInner {
    fn drop(&mut self) {
        self.cancel.cancel();
        let flows: Vec<_> = {
            let mut state = lock(&self.state);
            if let Some(token) = state.sweep_cancel.take() {
                token.cancel();
            }
            state.sweep_armed = false;
            let flows = state.flows.drain().map(|(_, flow)| flow).collect();
            state.flows = HashMap::new();
            flows
        };
        for flow in flows {
            flow.close();
        }
    }
}

impl XudpFlow {
    fn new(
        key: XudpKey,
        account: Option<Arc<CancellationToken>>,
        manager: &Arc<XudpManagerInner>,
    ) -> Self {
        Self {
            key,
            account,
            udp: OnceCell::new(),
            state: Mutex::new(FlowState {
                binding: None,
                endpoint: None,
                // A flow becomes eligible for the detached sweep only after a
                // binding detaches; freshly created flows have no expiry.
                expire_at: None,
                request: VecDeque::new(),
                request_bytes: 0,
                response: VecDeque::new(),
                response_bytes: 0,
                closed: false,
            }),
            notify: Notify::new(),
            cancel: manager.cancel.child_token(),
            manager: Arc::downgrade(manager),
            driver_started: AtomicBool::new(false),
            buffer_bytes: manager.buffer_bytes,
        }
    }

    fn is_closed(&self) -> bool {
        self.cancel.is_cancelled() || lock(&self.state).closed
    }

    fn close(&self) {
        self.cancel.cancel();
        let mut state = lock(&self.state);
        state.closed = true;
        state.binding = None;
        state.endpoint = None;
        state.expire_at = None;
        state.request.clear();
        state.request_bytes = 0;
        state.response.clear();
        state.response_bytes = 0;
        drop(state);
        self.notify.notify_waiters();
    }

    fn expire_at(&self) -> Option<Instant> {
        let state = lock(&self.state);
        if state.binding.is_none() {
            state.expire_at
        } else {
            None
        }
    }

    async fn connect_udp(
        &self,
        connector: &Arc<dyn UdpConnector>,
        initial_target: Destination,
        timeout: Option<Duration>,
    ) -> Result<(), MuxSessionError> {
        self.udp
            .get_or_try_init(|| async {
                let connect = connector.connect_udp(initial_target);
                tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => {
                        Err(MuxSessionError::Closed("XUDP manager closed".into()))
                    }
                    result = async {
                        match timeout {
                            Some(timeout) => match tokio::time::timeout(timeout, connect).await {
                                Ok(result) => result,
                                Err(_) => Err(MuxSessionError::Connect(format!(
                                    "UDP connect timed out after {timeout:?}"
                                ))),
                            },
                            None => connect.await,
                        }
                    } => result,
                }
            })
            .await?;
        Ok(())
    }

    /// Enqueues one uplink datagram into the bounded request mailbox while
    /// `entry` still owns the binding. Equivalent to Go `inboundFlow.accept`.
    async fn push_request_for(
        &self,
        entry: &Arc<SessionEntry>,
        session_id: u16,
        target: Destination,
        payload: Vec<u8>,
    ) -> bool {
        if payload.is_empty() {
            return true;
        }
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.closed
                    || self.cancel.is_cancelled()
                    || !state.binding_matches(entry, session_id)
                {
                    return false;
                }
                if self
                    .buffer_bytes
                    .is_none_or(|limit| state.request_bytes <= limit)
                {
                    state.request_bytes = state.request_bytes.saturating_add(payload.len());
                    state.request.push_back(RequestPacket { target, payload });
                    drop(state);
                    self.notify.notify_waiters();
                    return true;
                }
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return false,
                _ = entry.cancel.cancelled() => return false,
                _ = &mut notified => {}
            }
        }
    }

    async fn next_request(&self) -> Option<RequestPacket> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.closed || self.cancel.is_cancelled() {
                    return None;
                }
                if let Some(request) = state.request.pop_front() {
                    state.request_bytes = state.request_bytes.saturating_sub(request.payload.len());
                    drop(state);
                    self.notify.notify_waiters();
                    return Some(request);
                }
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return None,
                _ = &mut notified => {}
            }
        }
    }

    /// Enqueues one downlink datagram into the bounded response mailbox.
    /// Blocks while the mailbox exceeds the configured soft limit, matching
    /// Go `flowOutput.WriteMultiBuffer`.
    async fn push_response(&self, source: Destination, payload: Vec<u8>) -> bool {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.closed || self.cancel.is_cancelled() {
                    return false;
                }
                if self
                    .buffer_bytes
                    .is_none_or(|limit| state.response_bytes <= limit)
                {
                    state.response_bytes = state.response_bytes.saturating_add(payload.len());
                    state.response.push_back(ReplyPacket { source, payload });
                    drop(state);
                    self.notify.notify_waiters();
                    return true;
                }
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return false,
                _ = &mut notified => {}
            }
        }
    }

    /// Claims the next response only while `entry` still owns the binding.
    async fn take_response(&self, entry: &Arc<SessionEntry>, session_id: u16) -> ReplyTake {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.closed || self.cancel.is_cancelled() {
                    return ReplyTake::Detached;
                }
                if !state.binding_matches(entry, session_id) {
                    return ReplyTake::Detached;
                }
                if let Some(reply) = state.response.pop_front() {
                    state.response_bytes = state.response_bytes.saturating_sub(reply.payload.len());
                    drop(state);
                    self.notify.notify_waiters();
                    return ReplyTake::Data(reply);
                }
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return ReplyTake::Detached,
                _ = entry.cancel.cancelled() => return ReplyTake::Detached,
                _ = &mut notified => {}
            }
        }
    }
}

impl XudpFlow {
    /// Enqueues one uplink datagram for an external endpoint binding.
    async fn push_request_for_endpoint(
        &self,
        endpoint: &Arc<dyn XudpEndpoint>,
        target: Destination,
        payload: Vec<u8>,
    ) -> bool {
        if payload.is_empty() {
            return true;
        }
        let endpoint_cancel = endpoint.cancel_token();
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.closed
                    || self.cancel.is_cancelled()
                    || endpoint_cancel.is_cancelled()
                    || !state.endpoint_matches(endpoint)
                {
                    return false;
                }
                if self
                    .buffer_bytes
                    .is_none_or(|limit| state.request_bytes <= limit)
                {
                    state.request_bytes = state.request_bytes.saturating_add(payload.len());
                    state.request.push_back(RequestPacket { target, payload });
                    drop(state);
                    self.notify.notify_waiters();
                    return true;
                }
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return false,
                _ = endpoint_cancel.cancelled() => return false,
                _ = &mut notified => {}
            }
        }
    }

    /// Claims the next response only while `endpoint` still owns the binding.
    async fn take_response_endpoint(&self, endpoint: &Arc<dyn XudpEndpoint>) -> ReplyTake {
        let endpoint_cancel = endpoint.cancel_token();
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.closed || self.cancel.is_cancelled() {
                    return ReplyTake::Detached;
                }
                if !state.endpoint_matches(endpoint) {
                    return ReplyTake::Detached;
                }
                if let Some(reply) = state.response.pop_front() {
                    state.response_bytes = state.response_bytes.saturating_sub(reply.payload.len());
                    drop(state);
                    self.notify.notify_waiters();
                    return ReplyTake::Data(reply);
                }
            }
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return ReplyTake::Detached,
                _ = endpoint_cancel.cancelled() => return ReplyTake::Detached,
                _ = &mut notified => {}
            }
        }
    }
}

enum ReplyTake {
    Data(ReplyPacket),
    Detached,
}

impl XudpManager {
    /// Creates a manager with explicit config (no background task until the
    /// first association is inserted).
    pub fn new(config: XudpManagerConfig) -> Self {
        let sweep_interval = if config.sweep_interval.is_zero() {
            Duration::from_millis(1)
        } else {
            config.sweep_interval
        };
        Self {
            inner: Arc::new(XudpManagerInner {
                state: Mutex::new(XudpState {
                    flows: HashMap::new(),
                    sweep_armed: false,
                    sweep_cancel: None,
                }),
                cancel: CancellationToken::new(),
                expire: config.expire,
                sweep_interval,
                buffer_bytes: config.buffer_bytes,
            }),
        }
    }

    /// Creates a manager using the server-side mux timing/buffer options.
    pub fn from_options(options: &crate::session::MuxOptions) -> Self {
        let limits = Limits::from_options(options);
        Self::new(XudpManagerConfig {
            expire: limits.xudp_expire,
            sweep_interval: limits.xudp_sweep_interval,
            buffer_bytes: limits.xudp_buffer_bytes,
        })
    }

    /// Attaches a transient flow to an external carrier endpoint.
    ///
    /// The flow uses the same bounded request/response mailboxes, driver and
    /// expiry/cleanup machinery as GlobalID associations but is not inserted
    /// into the GlobalID map: it lives exactly as long as the returned handle,
    /// matching Go's per-session `inboundFlow` for zero GlobalID reverse mux
    /// sessions while sharing this [`XudpManager`] instance.
    pub async fn bind_transient(
        &self,
        connector: Arc<dyn UdpConnector>,
        initial_target: Destination,
        timeout: Option<Duration>,
        endpoint: Arc<dyn XudpEndpoint>,
    ) -> Result<XudpFlowHandle, MuxSessionError> {
        if self.inner.cancel.is_cancelled() {
            return Err(MuxSessionError::Closed("XUDP manager closed".into()));
        }
        if endpoint.cancel_token().is_cancelled() {
            return Err(MuxSessionError::Closed("XUDP endpoint closed".into()));
        }
        let key = XudpKey {
            global_id: [0; 8],
            account: None,
        };
        let flow = Arc::new(XudpFlow::new(key, None, &self.inner));
        {
            let mut state = lock(&flow.state);
            if state.closed || flow.cancel.is_cancelled() {
                return Err(MuxSessionError::Closed("XUDP manager closed".into()));
            }
            state.endpoint = Some(Arc::clone(&endpoint));
        }
        let binding_id = endpoint.binding_id();
        let response_task = tokio::spawn(run_endpoint_response_task(
            Arc::clone(&flow),
            Arc::clone(&endpoint),
        ));
        let handle = XudpFlowHandle {
            flow: Arc::clone(&flow),
            endpoint,
            guard: Some(EndpointGuard {
                flow: Arc::downgrade(&flow),
                binding_id,
            }),
            response_task,
        };
        self.start_driver(&flow, connector, initial_target, timeout);
        Ok(handle)
    }

    /// Number of live associations (bound or detached).
    pub fn flow_count(&self) -> usize {
        lock(&self.inner.state).flows.len()
    }

    /// Explicitly closes the table and releases every association.
    pub fn close(&self) {
        self.inner.cancel.cancel();
        let flows: Vec<_> = {
            let mut state = lock(&self.inner.state);
            if let Some(token) = state.sweep_cancel.take() {
                token.cancel();
            }
            state.sweep_armed = false;
            let flows = state.flows.drain().map(|(_, flow)| flow).collect();
            state.flows = HashMap::new();
            flows
        };
        for flow in flows {
            flow.close();
        }
    }

    fn get_or_create_flow(
        &self,
        global_id: [u8; 8],
        account: Option<Arc<CancellationToken>>,
    ) -> Result<(Arc<XudpFlow>, bool), MuxSessionError> {
        if self.inner.cancel.is_cancelled()
            || account.as_ref().is_some_and(|token| token.is_cancelled())
        {
            return Err(MuxSessionError::Closed("XUDP manager closed".into()));
        }
        let key = XudpKey {
            global_id,
            account: account.as_ref().map(|token| Arc::as_ptr(token) as usize),
        };
        let mut state = lock(&self.inner.state);
        if let Some(flow) = state.flows.get(&key) {
            return Ok((Arc::clone(flow), false));
        }
        let flow = Arc::new(XudpFlow::new(key, account, &self.inner));
        state.flows.insert(key, Arc::clone(&flow));
        XudpManagerInner::ensure_sweep(&self.inner, &mut state);
        Ok((flow, true))
    }

    fn start_driver(
        &self,
        flow: &Arc<XudpFlow>,
        connector: Arc<dyn UdpConnector>,
        initial_target: Destination,
        timeout: Option<Duration>,
    ) {
        if flow.driver_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let flow = Arc::clone(flow);
        let manager = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = async {
                    if let Some(account) = &flow.account {
                        account.cancelled().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if let Some(inner) = manager.upgrade() {
                        XudpManager { inner }.remove_flow(&flow);
                    } else {
                        flow.close();
                    }
                }
                () = drive_xudp_flow(flow.clone(), connector, initial_target, timeout) => {}
            }
        });
    }

    #[cfg(test)]
    async fn connect_flow(
        &self,
        connector: &Arc<dyn UdpConnector>,
        global_id: [u8; 8],
        initial_target: Destination,
        timeout: Option<Duration>,
    ) -> Result<Arc<XudpFlow>, MuxSessionError> {
        let (flow, fresh) = self.get_or_create_flow(global_id, connector.xudp_account())?;
        if fresh {
            self.start_driver(&flow, Arc::clone(connector), initial_target, timeout);
        }
        Ok(flow)
    }

    fn bind(
        &self,
        flow: &Arc<XudpFlow>,
        session_id: u16,
        carrier: &Arc<Carrier>,
        entry: &Arc<SessionEntry>,
    ) -> Option<UdpBindingGuard> {
        if flow.is_closed() {
            return None;
        }
        let previous = {
            let mut state = lock(&flow.state);
            if state.closed || flow.cancel.is_cancelled() {
                return None;
            }
            let previous = state.binding.replace(UdpBinding {
                session_id,
                carrier: Arc::downgrade(carrier),
                entry: Arc::clone(entry),
            });
            state.expire_at = None;
            previous
        };
        flow.notify.notify_waiters();
        if let Some(previous) = previous
            && (previous.session_id != session_id || !Arc::ptr_eq(&previous.entry, entry))
        {
            previous.entry.set_remote_error(StreamFailure::new(
                io::ErrorKind::ConnectionReset,
                "XUDP association rebound to a new mux session",
            ));
            if let Some(old_carrier) = previous.carrier.upgrade() {
                if !old_carrier.is_closed()
                    && let Ok(bytes) = encode_end_frame(previous.session_id, true)
                {
                    let _ = old_carrier.try_send_frame(bytes);
                }
                old_carrier.remove_session(previous.session_id, &previous.entry);
            }
            previous.entry.abort_task();
            previous.entry.cancel.cancel();
        }
        Some(UdpBindingGuard {
            manager: Arc::downgrade(&self.inner),
            flow: Arc::downgrade(flow),
            key: flow.key,
            session_id,
            entry: Arc::clone(entry),
        })
    }

    fn remove_flow(&self, flow: &Arc<XudpFlow>) {
        let mut state = lock(&self.inner.state);
        let same = state
            .flows
            .get(&flow.key)
            .is_some_and(|current| Arc::ptr_eq(current, flow));
        if same {
            state.flows.remove(&flow.key);
        }
        if state.flows.is_empty() {
            state.sweep_armed = false;
            if let Some(token) = state.sweep_cancel.take() {
                token.cancel();
            }
        }
        drop(state);
        flow.close();
    }

    #[cfg(test)]
    fn sweep_armed(&self) -> bool {
        lock(&self.inner.state).sweep_armed
    }
}

impl XudpManagerInner {
    fn ensure_sweep(self: &Arc<Self>, state: &mut XudpState) {
        if state.flows.is_empty() || state.sweep_armed || self.cancel.is_cancelled() {
            return;
        }
        state.sweep_armed = true;
        let token = self.cancel.child_token();
        state.sweep_cancel = Some(token.clone());
        let weak = Arc::downgrade(self);
        let interval = self.sweep_interval;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
                if token.is_cancelled() {
                    break;
                }
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                if !inner.sweep_once(Instant::now()) {
                    break;
                }
            }
        });
    }

    fn sweep_once(&self, now: Instant) -> bool {
        let mut expired = Vec::new();
        let mut state = lock(&self.state);
        let keys: Vec<_> = state
            .flows
            .iter()
            .filter_map(|(id, flow)| flow.expire_at().filter(|at| *at <= now).map(|_| *id))
            .collect();
        for id in keys {
            if let Some(flow) = state.flows.remove(&id) {
                expired.push(flow);
            }
        }
        let empty = state.flows.is_empty();
        if empty {
            state.sweep_armed = false;
            if let Some(token) = state.sweep_cancel.take() {
                token.cancel();
            }
        }
        drop(state);
        for flow in expired {
            flow.close();
        }
        !empty
    }
}

struct UdpBindingGuard {
    manager: Weak<XudpManagerInner>,
    flow: Weak<XudpFlow>,
    key: XudpKey,
    session_id: u16,
    entry: Arc<SessionEntry>,
}

impl Drop for UdpBindingGuard {
    fn drop(&mut self) {
        let Some(flow) = self.flow.upgrade() else {
            return;
        };
        let matched = {
            let mut state = lock(&flow.state);
            let matched = state.binding.as_ref().is_some_and(|binding| {
                binding.session_id == self.session_id && Arc::ptr_eq(&binding.entry, &self.entry)
            });
            if matched {
                state.binding = None;
                state.expire_at = Some(
                    Instant::now()
                        + self
                            .manager
                            .upgrade()
                            .map_or(Duration::from_secs(60), |manager| manager.expire),
                );
            }
            matched
        };
        if matched {
            flow.notify.notify_waiters();
            if let Some(manager) = self.manager.upgrade() {
                let mut state = lock(&manager.state);
                let still_present = state
                    .flows
                    .get(&self.key)
                    .is_some_and(|current| Arc::ptr_eq(current, &flow));
                if still_present {
                    XudpManagerInner::ensure_sweep(&manager, &mut state);
                }
            }
        }
    }
}

struct EndpointGuard {
    flow: Weak<XudpFlow>,
    binding_id: u64,
}

impl Drop for EndpointGuard {
    fn drop(&mut self) {
        let Some(flow) = self.flow.upgrade() else {
            return;
        };
        let matched = {
            let mut state = lock(&flow.state);
            let matched = state.endpoint_matches_id(self.binding_id);
            if matched {
                state.endpoint = None;
            }
            matched
        };
        if matched {
            flow.close();
        }
    }
}

impl FlowState {
    fn endpoint_matches_id(&self, id: u64) -> bool {
        self.endpoint
            .as_ref()
            .is_some_and(|endpoint| endpoint.binding_id() == id)
    }
}

/// Handle to a transient flow bound through [`XudpManager::bind_transient`].
pub struct XudpFlowHandle {
    flow: Arc<XudpFlow>,
    endpoint: Arc<dyn XudpEndpoint>,
    guard: Option<EndpointGuard>,
    response_task: JoinHandle<()>,
}

impl fmt::Debug for XudpFlowHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XudpFlowHandle")
            .field("binding_id", &self.endpoint.binding_id())
            .field("session_id", &self.endpoint.session_id())
            .finish()
    }
}

impl XudpFlowHandle {
    /// Unique binding identifier of this association handle.
    pub fn binding_id(&self) -> u64 {
        self.endpoint.binding_id()
    }

    /// Logical mux session identifier bound to this handle.
    pub fn session_id(&self) -> u16 {
        self.endpoint.session_id()
    }

    /// Enqueues one uplink datagram; returns `false` once the handle detached
    /// or the manager closed.
    pub async fn send(&self, target: Destination, payload: Vec<u8>) -> bool {
        self.flow
            .push_request_for_endpoint(&self.endpoint, target, payload)
            .await
    }
}

impl Drop for XudpFlowHandle {
    fn drop(&mut self) {
        self.response_task.abort();
        drop(self.guard.take());
        self.flow.close();
    }
}

async fn run_endpoint_response_task(flow: Arc<XudpFlow>, endpoint: Arc<dyn XudpEndpoint>) {
    loop {
        let ReplyTake::Data(reply) = flow.take_response_endpoint(&endpoint).await else {
            break;
        };
        if !endpoint.send_reply(&reply.source, reply.payload).await {
            break;
        }
    }
}

async fn drive_xudp_flow(
    flow: Arc<XudpFlow>,
    connector: Arc<dyn UdpConnector>,
    initial_target: Destination,
    timeout: Option<Duration>,
) {
    if let Err(error) = flow.connect_udp(&connector, initial_target, timeout).await {
        fail_xudp_flow(&flow, format!("UDP connect failed: {error}")).await;
        return;
    }
    let request = xudp_request_pump(Arc::clone(&flow));
    let reply = udp_reply_pump(Arc::clone(&flow));
    tokio::join!(request, reply);
}

async fn xudp_request_pump(flow: Arc<XudpFlow>) {
    while let Some(request) = flow.next_request().await {
        let Some(udp) = flow.udp.get() else {
            break;
        };
        let result = tokio::select! {
            biased;
            _ = flow.cancel.cancelled() => break,
            result = udp.send_to(&request.target, &request.payload) => result,
        };
        if let Err(error) = result {
            fail_xudp_flow(&flow, format!("UDP send failed: {error}")).await;
            break;
        }
    }
}

async fn udp_reply_pump(flow: Arc<XudpFlow>) {
    let mut buf = vec![0u8; MAX_XUDP_PAYLOAD + 1];
    while let Some(udp) = flow.udp.get() {
        let result = tokio::select! {
            biased;
            _ = flow.cancel.cancelled() => break,
            result = udp.recv_from(&mut buf) => result,
        };
        match result {
            Ok((len, source)) => {
                if len == 0 || len > MAX_XUDP_PAYLOAD || source.network != Network::Udp {
                    continue;
                }
                if !flow.push_response(source, buf[..len].to_vec()).await {
                    break;
                }
            }
            Err(error) => {
                fail_xudp_flow(&flow, format!("UDP receive failed: {error}")).await;
                break;
            }
        }
    }
}

async fn fail_xudp_flow(flow: &Arc<XudpFlow>, message: String) {
    let (binding, endpoint) = {
        let mut state = lock(&flow.state);
        (state.binding.take(), state.endpoint.take())
    };
    if let Some(endpoint) = endpoint {
        endpoint.failed(&message);
    }
    if let Some(binding) = binding {
        binding
            .entry
            .set_remote_error(StreamFailure::new(io::ErrorKind::ConnectionReset, message));
        if let Some(carrier) = binding.carrier.upgrade() {
            if !carrier.is_closed() {
                let _ = send_end_best_effort(&carrier, &binding.entry, true).await;
            }
            carrier.remove_session(binding.session_id, &binding.entry);
        }
        binding.entry.cancel.cancel();
    }
    if let Some(manager) = flow.manager.upgrade() {
        XudpManager { inner: manager }.remove_flow(flow);
    } else {
        flow.close();
    }
}

async fn run_xudp_response_task(
    carrier: Weak<Carrier>,
    entry: Arc<SessionEntry>,
    flow: Arc<XudpFlow>,
) {
    loop {
        let ReplyTake::Data(reply) = flow.take_response(&entry, entry.id).await else {
            break;
        };
        let Some(carrier) = carrier.upgrade() else {
            break;
        };
        let Ok(bytes) = encode_udp_keep_frame(entry.id, Some(&reply.source), &reply.payload) else {
            continue;
        };
        let send = carrier.send_frame_bytes(bytes);
        tokio::select! {
            biased;
            _ = entry.cancel.cancelled() => break,
            _ = flow.cancel.cancelled() => break,
            result = send => if result.is_err() {
                break;
            }
        }
    }
}

struct SessionReply {
    udp: BoxUdpSession,
    carrier: Weak<Carrier>,
    session_id: u16,
    entry: Arc<SessionEntry>,
}

fn spawn_session_reply_pump(reply: Arc<SessionReply>) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_XUDP_PAYLOAD + 1];
        loop {
            let result = tokio::select! {
                biased;
                _ = reply.entry.cancel.cancelled() => break,
                result = reply.udp.recv_from(&mut buf) => result,
            };
            match result {
                Ok((len, source)) => {
                    if len == 0 || len > MAX_XUDP_PAYLOAD || source.network != Network::Udp {
                        continue;
                    }
                    let Some(carrier) = reply.carrier.upgrade() else {
                        break;
                    };
                    let Ok(bytes) =
                        encode_udp_keep_frame(reply.session_id, Some(&source), &buf[..len])
                    else {
                        continue;
                    };
                    if carrier.send_frame_bytes(bytes).await.is_err() {
                        break;
                    }
                }
                Err(error) => {
                    reply.entry.set_remote_error(StreamFailure::new(
                        io::ErrorKind::ConnectionReset,
                        format!("UDP receive failed: {error}"),
                    ));
                    if let Some(carrier) = reply.carrier.upgrade() {
                        if !carrier.is_closed() {
                            let _ = send_end_best_effort(&carrier, &reply.entry, true).await;
                        }
                        carrier.remove_session(reply.session_id, &reply.entry);
                    }
                    reply.entry.cancel.cancel();
                    break;
                }
            }
        }
    });
}

enum UplinkOutcome {
    Closed,
    Failure(String),
}

async fn connect_udp_cancellable(
    carrier: &Carrier,
    entry: &SessionEntry,
    target: Destination,
    connector: &Arc<dyn UdpConnector>,
) -> Option<Result<BoxUdpSession, MuxSessionError>> {
    let connect = connector.connect_udp(target);
    let cancel = carrier.cancel_token();
    let timeout = carrier.limits.connect_timeout;
    tokio::select! {
        biased;
        _ = entry.cancel.cancelled() => None,
        _ = cancel.cancelled() => None,
        result = async {
            match timeout {
                Some(timeout) => match tokio::time::timeout(timeout, connect).await {
                    Ok(result) => result,
                    Err(_) => Err(MuxSessionError::Connect(format!(
                        "UDP connect timed out after {timeout:?}"
                    ))),
                },
                None => connect.await,
            }
        } => Some(result),
    }
}

async fn udp_uplink_loop(
    carrier: &Carrier,
    entry: &SessionEntry,
    initial_target: Destination,
    mut rx: mpsc::Receiver<InboundChunk>,
    udp: &dyn UdpSession,
) -> UplinkOutcome {
    let carrier_cancel = carrier.cancel_token();
    let mut current_target = initial_target;
    loop {
        let chunk = tokio::select! {
            biased;
            _ = entry.cancel.cancelled() => return UplinkOutcome::Closed,
            _ = carrier_cancel.cancelled() => return UplinkOutcome::Closed,
            chunk = rx.recv() => chunk,
        };
        let Some(chunk) = chunk else {
            return UplinkOutcome::Closed;
        };
        if chunk.data.is_empty() {
            continue;
        }
        if chunk.data.len() > MAX_XUDP_PAYLOAD {
            return UplinkOutcome::Failure(format!(
                "UDP datagram length {} exceeds XUDP limit {MAX_XUDP_PAYLOAD}",
                chunk.data.len()
            ));
        }
        if let Some(target) = chunk.target {
            if target.network != Network::Udp {
                return UplinkOutcome::Failure(
                    "mux UDP frame target is not a UDP destination".into(),
                );
            }
            current_target = target;
        }
        let send = udp.send_to(&current_target, &chunk.data);
        let result = tokio::select! {
            biased;
            _ = entry.cancel.cancelled() => return UplinkOutcome::Closed,
            _ = carrier_cancel.cancelled() => return UplinkOutcome::Closed,
            result = send => result,
        };
        if let Err(error) = result {
            return UplinkOutcome::Failure(format!("UDP send failed: {error}"));
        }
    }
}

async fn run_udp_server_session(
    carrier: Arc<Carrier>,
    connector: Arc<dyn UdpConnector>,
    entry: Arc<SessionEntry>,
    initial_target: Destination,
    rx: mpsc::Receiver<InboundChunk>,
) {
    let id = entry.id;
    let connected =
        connect_udp_cancellable(&carrier, &entry, initial_target.clone(), &connector).await;
    let udp = match connected {
        None => {
            carrier.remove_session(id, &entry);
            entry.cancel.cancel();
            return;
        }
        Some(Ok(udp)) => udp,
        Some(Err(_)) => {
            send_end_best_effort(&carrier, &entry, true).await;
            carrier.remove_session(id, &entry);
            entry.cancel.cancel();
            return;
        }
    };
    let reply = Arc::new(SessionReply {
        udp,
        carrier: Arc::downgrade(&carrier),
        session_id: id,
        entry: Arc::clone(&entry),
    });
    spawn_session_reply_pump(Arc::clone(&reply));
    let outcome = udp_uplink_loop(&carrier, &entry, initial_target, rx, reply.udp.as_ref()).await;
    if let UplinkOutcome::Failure(message) = outcome {
        entry.set_remote_error(StreamFailure::new(io::ErrorKind::ConnectionReset, message));
        if !carrier.is_closed() {
            let _ = send_end_once(&carrier, id, &entry, true).await;
        }
    }
    entry.cancel.cancel();
    carrier.remove_session(id, &entry);
}

async fn run_xudp_session_bound(
    carrier: Arc<Carrier>,
    entry: Arc<SessionEntry>,
    flow: Arc<XudpFlow>,
    guard: UdpBindingGuard,
    initial_target: Destination,
    mut rx: mpsc::Receiver<InboundChunk>,
    response_task: JoinHandle<()>,
) {
    let id = entry.id;
    let carrier_cancel = carrier.cancel_token();
    let mut current_target = initial_target;
    let mut failure = None;
    loop {
        let chunk = tokio::select! {
            biased;
            _ = entry.cancel.cancelled() => break,
            _ = carrier_cancel.cancelled() => break,
            _ = flow.cancel.cancelled() => break,
            chunk = rx.recv() => chunk,
        };
        let Some(chunk) = chunk else {
            break;
        };
        if chunk.data.is_empty() {
            continue;
        }
        if chunk.data.len() > MAX_XUDP_PAYLOAD {
            failure = Some(format!(
                "UDP datagram length {} exceeds XUDP limit {MAX_XUDP_PAYLOAD}",
                chunk.data.len()
            ));
            break;
        }
        if let Some(target) = chunk.target {
            if target.network != Network::Udp {
                failure = Some("mux UDP frame target is not a UDP destination".into());
                break;
            }
            current_target = target;
        }
        if !flow
            .push_request_for(&entry, id, current_target.clone(), chunk.data)
            .await
        {
            break;
        }
    }
    if let Some(message) = failure {
        entry.set_remote_error(StreamFailure::new(io::ErrorKind::ConnectionReset, message));
        if !carrier.is_closed() {
            let _ = send_end_once(&carrier, id, &entry, true).await;
        }
    }
    carrier.remove_session(id, &entry);
    entry.cancel.cancel();
    response_task.abort();
    let _ = response_task.await;
    drop(guard);
}

async fn reject_udp_new(carrier: &Arc<Carrier>, session_id: u16) -> Result<(), MuxSessionError> {
    let bytes = encode_end_frame(session_id, true)?;
    let _ = carrier.send_frame_bytes(bytes).await;
    Ok(())
}

pub(crate) async fn start_udp_server_session(
    carrier: &Arc<Carrier>,
    connector: Option<&Arc<dyn UdpConnector>>,
    manager: &Arc<XudpManager>,
    session_id: u16,
    target: &Destination,
    global_id: Option<[u8; 8]>,
    payload: Option<Vec<u8>>,
) -> Result<(), MuxSessionError> {
    if carrier.limits.hray_no_udp_mux {
        return reject_udp_new(carrier, session_id).await;
    }
    let Some(connector) = connector else {
        return reject_udp_new(carrier, session_id).await;
    };
    if let Some(data) = &payload
        && data.len() > MAX_XUDP_PAYLOAD
    {
        return reject_udp_new(carrier, session_id).await;
    }

    let _ = carrier.take_session(session_id);
    let (entry, rx) = match carrier.insert_server_session(session_id, SessionKind::Udp) {
        Ok(value) => value,
        Err(MuxSessionError::StreamLimit(_)) => {
            let bytes = encode_end_frame(session_id, true)?;
            let _ = carrier.send_frame_bytes(bytes).await;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let nonzero_global_id = global_id.filter(|id| *id != [0; 8]);
    if let Some(global_id) = nonzero_global_id {
        let (flow, _fresh) = match manager.get_or_create_flow(global_id, connector.xudp_account()) {
            Ok(value) => value,
            Err(_) => {
                let _ = reject_udp_new(carrier, session_id).await;
                entry.cancel.cancel();
                return Ok(());
            }
        };
        let Some(guard) = manager.bind(&flow, session_id, carrier, &entry) else {
            let _ = reject_udp_new(carrier, session_id).await;
            entry.cancel.cancel();
            return Ok(());
        };
        if let Some(data) = payload
            && !data.is_empty()
            && !flow
                .push_request_for(&entry, session_id, target.clone(), data)
                .await
        {
            // Binding was lost to a concurrent carrier transfer or the carrier
            // closed. The guard detaches only if this entry still owns the
            // association; never remove a flow another carrier may have bound.
            drop(guard);
            let _ = reject_udp_new(carrier, session_id).await;
            entry.cancel.cancel();
            return Ok(());
        }
        let response_task = tokio::spawn(run_xudp_response_task(
            Arc::downgrade(carrier),
            Arc::clone(&entry),
            Arc::clone(&flow),
        ));
        let handle = tokio::spawn(run_xudp_session_bound(
            Arc::clone(carrier),
            Arc::clone(&entry),
            Arc::clone(&flow),
            guard,
            target.clone(),
            rx,
            response_task,
        ));
        entry.set_task(handle);
        // `start_driver` is idempotent; always calling it covers the race
        // where the creating carrier failed before starting the driver and a
        // concurrently arriving carrier bound the same association.
        manager.start_driver(
            &flow,
            Arc::clone(connector),
            target.clone(),
            carrier.limits.connect_timeout,
        );
        return Ok(());
    }
    let task_carrier = Arc::clone(carrier);
    let task_entry = Arc::clone(&entry);
    let task_target = target.clone();
    let task_connector = Arc::clone(connector);
    let handle = tokio::spawn(async move {
        run_udp_server_session(task_carrier, task_connector, task_entry, task_target, rx).await;
    });
    entry.set_task(handle);
    if let Some(data) = payload
        && !data.is_empty()
    {
        let _ = enqueue_datagram(carrier, &entry, data, Some(target.clone())).await;
    }
    Ok(())
}

pub(crate) fn new_udp_manager(options: &crate::session::MuxOptions) -> Arc<XudpManager> {
    Arc::new(XudpManager::from_options(options))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrustcore_net::{Address, Port};

    struct TestUdp;
    #[async_trait]
    impl UdpSession for TestUdp {
        async fn send_to(
            &self,
            _target: &Destination,
            _payload: &[u8],
        ) -> Result<(), MuxSessionError> {
            Ok(())
        }
        async fn recv_from(
            &self,
            _buf: &mut [u8],
        ) -> Result<(usize, Destination), MuxSessionError> {
            std::future::pending().await
        }
    }

    struct TestConnector;
    #[async_trait]
    impl UdpConnector for TestConnector {
        async fn connect_udp(
            &self,
            _initial_target: Destination,
        ) -> Result<BoxUdpSession, MuxSessionError> {
            Ok(Box::new(TestUdp))
        }
    }

    fn target() -> Destination {
        Destination::new(
            Network::Udp,
            Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(53),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn xudp_sweep_timer_is_lazy_and_stops_when_empty() {
        let manager = XudpManager::new(XudpManagerConfig {
            expire: Duration::from_millis(50),
            sweep_interval: Duration::from_millis(20),
            buffer_bytes: Some(DEFAULT_XUDP_BUFFER_BYTES),
        });
        assert!(
            !manager.sweep_armed(),
            "an empty manager must not arm a timer"
        );

        let connector: Arc<dyn UdpConnector> = Arc::new(TestConnector);
        let flow = manager
            .connect_flow(&connector, [1; 8], target(), None)
            .await
            .unwrap();
        assert!(manager.sweep_armed(), "adding a flow must arm the sweep");
        assert_eq!(manager.flow_count(), 1);

        // Reusing the association must not spawn a duplicate timer or flow.
        let same = manager
            .connect_flow(&connector, [1; 8], target(), None)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&flow, &same));
        assert_eq!(manager.flow_count(), 1);

        manager.remove_flow(&flow);
        assert!(
            !manager.sweep_armed(),
            "emptying the table must stop the sweep"
        );
        assert_eq!(manager.flow_count(), 0);

        // Give the task a chance to exit after cancellation.
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}
