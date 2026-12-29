//! XUDP datagram sessions over mux.cool.
//!
//! The client side exposes [`MuxUdpSocket`], opened from
//! [`crate::MuxClient::open_udp_session`]. On the wire a UDP session uses the
//! same mux.cool frames as Go: the first datagram is a `New` frame with
//! `OptionData`, a UDP target and the eight-byte GlobalID; later datagrams are
//! `Keep` frames that carry a target only when the destination changes. Each
//! datagram payload is the frame payload (already length-prefixed on the
//! wire). Server replies use `Keep` frames with the source address as target.
//!
//! The server side routes datagrams through the abstract [`UdpConnector`] /
//! [`UdpSession`] traits so this crate stays independent of
//! `xrustcore-proxy`. Non-zero GlobalIDs are associated with a persistent
//! [`XudpFlow`] that can be rebound by a new mux session before it expires;
//! the cleanup timer is armed lazily only while associations exist.

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;
use xrustcore_net::{Destination, Network};

use crate::{
    session::{
        Carrier, InboundChunk, Limits, MuxSessionError, RemoteState, SessionEntry, SessionKind,
        StreamFailure, XudpProxyUdp443, drop_session_best_effort, encode_end_frame,
        encode_new_udp_frame, encode_udp_keep_frame, enqueue_datagram, lock, send_end_best_effort,
        send_end_once,
    },
    xudp::MAX_XUDP_PAYLOAD,
};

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
/// The socket allocates a 16-bit mux session ID when opened, but the first
/// `New` frame is written lazily by the first [`Self::send_to`] (matching Go's
/// mux session behavior). All methods take `&self`, so sending and receiving
/// can run concurrently on separate tasks; the receive queue is bounded by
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
        if let RemoteState::Error(failure) = self.entry.remote_state() {
            return Err(MuxSessionError::Io(failure.to_io_error()));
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
        validate_udp_target(&self.carrier.limits, &target)?;
        validate_udp_payload(payload)?;

        let mut state = self.send.lock().await;
        self.check_local_state()?;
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

pub(crate) struct XudpManager {
    inner: Arc<XudpManagerInner>,
}

struct XudpManagerInner {
    state: Mutex<XudpState>,
    cancel: CancellationToken,
    expire: Duration,
    sweep_interval: Duration,
}

struct XudpState {
    flows: HashMap<[u8; 8], Arc<XudpFlow>>,
    sweep_armed: bool,
    sweep_cancel: Option<CancellationToken>,
}

struct XudpFlow {
    global_id: [u8; 8],
    udp: BoxUdpSession,
    state: Mutex<XudpFlowState>,
    cancel: CancellationToken,
}

struct XudpFlowState {
    binding: Option<UdpBinding>,
    expire_at: Option<Instant>,
}

struct UdpBinding {
    session_id: u16,
    carrier: Weak<Carrier>,
    entry: Arc<SessionEntry>,
}

impl Drop for XudpManagerInner {
    fn drop(&mut self) {
        self.cancel.cancel();
        let state = lock(&self.state);
        for flow in state.flows.values() {
            flow.cancel.cancel();
        }
        if let Some(token) = &state.sweep_cancel {
            token.cancel();
        }
    }
}

impl XudpManager {
    pub(crate) fn new(expire: Duration, sweep_interval: Duration) -> Self {
        Self {
            inner: Arc::new(XudpManagerInner {
                state: Mutex::new(XudpState {
                    flows: HashMap::new(),
                    sweep_armed: false,
                    sweep_cancel: None,
                }),
                cancel: CancellationToken::new(),
                expire,
                sweep_interval: if sweep_interval.is_zero() {
                    Duration::from_millis(1)
                } else {
                    sweep_interval
                },
            }),
        }
    }

    async fn connect_flow(
        &self,
        connector: &Arc<dyn UdpConnector>,
        global_id: [u8; 8],
        initial_target: Destination,
        timeout: Option<Duration>,
    ) -> Result<Arc<XudpFlow>, MuxSessionError> {
        if let Some(flow) = lock(&self.inner.state).flows.get(&global_id).cloned() {
            return Ok(flow);
        }

        let connect = connector.connect_udp(initial_target);
        let udp = if let Some(timeout) = timeout {
            tokio::select! {
                biased;
                _ = self.inner.cancel.cancelled() => {
                    return Err(MuxSessionError::Closed("XUDP manager closed".into()));
                }
                result = tokio::time::timeout(timeout, connect) => match result {
                    Ok(result) => result?,
                    Err(_) => {
                        return Err(MuxSessionError::Connect(format!(
                            "UDP connect timed out after {timeout:?}"
                        )));
                    }
                },
            }
        } else {
            tokio::select! {
                biased;
                _ = self.inner.cancel.cancelled() => {
                    return Err(MuxSessionError::Closed("XUDP manager closed".into()));
                }
                result = connect => result?,
            }
        };

        let flow = Arc::new(XudpFlow {
            global_id,
            udp,
            state: Mutex::new(XudpFlowState {
                binding: None,
                // A newly created flow that is never bound is still swept.
                expire_at: Some(Instant::now() + self.inner.expire),
            }),
            cancel: self.inner.cancel.child_token(),
        });

        let mut state = lock(&self.inner.state);
        if let Some(existing) = state.flows.get(&global_id).cloned() {
            drop(state);
            flow.cancel.cancel();
            return Ok(existing);
        }
        state.flows.insert(global_id, Arc::clone(&flow));
        XudpManagerInner::ensure_sweep(&self.inner, &mut state);
        drop(state);

        let manager = Arc::downgrade(&self.inner);
        let pump_flow = Arc::clone(&flow);
        tokio::spawn(async move {
            udp_reply_pump(manager, pump_flow).await;
        });
        Ok(flow)
    }

    fn bind(
        &self,
        flow: &Arc<XudpFlow>,
        session_id: u16,
        carrier: &Arc<Carrier>,
        entry: &Arc<SessionEntry>,
    ) -> UdpBindingGuard {
        let previous = {
            let mut state = lock(&flow.state);
            let previous = state.binding.replace(UdpBinding {
                session_id,
                carrier: Arc::downgrade(carrier),
                entry: Arc::clone(entry),
            });
            state.expire_at = None;
            previous
        };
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
        UdpBindingGuard {
            manager: Arc::downgrade(&self.inner),
            flow: Arc::downgrade(flow),
            global_id: flow.global_id,
            session_id,
            entry: Arc::clone(entry),
        }
    }

    fn remove_flow(&self, flow: &Arc<XudpFlow>) {
        let mut state = lock(&self.inner.state);
        let same = state
            .flows
            .get(&flow.global_id)
            .is_some_and(|current| Arc::ptr_eq(current, flow));
        if same {
            state.flows.remove(&flow.global_id);
        }
        if state.flows.is_empty() {
            state.sweep_armed = false;
            if let Some(token) = state.sweep_cancel.take() {
                token.cancel();
            }
        }
        drop(state);
        flow.cancel.cancel();
    }

    #[cfg(test)]
    fn sweep_armed(&self) -> bool {
        lock(&self.inner.state).sweep_armed
    }

    #[cfg(test)]
    fn flow_count(&self) -> usize {
        lock(&self.inner.state).flows.len()
    }
}

impl XudpManagerInner {
    fn ensure_sweep(self: &Arc<Self>, state: &mut XudpState) {
        if state.flows.is_empty() || state.sweep_armed {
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
        let mut state = lock(&self.state);
        let mut expired = Vec::new();
        state.flows.retain(|_, flow| {
            let remove = {
                let flow_state = lock(&flow.state);
                flow_state.binding.is_none() && flow_state.expire_at.is_some_and(|at| at <= now)
            };
            if remove {
                expired.push(Arc::clone(flow));
            }
            !remove
        });
        let empty = state.flows.is_empty();
        if empty {
            state.sweep_armed = false;
            if let Some(token) = state.sweep_cancel.take() {
                token.cancel();
            }
        }
        drop(state);
        for flow in expired {
            flow.cancel.cancel();
        }
        !empty
    }
}

struct UdpBindingGuard {
    manager: Weak<XudpManagerInner>,
    flow: Weak<XudpFlow>,
    global_id: [u8; 8],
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
        if matched && let Some(manager) = self.manager.upgrade() {
            let mut state = lock(&manager.state);
            let still_present = state
                .flows
                .get(&self.global_id)
                .is_some_and(|current| Arc::ptr_eq(current, &flow));
            if still_present {
                XudpManagerInner::ensure_sweep(&manager, &mut state);
            }
        }
    }
}

impl XudpFlow {
    fn binding_snapshot(&self) -> Option<(Weak<Carrier>, u16, Arc<SessionEntry>)> {
        let state = lock(&self.state);
        state.binding.as_ref().map(|binding| {
            (
                binding.carrier.clone(),
                binding.session_id,
                Arc::clone(&binding.entry),
            )
        })
    }
}

async fn udp_reply_pump(manager: Weak<XudpManagerInner>, flow: Arc<XudpFlow>) {
    let mut buf = vec![0u8; MAX_XUDP_PAYLOAD + 1];
    loop {
        let result = tokio::select! {
            biased;
            _ = flow.cancel.cancelled() => break,
            result = flow.udp.recv_from(&mut buf) => result,
        };
        match result {
            Ok((len, source)) => {
                if len == 0 || len > MAX_XUDP_PAYLOAD || source.network != Network::Udp {
                    continue;
                }
                let Some((carrier, session_id, _entry)) = flow.binding_snapshot() else {
                    // While unbound, replies are dropped; Go retains a bounded
                    // mailbox until expiry. The association itself stays alive
                    // for rebinding until the lazy sweep expires it.
                    continue;
                };
                let Some(carrier) = carrier.upgrade() else {
                    continue;
                };
                let Ok(bytes) = encode_udp_keep_frame(session_id, Some(&source), &buf[..len])
                else {
                    continue;
                };
                let _ = carrier.send_frame_bytes(bytes).await;
            }
            Err(error) => {
                let binding = flow.binding_snapshot();
                if let Some((weak_carrier, session_id, entry)) = binding
                    && let Some(carrier) = weak_carrier.upgrade()
                {
                    entry.set_remote_error(StreamFailure::new(
                        io::ErrorKind::ConnectionReset,
                        format!("UDP session failed: {error}"),
                    ));
                    if !carrier.is_closed() {
                        let _ = send_end_best_effort(&carrier, &entry, true).await;
                    }
                    carrier.remove_session(session_id, &entry);
                    entry.cancel.cancel();
                }
                if let Some(manager) = manager.upgrade() {
                    XudpManager::remove_flow(&XudpManager { inner: manager }, &flow);
                } else {
                    flow.cancel.cancel();
                }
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

async fn run_xudp_server_session(
    carrier: Arc<Carrier>,
    connector: Arc<dyn UdpConnector>,
    manager: Arc<XudpManager>,
    entry: Arc<SessionEntry>,
    global_id: [u8; 8],
    initial_target: Destination,
    rx: mpsc::Receiver<InboundChunk>,
) {
    let id = entry.id;
    let connecting = manager.connect_flow(
        &connector,
        global_id,
        initial_target.clone(),
        carrier.limits.connect_timeout,
    );
    let cancel = carrier.cancel_token();
    let flow = tokio::select! {
        biased;
        _ = entry.cancel.cancelled() => {
            carrier.remove_session(id, &entry);
            entry.cancel.cancel();
            return;
        }
        _ = cancel.cancelled() => {
            carrier.remove_session(id, &entry);
            entry.cancel.cancel();
            return;
        }
        result = connecting => match result {
            Ok(flow) => flow,
            Err(_) => {
                send_end_best_effort(&carrier, &entry, true).await;
                carrier.remove_session(id, &entry);
                entry.cancel.cancel();
                return;
            }
        },
    };
    let guard = manager.bind(&flow, id, &carrier, &entry);
    let outcome = udp_uplink_loop(&carrier, &entry, initial_target, rx, flow.udp.as_ref()).await;
    if let UplinkOutcome::Failure(message) = outcome {
        entry.set_remote_error(StreamFailure::new(io::ErrorKind::ConnectionReset, message));
        if !carrier.is_closed() {
            let _ = send_end_once(&carrier, id, &entry, true).await;
        }
    }
    carrier.remove_session(id, &entry);
    entry.cancel.cancel();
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
    let task_carrier = Arc::clone(carrier);
    let task_entry = Arc::clone(&entry);
    let task_target = target.clone();
    let task_connector = Arc::clone(connector);
    let nonzero_global_id = global_id.filter(|id| *id != [0; 8]);
    let handle = if let Some(global_id) = nonzero_global_id {
        let task_manager = Arc::clone(manager);
        tokio::spawn(async move {
            run_xudp_server_session(
                task_carrier,
                task_connector,
                task_manager,
                task_entry,
                global_id,
                task_target,
                rx,
            )
            .await;
        })
    } else {
        tokio::spawn(async move {
            run_udp_server_session(task_carrier, task_connector, task_entry, task_target, rx).await;
        })
    };
    entry.set_task(handle);
    if let Some(data) = payload
        && !data.is_empty()
    {
        let _ = enqueue_datagram(carrier, &entry, data, Some(target.clone())).await;
    }
    Ok(())
}

pub(crate) fn new_udp_manager(options: &crate::session::MuxOptions) -> Arc<XudpManager> {
    // Use the same clamped values as `Limits::from_options`.
    let limits = Limits::from_options(options);
    Arc::new(XudpManager::new(
        limits.xudp_expire,
        limits.xudp_sweep_interval,
    ))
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
        let manager = XudpManager::new(Duration::from_millis(50), Duration::from_millis(20));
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
