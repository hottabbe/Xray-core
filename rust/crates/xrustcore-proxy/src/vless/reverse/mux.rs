//! Minimal reverse mux.cool carrier used by the VLESS Reverse Proxy.
//!
//! The wire format is the regular `mux.cool` framing from `xrustcore-mux`:
//! public portals act as the mux client (allocating session IDs and sending
//! `New` frames, optionally with reverse source/local endpoints), while
//! intranet workers act as the mux server (reading `New` frames with
//! `readSourceAndLocal=true` and dispatching the target). The control plane is
//! a normal UDP-target session to the `reverse` domain whose frame payloads
//! are protobuf `Control` messages, matching Go `proxy/vless/reverse`.

use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinHandle,
};
use xrustcore_mux::{
    CancellationToken, FrameEndpoints, FrameMetadata, FrameOption, MAX_FRAME_PAYLOAD_SIZE,
    MAX_METADATA_SIZE, MuxError, SessionStatus, decode_metadata, encode_frame,
};
use xrustcore_net::{Address, Destination, Network, Port};

use super::{INTERNAL_DOMAIN, ReverseError};

/// Maximum payload in one mux frame (Go `buf.Size`).
pub(super) const MAX_PAYLOAD: usize = MAX_FRAME_PAYLOAD_SIZE;
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Reason a reverse carrier closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum CloseReason {
    LocalShutdown,
    PeerEof,
    IdleTimeout,
    Io(String),
    Protocol(String),
}

impl CloseReason {
    pub(super) fn is_clean(&self) -> bool {
        matches!(
            self,
            Self::LocalShutdown | Self::PeerEof | Self::IdleTimeout
        )
    }
}

impl std::fmt::Display for CloseReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalShutdown => formatter.write_str("local shutdown"),
            Self::PeerEof => formatter.write_str("peer EOF"),
            Self::IdleTimeout => formatter.write_str("idle timeout"),
            Self::Io(message) => write!(formatter, "I/O error: {message}"),
            Self::Protocol(message) => write!(formatter, "protocol error: {message}"),
        }
    }
}

/// Remote-side terminal state of a logical session.
#[derive(Clone, Debug)]
pub(super) enum RemoteState {
    Open,
    End,
    Error(StreamFailure),
}

#[derive(Clone, Debug)]
pub(super) struct StreamFailure {
    pub(super) kind: io::ErrorKind,
    pub(super) message: String,
}

impl StreamFailure {
    pub(super) fn new(kind: io::ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(super) fn to_io_error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SessionKind {
    Stream,
    Control,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CarrierRole {
    Client,
    Server,
}

/// A chunk queued to one logical session; the semaphore permit keeps the
/// carrier's global payload budget bounded until the stream consumes it.
pub(super) struct InboundChunk {
    pub(super) data: Vec<u8>,
    pub(super) target: Option<Destination>,
    _permit: OwnedSemaphorePermit,
}

pub(super) struct SessionEntry {
    pub(super) id: u16,
    pub(super) kind: SessionKind,
    tx: Mutex<Option<mpsc::Sender<InboundChunk>>>,
    remote: Mutex<RemoteState>,
    pub(super) cancel: CancellationToken,
    end_queued: AtomicBool,
}

impl SessionEntry {
    fn new(
        id: u16,
        kind: SessionKind,
        tx: Option<mpsc::Sender<InboundChunk>>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            id,
            kind,
            tx: Mutex::new(tx),
            remote: Mutex::new(RemoteState::Open),
            cancel,
            end_queued: AtomicBool::new(false),
        }
    }

    pub(super) fn tx_clone(&self) -> Option<mpsc::Sender<InboundChunk>> {
        lock(&self.tx).clone()
    }

    pub(super) fn close_inbound(&self) {
        let _ = lock(&self.tx).take();
    }

    pub(super) fn remote_state(&self) -> RemoteState {
        lock(&self.remote).clone()
    }

    pub(super) fn set_remote_end(&self) {
        {
            let mut remote = lock(&self.remote);
            if matches!(*remote, RemoteState::Open) {
                *remote = RemoteState::End;
            }
        }
        self.close_inbound();
    }

    pub(super) fn set_remote_error(&self, failure: StreamFailure) {
        {
            let mut remote = lock(&self.remote);
            if !matches!(*remote, RemoteState::Error(_)) {
                *remote = RemoteState::Error(failure);
            }
        }
        self.close_inbound();
        self.cancel.cancel();
    }

    pub(super) fn swap_end_queued(&self, value: bool) -> bool {
        self.end_queued.swap(value, Ordering::AcqRel)
    }
}

struct CarrierState {
    reason: Option<CloseReason>,
    sessions: HashMap<u16, Arc<SessionEntry>>,
    next_id: u32,
    total_created: u64,
}

#[derive(Clone, Debug)]
pub(super) struct CarrierConfig {
    pub(super) idle_timeout: Option<Duration>,
    pub(super) write_queue_capacity: usize,
    pub(super) stream_queue_capacity: usize,
    pub(super) global_queue_bytes: usize,
    pub(super) max_sessions: usize,
}

impl CarrierConfig {
    fn normalized(&self) -> Self {
        Self {
            idle_timeout: self.idle_timeout.filter(|timeout| !timeout.is_zero()),
            write_queue_capacity: self.write_queue_capacity.max(1),
            stream_queue_capacity: self.stream_queue_capacity.max(1),
            global_queue_bytes: self.global_queue_bytes.max(MAX_PAYLOAD),
            max_sessions: self.max_sessions.clamp(1, usize::from(u16::MAX)),
        }
    }
}

pub(super) struct CarrierInner {
    pub(super) cancel: CancellationToken,
    state: Mutex<CarrierState>,
    write_tx: mpsc::Sender<Vec<u8>>,
    global_budget: Arc<Semaphore>,
    last_activity: Mutex<Instant>,
    stream_queue_capacity: usize,
    max_sessions: usize,
    role: CarrierRole,
}

impl CarrierInner {
    pub(super) fn new(
        config: &CarrierConfig,
        role: CarrierRole,
        parent_cancel: Option<CancellationToken>,
    ) -> (Arc<Self>, mpsc::Receiver<Vec<u8>>) {
        let config = config.normalized();
        let cancel = parent_cancel.map_or_else(CancellationToken::new, |token| token.child_token());
        let (write_tx, write_rx) = mpsc::channel(config.write_queue_capacity);
        let inner = Arc::new(Self {
            cancel,
            state: Mutex::new(CarrierState {
                reason: None,
                sessions: HashMap::new(),
                next_id: 1,
                total_created: 0,
            }),
            write_tx,
            global_budget: Arc::new(Semaphore::new(config.global_queue_bytes)),
            last_activity: Mutex::new(Instant::now()),
            stream_queue_capacity: config.stream_queue_capacity,
            max_sessions: config.max_sessions,
            role,
        });
        (inner, write_rx)
    }

    pub(super) fn touch_activity(&self) {
        *lock(&self.last_activity) = Instant::now();
    }

    pub(super) fn last_activity(&self) -> Instant {
        *lock(&self.last_activity)
    }

    pub(super) fn close_reason(&self) -> Option<CloseReason> {
        lock(&self.state).reason.clone()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub(super) fn active_sessions(&self) -> usize {
        lock(&self.state).sessions.len()
    }

    pub(super) fn total_connections(&self) -> u64 {
        lock(&self.state).total_created
    }

    pub(super) fn get_session(&self, id: u16) -> Option<Arc<SessionEntry>> {
        lock(&self.state).sessions.get(&id).cloned()
    }

    pub(super) fn take_session(&self, id: u16) -> Option<Arc<SessionEntry>> {
        let entry = lock(&self.state).sessions.remove(&id)?;
        self.touch_activity();
        Some(entry)
    }

    pub(super) fn remove_session(&self, id: u16, entry: &Arc<SessionEntry>) -> bool {
        let removed = {
            let mut state = lock(&self.state);
            let same = state
                .sessions
                .get(&id)
                .is_some_and(|current| Arc::ptr_eq(current, entry));
            if same {
                state.sessions.remove(&id);
            }
            same
        };
        if removed {
            entry.close_inbound();
            self.touch_activity();
        }
        removed
    }

    /// Closes the carrier and fails every active session.
    pub(super) fn fail(&self, reason: CloseReason) {
        let (effective, sessions) = {
            let mut state = lock(&self.state);
            let effective = match state.reason.clone() {
                Some(existing) => existing,
                None => {
                    state.reason = Some(reason.clone());
                    reason
                }
            };
            let sessions: Vec<_> = state.sessions.drain().map(|(_, entry)| entry).collect();
            (effective, sessions)
        };
        self.cancel.cancel();
        let failure = StreamFailure::new(
            match &effective {
                CloseReason::IdleTimeout => io::ErrorKind::TimedOut,
                CloseReason::Io(_) => io::ErrorKind::ConnectionReset,
                CloseReason::Protocol(_) => io::ErrorKind::InvalidData,
                CloseReason::LocalShutdown | CloseReason::PeerEof => {
                    io::ErrorKind::ConnectionAborted
                }
            },
            format!("reverse carrier closed: {effective}"),
        );
        for entry in sessions {
            entry.set_remote_error(failure.clone());
            entry.cancel.cancel();
        }
    }

    pub(super) fn close(&self) {
        if !self.is_closed() {
            self.fail(CloseReason::LocalShutdown);
        }
    }

    pub(super) async fn closed(&self) {
        self.cancel.cancelled().await;
    }

    pub(super) async fn send_frame_bytes(&self, bytes: Vec<u8>) -> Result<(), ReverseError> {
        if let Some(reason) = self.close_reason() {
            return Err(ReverseError::Closed(reason.to_string()));
        }
        let cancel = self.cancel.clone();
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ReverseError::Closed("carrier closed".into())),
            result = self.write_tx.send(bytes) => result,
        };
        match result {
            Ok(()) => {
                self.touch_activity();
                Ok(())
            }
            Err(_) => Err(ReverseError::Closed("reverse writer closed".into())),
        }
    }

    pub(super) fn try_send_frame(&self, bytes: Vec<u8>) -> Result<(), Vec<u8>> {
        if self.is_closed() {
            return Err(bytes);
        }
        match self.write_tx.try_send(bytes) {
            Ok(()) => {
                self.touch_activity();
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(bytes))
            | Err(mpsc::error::TrySendError::Closed(bytes)) => Err(bytes),
        }
    }

    fn reserve_session(
        self: &Arc<Self>,
        target: &Destination,
        endpoints: Option<FrameEndpoints>,
        initial: Option<&[u8]>,
        kind: SessionKind,
    ) -> Result<ReservedSession, ReverseError> {
        let mut state = lock(&self.state);
        if let Some(reason) = &state.reason {
            return Err(ReverseError::Closed(reason.to_string()));
        }
        if self.role == CarrierRole::Client && state.total_created >= u64::from(u16::MAX) {
            return Err(ReverseError::StreamLimit);
        }
        if state.sessions.len() >= self.max_sessions {
            return Err(ReverseError::StreamLimit);
        }
        let start = if state.next_id == 0 { 1 } else { state.next_id };
        let mut chosen = None;
        for offset in 0..u32::from(u16::MAX) {
            let candidate = ((start - 1 + offset) % u32::from(u16::MAX)) + 1;
            let Ok(id) = u16::try_from(candidate) else {
                continue;
            };
            if !state.sessions.contains_key(&id) {
                chosen = Some((id, candidate));
                break;
            }
        }
        let Some((id, candidate)) = chosen else {
            return Err(ReverseError::SessionIdExhausted);
        };
        state.next_id = if candidate == u32::from(u16::MAX) {
            1
        } else {
            candidate + 1
        };
        let frame = encode_new_frame(id, target, endpoints, initial, None)?;
        let (tx, rx) = mpsc::channel(self.stream_queue_capacity);
        let entry = Arc::new(SessionEntry::new(
            id,
            kind,
            Some(tx),
            self.cancel.child_token(),
        ));
        state.sessions.insert(id, Arc::clone(&entry));
        state.total_created = state.total_created.saturating_add(1);
        drop(state);
        self.touch_activity();
        Ok((id, entry, rx, frame))
    }

    /// Opens a client-side mux session and sends its `New` frame.
    pub(super) async fn open_session(
        self: &Arc<Self>,
        target: Destination,
        endpoints: Option<FrameEndpoints>,
        initial: Option<&[u8]>,
        kind: SessionKind,
    ) -> Result<ReverseSessionStream, ReverseError> {
        let (id, entry, rx, frame) = self.reserve_session(&target, endpoints, initial, kind)?;
        if let Err(error) = self.send_frame_bytes(frame).await {
            self.remove_session(id, &entry);
            entry.close_inbound();
            entry.cancel.cancel();
            return Err(error);
        }
        Ok(ReverseSessionStream::new(id, Arc::clone(self), entry, rx))
    }

    /// Reserves a client-side reverse UDP session without sending its `New`
    /// frame yet (the first `send_to` writes it, like Go's mux UDP session).
    pub(super) fn reserve_udp_session(
        self: &Arc<Self>,
        target: Destination,
        endpoints: Option<FrameEndpoints>,
        global_id: Option<[u8; 8]>,
    ) -> Result<ReverseUdpSocket, ReverseError> {
        let mut state = lock(&self.state);
        if let Some(reason) = &state.reason {
            return Err(ReverseError::Closed(reason.to_string()));
        }
        if self.role == CarrierRole::Client && state.total_created >= u64::from(u16::MAX) {
            return Err(ReverseError::StreamLimit);
        }
        if state.sessions.len() >= self.max_sessions {
            return Err(ReverseError::StreamLimit);
        }
        let start = if state.next_id == 0 { 1 } else { state.next_id };
        let mut chosen = None;
        for offset in 0..u32::from(u16::MAX) {
            let candidate = ((start - 1 + offset) % u32::from(u16::MAX)) + 1;
            let Ok(id) = u16::try_from(candidate) else {
                continue;
            };
            if !state.sessions.contains_key(&id) {
                chosen = Some((id, candidate));
                break;
            }
        }
        let Some((id, candidate)) = chosen else {
            return Err(ReverseError::SessionIdExhausted);
        };
        state.next_id = if candidate == u32::from(u16::MAX) {
            1
        } else {
            candidate + 1
        };
        let (tx, rx) = mpsc::channel(self.stream_queue_capacity);
        let entry = Arc::new(SessionEntry::new(
            id,
            SessionKind::Udp,
            Some(tx),
            self.cancel.child_token(),
        ));
        state.sessions.insert(id, Arc::clone(&entry));
        state.total_created = state.total_created.saturating_add(1);
        drop(state);
        self.touch_activity();
        Ok(ReverseUdpSocket::new(
            id,
            target,
            endpoints,
            global_id,
            Arc::clone(self),
            entry,
            rx,
        ))
    }

    /// Inserts a server-side session, aborting any previous session with the
    /// same wire ID like Go `ServerWorker.handleStatusNew`.
    pub(super) fn insert_server_session(
        &self,
        id: u16,
        kind: SessionKind,
        with_tx: bool,
    ) -> Result<(Arc<SessionEntry>, Option<mpsc::Receiver<InboundChunk>>), ReverseError> {
        let mut state = lock(&self.state);
        if let Some(reason) = &state.reason {
            return Err(ReverseError::Closed(reason.to_string()));
        }
        if let Some(previous) = state.sessions.remove(&id) {
            previous.set_remote_error(StreamFailure::new(
                io::ErrorKind::ConnectionAborted,
                "mux session replaced",
            ));
            previous.cancel.cancel();
        }
        if state.sessions.len() >= self.max_sessions {
            return Err(ReverseError::StreamLimit);
        }
        let (tx, rx) = if with_tx {
            let (tx, rx) = mpsc::channel(self.stream_queue_capacity);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let entry = Arc::new(SessionEntry::new(id, kind, tx, self.cancel.child_token()));
        state.sessions.insert(id, Arc::clone(&entry));
        state.total_created = state.total_created.saturating_add(1);
        drop(state);
        self.touch_activity();
        Ok((entry, rx))
    }

    pub(super) async fn enqueue(&self, entry: &Arc<SessionEntry>, data: Vec<u8>) -> bool {
        self.enqueue_with_target(entry, data, None).await
    }

    pub(super) async fn enqueue_with_target(
        &self,
        entry: &Arc<SessionEntry>,
        data: Vec<u8>,
        target: Option<Destination>,
    ) -> bool {
        if data.is_empty() {
            return true;
        }
        if entry.cancel.is_cancelled() {
            return false;
        }
        let Some(tx) = entry.tx_clone() else {
            return false;
        };
        let Ok(permits) = u32::try_from(data.len()) else {
            return false;
        };
        let carrier_cancel = self.cancel.clone();
        let entry_cancel = entry.cancel.clone();
        let budget = Arc::clone(&self.global_budget);
        let permit = tokio::select! {
            biased;
            _ = carrier_cancel.cancelled() => return false,
            _ = entry_cancel.cancelled() => return false,
            permit = budget.acquire_many_owned(permits) => match permit {
                Ok(permit) => permit,
                Err(_) => return false,
            },
        };
        let chunk = InboundChunk {
            data,
            target,
            _permit: permit,
        };
        tokio::select! {
            biased;
            _ = carrier_cancel.cancelled() => false,
            _ = entry_cancel.cancelled() => false,
            result = tx.send(chunk) => result.is_ok(),
        }
    }

    pub(super) async fn send_end_frame(&self, id: u16, failed: bool) -> Result<(), ReverseError> {
        let frame = encode_end_frame(id, failed)?;
        self.send_frame_bytes(frame).await
    }
}

type ReservedSession = (
    u16,
    Arc<SessionEntry>,
    mpsc::Receiver<InboundChunk>,
    Vec<u8>,
);

pub(super) fn encode_new_frame(
    id: u16,
    target: &Destination,
    endpoints: Option<FrameEndpoints>,
    payload: Option<&[u8]>,
    global_id: Option<[u8; 8]>,
) -> Result<Vec<u8>, ReverseError> {
    let metadata = FrameMetadata {
        session_id: id,
        status: SessionStatus::New,
        option: if payload.is_some() {
            FrameOption::DATA
        } else {
            FrameOption::NONE
        },
        target: Some(target.clone()),
        global_id: if endpoints.is_none() { global_id } else { None },
        endpoints,
    };
    let mut output = Vec::new();
    encode_frame(&metadata, payload, &mut output)?;
    Ok(output)
}

pub(super) fn encode_udp_new_frame(
    id: u16,
    target: &Destination,
    endpoints: Option<FrameEndpoints>,
    global_id: Option<[u8; 8]>,
    payload: &[u8],
) -> Result<Vec<u8>, ReverseError> {
    encode_new_frame(id, target, endpoints, Some(payload), global_id)
}

pub(super) fn encode_keep_udp_frame(
    id: u16,
    target: Option<&Destination>,
    payload: &[u8],
) -> Result<Vec<u8>, ReverseError> {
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

pub(super) fn encode_keep_frame(id: u16, payload: &[u8]) -> Result<Vec<u8>, ReverseError> {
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

pub(super) fn encode_end_frame(id: u16, failed: bool) -> Result<Vec<u8>, ReverseError> {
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

pub(super) struct OwnedFrame {
    pub(super) metadata: FrameMetadata,
    pub(super) payload: Option<Vec<u8>>,
}

async fn read_exact_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<bool, ReverseError> {
    let mut filled = 0;
    while filled < buffer.len() {
        let read = reader.read(&mut buffer[filled..]).await?;
        if read == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(MuxError::Truncated.into());
        }
        filled += read;
    }
    Ok(true)
}

pub(super) async fn read_frame_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    read_endpoints: bool,
) -> Result<Option<OwnedFrame>, ReverseError> {
    let mut length_bytes = [0u8; 2];
    if !read_exact_or_eof(reader, &mut length_bytes).await? {
        return Ok(None);
    }
    let metadata_len = usize::from(u16::from_be_bytes(length_bytes));
    if metadata_len > MAX_METADATA_SIZE {
        return Err(MuxError::MetadataTooLarge(metadata_len).into());
    }
    let mut body = vec![0u8; metadata_len];
    if !read_exact_or_eof(reader, &mut body).await? {
        return Err(MuxError::Truncated.into());
    }
    let mut metadata_bytes = Vec::with_capacity(2 + metadata_len);
    metadata_bytes.extend_from_slice(&length_bytes);
    metadata_bytes.extend_from_slice(&body);
    let (metadata, _) = decode_metadata(&metadata_bytes, read_endpoints)?;
    let payload = if metadata.option.has_data() {
        let mut payload_length = [0u8; 2];
        if !read_exact_or_eof(reader, &mut payload_length).await? {
            return Err(MuxError::Truncated.into());
        }
        let payload_len = usize::from(u16::from_be_bytes(payload_length));
        if payload_len > MAX_PAYLOAD {
            return Err(MuxError::PacketTooLarge(payload_len).into());
        }
        let mut payload = vec![0u8; payload_len];
        if !read_exact_or_eof(reader, &mut payload).await? {
            return Err(MuxError::Truncated.into());
        }
        Some(payload)
    } else {
        None
    };
    Ok(Some(OwnedFrame { metadata, payload }))
}

pub(super) async fn run_writer<S: AsyncWrite + Unpin>(
    mut writer: WriteHalf<S>,
    mut write_rx: mpsc::Receiver<Vec<u8>>,
    inner: Arc<CarrierInner>,
) {
    let cancel = inner.cancel.clone();
    loop {
        let message = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let drain = async {
                    while let Ok(bytes) = write_rx.try_recv() {
                        if writer.write_all(&bytes).await.is_err() {
                            break;
                        }
                        let _ = writer.flush().await;
                    }
                };
                let _ = tokio::time::timeout(Duration::from_millis(50), drain).await;
                break;
            }
            message = write_rx.recv() => message,
        };
        let Some(bytes) = message else {
            break;
        };
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = async {
                writer.write_all(&bytes).await?;
                writer.flush().await
            } => result,
        };
        if let Err(error) = result {
            inner.fail(CloseReason::Io(error.to_string()));
            break;
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(50), writer.shutdown()).await;
}

pub(super) async fn run_idle(inner: Arc<CarrierInner>, timeout: Duration) {
    let cancel = inner.cancel.clone();
    loop {
        let now = Instant::now();
        let last = inner.last_activity();
        let active = inner.active_sessions();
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
        if inner.active_sessions() == 0 && inner.last_activity().elapsed() >= timeout {
            inner.fail(CloseReason::IdleTimeout);
            break;
        }
    }
}

pub(super) async fn run_client_reader<S: AsyncRead + Unpin>(
    mut read_half: ReadHalf<S>,
    inner: Arc<CarrierInner>,
) {
    let cancel = inner.cancel.clone();
    loop {
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = read_frame_async(&mut read_half, false) => result,
        };
        match result {
            Ok(Some(frame)) => {
                inner.touch_activity();
                if let Err(error) = handle_client_frame(&inner, frame).await {
                    inner.fail(CloseReason::Protocol(error.to_string()));
                    break;
                }
            }
            Ok(None) => {
                inner.fail(CloseReason::PeerEof);
                break;
            }
            Err(ReverseError::Io(error)) => {
                inner.fail(CloseReason::Io(error.to_string()));
                break;
            }
            Err(error) => {
                inner.fail(CloseReason::Protocol(error.to_string()));
                break;
            }
        }
    }
}

async fn handle_client_frame(
    inner: &Arc<CarrierInner>,
    frame: OwnedFrame,
) -> Result<(), ReverseError> {
    let OwnedFrame { metadata, payload } = frame;
    match metadata.status {
        SessionStatus::New => Err(ReverseError::Protocol(
            "unexpected New frame from reverse server".into(),
        )),
        SessionStatus::Keep => {
            let Some(entry) = inner.get_session(metadata.session_id) else {
                return Ok(());
            };
            if metadata.target.is_some()
                && !matches!(entry.kind, SessionKind::Control | SessionKind::Udp)
            {
                return Err(ReverseError::Protocol(
                    "Keep frame with a UDP target on a TCP reverse stream".into(),
                ));
            }
            if let Some(data) = payload
                && !data.is_empty()
            {
                let _ = inner
                    .enqueue_with_target(&entry, data, metadata.target)
                    .await;
            }
            Ok(())
        }
        SessionStatus::End => {
            if let Some(entry) = inner.take_session(metadata.session_id) {
                if metadata.option.contains(FrameOption::ERROR) {
                    entry.set_remote_error(StreamFailure::new(
                        io::ErrorKind::ConnectionReset,
                        "reverse session ended with error",
                    ));
                } else {
                    entry.set_remote_end();
                }
                entry.cancel.cancel();
            }
            Ok(())
        }
        SessionStatus::KeepAlive => Ok(()),
    }
}

pub(super) fn control_destination() -> Destination {
    Destination {
        network: Network::Udp,
        address: Address::Domain(INTERNAL_DOMAIN.to_owned()),
        port: Port::default(),
    }
}

pub(super) fn spawn_client_tasks<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    config: &CarrierConfig,
    parent_cancel: Option<CancellationToken>,
) -> (Arc<CarrierInner>, Vec<JoinHandle<()>>) {
    let normalized = config.normalized();
    let idle_timeout = normalized.idle_timeout;
    let (inner, write_rx) = CarrierInner::new(&normalized, CarrierRole::Client, parent_cancel);
    let (read_half, write_half) = tokio::io::split(stream);
    let mut tasks = Vec::new();
    tasks.push(tokio::spawn(run_writer(
        write_half,
        write_rx,
        Arc::clone(&inner),
    )));
    tasks.push(tokio::spawn(run_client_reader(
        read_half,
        Arc::clone(&inner),
    )));
    if let Some(timeout) = idle_timeout {
        tasks.push(tokio::spawn(run_idle(Arc::clone(&inner), timeout)));
    }
    (inner, tasks)
}

/// One logical reverse mux session as an `AsyncRead + AsyncWrite` stream.
///
/// Reads consume payload frames from the peer; writes emit `Keep` data frames
/// (chunks up to 8192 bytes). Shutdown/drop sends a best-effort `End` frame and
/// removes the session from the carrier.
pub struct ReverseSessionStream {
    id: u16,
    carrier: Arc<CarrierInner>,
    entry: Arc<SessionEntry>,
    rx: mpsc::Receiver<InboundChunk>,
    current: Option<InboundChunk>,
    current_offset: usize,
    pending_write: Option<Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>>,
    pending_shutdown: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    write_closed: bool,
    shutdown_complete: bool,
}

impl ReverseSessionStream {
    pub(super) fn new(
        id: u16,
        carrier: Arc<CarrierInner>,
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
            pending_shutdown: None,
            write_closed: false,
            shutdown_complete: false,
        }
    }

    /// Returns the 16-bit mux.cool session identifier.
    pub const fn session_id(&self) -> u16 {
        self.id
    }

    /// Reports whether the underlying carrier has closed.
    pub fn is_closed(&self) -> bool {
        self.carrier.is_closed()
    }

    pub(super) async fn send_message(&mut self, payload: &[u8]) -> Result<(), ReverseError> {
        if self.write_closed {
            return Err(ReverseError::Closed(
                "reverse session write half is closed".into(),
            ));
        }
        if !matches!(self.entry.remote_state(), RemoteState::Open) {
            return Err(ReverseError::Closed("reverse session was closed".into()));
        }
        if payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return Err(ReverseError::Protocol(
                "invalid reverse message payload length".into(),
            ));
        }
        let frame = encode_keep_frame(self.id, payload)?;
        self.carrier.send_frame_bytes(frame).await
    }
}

impl AsyncRead for ReverseSessionStream {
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
                let remaining = chunk.data.get(this.current_offset..).unwrap_or_default();
                if !remaining.is_empty() {
                    let count = remaining.len().min(buf.remaining());
                    if let Some(part) = remaining.get(..count) {
                        buf.put_slice(part);
                    }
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
                        RemoteState::Open | RemoteState::End => Poll::Ready(Ok(())),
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

impl AsyncWrite for ReverseSessionStream {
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
                "reverse session write half is closed",
            )));
        }
        match this.entry.remote_state() {
            RemoteState::Error(failure) => return Poll::Ready(Err(failure.to_io_error())),
            RemoteState::End => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "reverse session ended by peer",
                )));
            }
            RemoteState::Open => {}
        }
        if this.carrier.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "reverse carrier is closed",
            )));
        }
        if this.pending_write.is_none() {
            let count = buf.len().min(MAX_PAYLOAD);
            let bytes = match encode_keep_frame(this.id, &buf[..count]) {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        error.to_string(),
                    )));
                }
            };
            let tx = this.carrier.write_tx.clone();
            let carrier_cancel = this.carrier.cancel.clone();
            let entry_cancel = this.entry.cancel.clone();
            this.pending_write = Some(Box::pin(async move {
                tokio::select! {
                    biased;
                    _ = carrier_cancel.cancelled() => Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "reverse carrier closed",
                    )),
                    _ = entry_cancel.cancelled() => Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "reverse session closed",
                    )),
                    result = tx.send(bytes) => result
                        .map(|()| count)
                        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "reverse writer closed")),
                }
            }));
        }
        let Some(future) = this.pending_write.as_mut() else {
            return Poll::Ready(Err(io::Error::other("reverse write state missing")));
        };
        match future.as_mut().poll(cx) {
            Poll::Ready(result) => {
                this.pending_write = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.carrier.is_closed() && !this.shutdown_complete {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "reverse carrier is closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_complete {
            return Poll::Ready(Ok(()));
        }
        if this.pending_shutdown.is_none() {
            let id = this.id;
            let tx = this.carrier.write_tx.clone();
            let carrier_cancel = this.carrier.cancel.clone();
            let entry_cancel = this.entry.cancel.clone();
            let already = this.entry.swap_end_queued(true);
            this.pending_shutdown = Some(Box::pin(async move {
                if !already && !carrier_cancel.is_cancelled() {
                    let bytes = encode_end_frame(id, false)
                        .map_err(|error| io::Error::other(error.to_string()))?;
                    tokio::select! {
                        biased;
                        _ = carrier_cancel.cancelled() => return Ok(()),
                        _ = entry_cancel.cancelled() => return Ok(()),
                        result = tx.send(bytes) => {
                            if result.is_err() {
                                return Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "reverse writer closed",
                                ));
                            }
                        }
                    }
                }
                Ok(())
            }));
        }
        let Some(future) = this.pending_shutdown.as_mut() else {
            return Poll::Ready(Err(io::Error::other("reverse shutdown state missing")));
        };
        match future.as_mut().poll(cx) {
            Poll::Ready(result) => {
                this.pending_shutdown = None;
                this.shutdown_complete = true;
                this.write_closed = true;
                let id = this.id;
                let carrier = Arc::clone(&this.carrier);
                let entry = Arc::clone(&this.entry);
                carrier.remove_session(id, &entry);
                entry.close_inbound();
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

struct UdpRecvState {
    rx: mpsc::Receiver<InboundChunk>,
    last_source: Option<Destination>,
}

struct UdpSendState {
    started: bool,
    last_target: Option<Destination>,
}

/// Client-side reverse UDP datagram session (public portal side).
pub struct ReverseUdpSocket {
    id: u16,
    initial_target: Destination,
    endpoints: Option<FrameEndpoints>,
    global_id: Option<[u8; 8]>,
    carrier: Arc<CarrierInner>,
    entry: Arc<SessionEntry>,
    recv: AsyncMutex<UdpRecvState>,
    send: AsyncMutex<UdpSendState>,
    closed: AtomicBool,
}

impl ReverseUdpSocket {
    fn new(
        id: u16,
        initial_target: Destination,
        endpoints: Option<FrameEndpoints>,
        global_id: Option<[u8; 8]>,
        carrier: Arc<CarrierInner>,
        entry: Arc<SessionEntry>,
        rx: mpsc::Receiver<InboundChunk>,
    ) -> Self {
        Self {
            id,
            initial_target,
            endpoints,
            global_id,
            carrier,
            entry,
            recv: AsyncMutex::new(UdpRecvState {
                rx,
                last_source: None,
            }),
            send: AsyncMutex::new(UdpSendState {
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

    /// Reports whether the socket or its carrier closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
            || self.carrier.is_closed()
            || !matches!(self.entry.remote_state(), RemoteState::Open)
    }

    fn check_state(&self) -> Result<(), ReverseError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(ReverseError::Closed("reverse UDP socket is closed".into()));
        }
        if let Some(reason) = self.carrier.close_reason() {
            return Err(ReverseError::Closed(reason.to_string()));
        }
        match self.entry.remote_state() {
            RemoteState::Error(failure) => {
                return Err(ReverseError::Io(failure.to_io_error()));
            }
            RemoteState::End => {
                return Err(ReverseError::Closed(
                    "reverse UDP socket ended by peer".into(),
                ));
            }
            RemoteState::Open => {}
        }
        Ok(())
    }

    /// Sends one datagram to `target`. The first call emits the `New` frame;
    /// later calls emit `Keep` frames with target metadata when it changes.
    pub async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), ReverseError> {
        self.check_state()?;
        if target.network != Network::Udp {
            return Err(ReverseError::Protocol(
                "reverse UDP destination is not UDP".into(),
            ));
        }
        if payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return Err(ReverseError::Protocol(
                "invalid reverse UDP payload length".into(),
            ));
        }
        let mut state = self.send.lock().await;
        self.check_state()?;
        let bytes = if !state.started {
            encode_udp_new_frame(
                self.id,
                &self.initial_target,
                self.endpoints.clone(),
                self.global_id,
                payload,
            )?
        } else if state.last_target.as_ref() == Some(target) {
            encode_keep_udp_frame(self.id, None, payload)?
        } else {
            encode_keep_udp_frame(self.id, Some(target), payload)?
        };
        self.carrier.send_frame_bytes(bytes).await?;
        state.started = true;
        state.last_target = Some(target.clone());
        Ok(())
    }

    /// Receives one datagram and its source destination.
    pub async fn recv_packet(&self) -> Result<Option<(Destination, Vec<u8>)>, ReverseError> {
        let mut state = self.recv.lock().await;
        loop {
            if let RemoteState::Error(failure) = self.entry.remote_state() {
                return Err(ReverseError::Io(failure.to_io_error()));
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
                        RemoteState::Error(failure) => Err(ReverseError::Io(failure.to_io_error())),
                        RemoteState::Open | RemoteState::End => Ok(None),
                    };
                }
            }
        }
    }

    /// Sends a graceful `End` once and removes the logical session.
    pub async fn shutdown(&self) -> Result<(), ReverseError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let result = if self.carrier.is_closed() {
            Err(ReverseError::Closed("reverse carrier is closed".into()))
        } else {
            self.carrier.send_end_frame(self.id, false).await
        };
        self.carrier.remove_session(self.id, &self.entry);
        self.entry.cancel.cancel();
        result
    }
}

impl Drop for ReverseUdpSocket {
    fn drop(&mut self) {
        let already = self.entry.swap_end_queued(true);
        if !already
            && !self.carrier.is_closed()
            && let Ok(bytes) = encode_end_frame(self.id, false)
            && let Err(bytes) = self.carrier.try_send_frame(bytes)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let tx = self.carrier.write_tx.clone();
            let cancel = self.carrier.cancel.clone();
            handle.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_millis(200), async {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => {}
                        _ = tx.send(bytes) => {}
                    }
                })
                .await;
            });
        }
        self.carrier.remove_session(self.id, &self.entry);
        self.entry.close_inbound();
        self.entry.cancel.cancel();
    }
}

impl Drop for ReverseSessionStream {
    fn drop(&mut self) {
        let already = self.entry.swap_end_queued(true);
        if !already
            && !self.carrier.is_closed()
            && let Ok(bytes) = encode_end_frame(self.id, false)
            && let Err(bytes) = self.carrier.try_send_frame(bytes)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let tx = self.carrier.write_tx.clone();
            let cancel = self.carrier.cancel.clone();
            handle.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_millis(200), async {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {}
                        _ = tx.send(bytes) => {}
                    }
                })
                .await;
            });
        }
        self.carrier.remove_session(self.id, &self.entry);
        self.entry.close_inbound();
        self.entry.cancel.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_target() -> Destination {
        Destination::new(
            Network::Tcp,
            Address::Domain("example.test".into()),
            Port::new(443),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn read_frame_rejects_truncated_and_oversized_inputs() {
        // Clean EOF between frames is None.
        let mut empty: &[u8] = &[];
        assert!(read_frame_async(&mut empty, false).await.unwrap().is_none());

        // Truncated metadata length.
        let mut one = &[0u8][..];
        assert!(matches!(
            read_frame_async(&mut one, false).await,
            Err(ReverseError::Io(_)) | Err(ReverseError::Mux(MuxError::Truncated))
        ));

        // Metadata length over the 512-byte limit without allocating.
        let mut oversized = &[0x02, 0x01][..];
        assert!(matches!(
            read_frame_async(&mut oversized, false).await,
            Err(ReverseError::Mux(MuxError::MetadataTooLarge(513)))
        ));

        // Truncated metadata body.
        let mut truncated_body = &[0x00, 0x04, 0x00, 0x01, 0x01][..];
        assert!(matches!(
            read_frame_async(&mut truncated_body, false).await,
            Err(ReverseError::Mux(MuxError::Truncated))
        ));

        // Unknown status byte.
        let mut bad_status = &[0x00, 0x04, 0x00, 0x01, 0x09, 0x00][..];
        assert!(matches!(
            read_frame_async(&mut bad_status, false).await,
            Err(ReverseError::Mux(MuxError::UnsupportedStatus(0x09)))
        ));
    }

    #[tokio::test]
    async fn client_reader_fails_carrier_on_protocol_error() {
        let (inner, _write_rx) = CarrierInner::new(
            &CarrierConfig {
                idle_timeout: None,
                write_queue_capacity: 2,
                stream_queue_capacity: 2,
                global_queue_bytes: MAX_PAYLOAD,
                max_sessions: 4,
            },
            CarrierRole::Client,
            None,
        );
        // Unknown Keep frames are ignored like Go.
        let unknown = OwnedFrame {
            metadata: FrameMetadata {
                session_id: 99,
                status: SessionStatus::Keep,
                option: FrameOption::DATA,
                target: None,
                global_id: None,
                endpoints: None,
            },
            payload: Some(vec![1]),
        };
        assert!(handle_client_frame(&inner, unknown).await.is_ok());

        let stream = inner
            .open_session(tcp_target(), None, None, SessionKind::Stream)
            .await
            .unwrap();
        let frame = OwnedFrame {
            metadata: FrameMetadata {
                session_id: stream.session_id(),
                status: SessionStatus::Keep,
                option: FrameOption::DATA,
                target: Some(tcp_target()),
                global_id: None,
                endpoints: None,
            },
            payload: Some(vec![1]),
        };
        assert!(handle_client_frame(&inner, frame).await.is_err());
    }
}
