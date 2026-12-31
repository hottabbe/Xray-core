//! Server-side mux.cool carrier: frame dispatch, target connector and
//! bidirectional stream forwarding.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::mpsc,
};
use xrustcore_net::{Destination, Network};

use crate::frame::{FrameOption, MAX_FRAME_PAYLOAD_SIZE, SessionStatus};
use crate::session::{
    Carrier, InboundChunk, MuxCloseReason, MuxConnector, MuxOptions, MuxSessionError, OwnedFrame,
    RemoteState, SessionEntry, SessionKind, StreamFailure, encode_data_frame, encode_end_frame,
    enqueue_data, enqueue_datagram, idle_task, keepalive_task, read_frame, send_end_best_effort,
    send_end_once, writer_task,
};
use crate::udp::{UdpConnector, XudpManager, new_udp_manager, start_udp_server_session};

/// Server-side mux.cool handler.
///
/// Holds the target [`MuxConnector`], optional [`UdpConnector`] for
/// UDP/XUDP sessions, and [`MuxOptions`]; call [`Self::serve`] for each
/// accepted underlying stream. XUDP GlobalID associations are shared across
/// carriers served by the same `MuxServer` instance until they expire.
pub struct MuxServer<C: MuxConnector + ?Sized + 'static> {
    connector: Arc<C>,
    udp_connector: Option<Arc<dyn UdpConnector>>,
    xudp: Arc<XudpManager>,
    options: MuxOptions,
}

impl<C: MuxConnector + ?Sized + 'static> MuxServer<C> {
    /// Creates a server handler using the supplied TCP connector and options.
    ///
    /// UDP/XUDP `New` frames are rejected with `End(Error)` until a
    /// [`UdpConnector`] is supplied via [`Self::with_udp_connector`] or
    /// [`Self::new_with_udp`].
    pub fn new(connector: Arc<C>, options: MuxOptions) -> Self {
        let xudp = new_udp_manager(&options);
        Self {
            connector,
            udp_connector: None,
            xudp,
            options,
        }
    }

    /// Creates a server handler with both TCP and UDP connectors.
    pub fn new_with_udp(
        connector: Arc<C>,
        udp_connector: Arc<dyn UdpConnector>,
        options: MuxOptions,
    ) -> Self {
        let xudp = new_udp_manager(&options);
        Self {
            connector,
            udp_connector: Some(udp_connector),
            xudp,
            options,
        }
    }

    /// Creates a server handler with both connectors and a shared XUDP table.
    ///
    /// Multiple `MuxServer` instances or protocol handlers can clone one
    /// [`XudpManager`] to reproduce Go's package-level `XUDPManager` table
    /// across VLESS, VMess and physical carriers.
    pub fn new_with_udp_and_manager(
        connector: Arc<C>,
        udp_connector: Arc<dyn UdpConnector>,
        options: MuxOptions,
        xudp: Arc<XudpManager>,
    ) -> Self {
        Self {
            connector,
            udp_connector: Some(udp_connector),
            xudp,
            options,
        }
    }

    /// Installs or replaces the UDP/XUDP connector.
    pub fn with_udp_connector(mut self, udp_connector: Arc<dyn UdpConnector>) -> Self {
        self.udp_connector = Some(udp_connector);
        self
    }

    /// Replaces the per-handler XUDP table with a shared manager.
    pub fn with_xudp_manager(mut self, xudp: Arc<XudpManager>) -> Self {
        self.xudp = xudp;
        self
    }

    /// Serves one mux.cool carrier until clean EOF, idle timeout, cancellation
    /// or a protocol/I/O error.
    pub async fn serve<S>(&self, stream: S) -> Result<(), MuxSessionError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        serve_mux_inner(
            stream,
            Arc::clone(&self.connector),
            self.udp_connector.clone(),
            self.options.clone(),
            Arc::clone(&self.xudp),
        )
        .await
    }
}

/// Serves one mux.cool carrier with the supplied connector and options.
///
/// Frames are read sequentially and dispatched to per-stream tasks; all writes
/// go through one bounded writer queue. Returns `Ok(())` on clean peer EOF,
/// idle timeout or external cancellation, and an error on malformed frames,
/// carrier I/O failures or protocol violations.
///
/// This helper has no UDP connector: UDP/XUDP `New` frames are rejected with
/// `End(Error)` per session while TCP streams continue. Use
/// [`serve_mux_with_udp`] for UDP support.
pub async fn serve_mux<S, C>(
    stream: S,
    connector: Arc<C>,
    options: MuxOptions,
) -> Result<(), MuxSessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: MuxConnector + ?Sized + 'static,
{
    let xudp = new_udp_manager(&options);
    serve_mux_inner(stream, connector, None, options, xudp).await
}

/// Serves one mux.cool carrier with TCP and UDP/XUDP connectors.
///
/// XUDP GlobalID associations are scoped to this carrier and dropped when the
/// future completes; use [`MuxServer`] to share them across carriers.
pub async fn serve_mux_with_udp<S, C>(
    stream: S,
    connector: Arc<C>,
    udp_connector: Arc<dyn UdpConnector>,
    options: MuxOptions,
) -> Result<(), MuxSessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: MuxConnector + ?Sized + 'static,
{
    let xudp = new_udp_manager(&options);
    serve_mux_inner(stream, connector, Some(udp_connector), options, xudp).await
}

async fn serve_mux_inner<S, C>(
    stream: S,
    connector: Arc<C>,
    udp_connector: Option<Arc<dyn UdpConnector>>,
    options: MuxOptions,
    xudp: Arc<XudpManager>,
) -> Result<(), MuxSessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: MuxConnector + ?Sized + 'static,
{
    let (carrier, write_rx) = Carrier::new(&options);
    let (mut read_half, write_half) = tokio::io::split(stream);
    let mut guard = ServeGuard {
        carrier: Arc::clone(&carrier),
        background: Vec::new(),
    };
    guard.background.push(tokio::spawn(writer_task(
        write_half,
        write_rx,
        Arc::clone(&carrier),
    )));
    if let Some(timeout) = carrier.limits.idle_timeout {
        guard
            .background
            .push(tokio::spawn(idle_task(Arc::clone(&carrier), timeout)));
    }
    if let Some(interval) = carrier.limits.keepalive_interval {
        guard
            .background
            .push(tokio::spawn(keepalive_task(Arc::clone(&carrier), interval)));
    }

    let cancel = carrier.cancel_token();
    let mut outcome: Result<(), MuxSessionError> = Ok(());
    loop {
        if carrier.is_closed() {
            break;
        }
        let read = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            read = read_frame(&mut read_half) => read,
        };
        match read {
            Ok(Some(frame)) => {
                carrier.touch_activity();
                if let Err(error) =
                    dispatch_server_frame(&carrier, &connector, &udp_connector, &xudp, frame).await
                {
                    let reason = match &error {
                        MuxSessionError::Codec(codec) => {
                            MuxCloseReason::Protocol(codec.to_string())
                        }
                        MuxSessionError::Protocol(message) => {
                            MuxCloseReason::Protocol(message.clone())
                        }
                        MuxSessionError::Io(io_error) => MuxCloseReason::Io(io_error.to_string()),
                        other => MuxCloseReason::Protocol(other.to_string()),
                    };
                    carrier.fail(reason);
                    outcome = Err(error);
                    break;
                }
            }
            Ok(None) => {
                carrier.fail(MuxCloseReason::PeerEof);
                break;
            }
            Err(MuxSessionError::Io(error)) => {
                let message = error.to_string();
                carrier.fail(MuxCloseReason::Io(message.clone()));
                outcome = Err(MuxSessionError::Io(io::Error::new(error.kind(), message)));
                break;
            }
            Err(error) => {
                let reason = match &error {
                    MuxSessionError::Codec(codec) => MuxCloseReason::Protocol(codec.to_string()),
                    MuxSessionError::Protocol(message) => MuxCloseReason::Protocol(message.clone()),
                    other => MuxCloseReason::Protocol(other.to_string()),
                };
                carrier.fail(reason);
                outcome = Err(error);
                break;
            }
        }
    }

    if !carrier.is_closed() {
        carrier.fail(MuxCloseReason::Cancelled);
    }
    if outcome.is_ok() {
        match carrier.close_reason() {
            Some(MuxCloseReason::Io(message)) => {
                outcome = Err(MuxSessionError::Io(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    message,
                )));
            }
            Some(MuxCloseReason::Protocol(message)) => {
                outcome = Err(MuxSessionError::Protocol(message));
            }
            _ => {}
        }
    }
    for handle in &guard.background {
        handle.abort();
    }
    let handles = std::mem::take(&mut guard.background);
    for handle in handles {
        let _ = handle.await;
    }
    outcome
}

struct ServeGuard {
    carrier: Arc<Carrier>,
    background: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for ServeGuard {
    fn drop(&mut self) {
        if !self.carrier.is_closed() {
            self.carrier.fail(MuxCloseReason::Cancelled);
        }
        for handle in &self.background {
            handle.abort();
        }
    }
}

async fn dispatch_server_frame<C>(
    carrier: &Arc<Carrier>,
    connector: &Arc<C>,
    udp_connector: &Option<Arc<dyn UdpConnector>>,
    xudp: &Arc<XudpManager>,
    frame: OwnedFrame,
) -> Result<(), MuxSessionError>
where
    C: MuxConnector + ?Sized + 'static,
{
    let OwnedFrame { metadata, payload } = frame;
    match metadata.status {
        SessionStatus::New => {
            let Some(target) = metadata.target else {
                return Err(MuxSessionError::Protocol(
                    "New frame is missing its target".into(),
                ));
            };
            if target.network == Network::Udp {
                return start_udp_server_session(
                    carrier,
                    udp_connector.as_ref(),
                    xudp,
                    metadata.session_id,
                    &target,
                    metadata.global_id,
                    payload,
                )
                .await;
            }
            if target.network != Network::Tcp {
                return Err(MuxSessionError::UnsupportedNetwork(target.network));
            }
            // Go aborts a previous session using the same wire ID before
            // admitting the replacement; take_session does that.
            let _ = carrier.take_session(metadata.session_id);
            let (entry, rx) =
                match carrier.insert_server_session(metadata.session_id, SessionKind::Tcp) {
                    Ok(value) => value,
                    Err(MuxSessionError::StreamLimit(_)) => {
                        let bytes = encode_end_frame(metadata.session_id, true)?;
                        let _ = carrier.send_frame_bytes(bytes).await;
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
            let task_carrier = Arc::clone(carrier);
            let task_connector = Arc::clone(connector);
            let task_entry = Arc::clone(&entry);
            let task_target = target.clone();
            let handle = tokio::spawn(async move {
                run_server_session(task_carrier, task_connector, task_entry, task_target, rx).await;
            });
            entry.set_task(handle);
            if let Some(data) = payload
                && !data.is_empty()
            {
                let _ = enqueue_data(carrier, &entry, data).await;
            }
            Ok(())
        }
        SessionStatus::Keep => {
            let Some(entry) = carrier.get_session(metadata.session_id) else {
                // Go `carrier.readFrame`: a `Keep` with data for an unknown
                // session queues one bounded graceful `End` response so the
                // peer learns that the logical session is gone.
                if metadata.option.has_data() {
                    carrier.unknown_end(metadata.session_id).await;
                }
                return Ok(());
            };
            if entry.is_udp() {
                if let Some(data) = payload
                    && !data.is_empty()
                {
                    let _ = enqueue_datagram(carrier, &entry, data, metadata.target).await;
                }
                return Ok(());
            }
            if metadata.target.is_some() {
                return Err(MuxSessionError::Protocol(
                    "Keep frame with a UDP target on a TCP mux stream".into(),
                ));
            }
            if let Some(data) = payload
                && !data.is_empty()
            {
                let _ = enqueue_data(carrier, &entry, data).await;
            }
            Ok(())
        }
        SessionStatus::End => {
            let Some(entry) = carrier.get_session(metadata.session_id) else {
                return Ok(());
            };
            if entry.is_udp() {
                if metadata.option.contains(FrameOption::ERROR) {
                    entry.set_remote_error(StreamFailure::new(
                        io::ErrorKind::ConnectionReset,
                        "peer ended mux UDP session with error",
                    ));
                } else {
                    entry.set_remote_end();
                }
                carrier.remove_session(metadata.session_id, &entry);
                entry.cancel.cancel();
                return Ok(());
            }
            if metadata.option.contains(FrameOption::ERROR) {
                entry.set_remote_error(StreamFailure::new(
                    io::ErrorKind::ConnectionReset,
                    "peer ended mux stream with error",
                ));
                carrier.remove_session(metadata.session_id, &entry);
                entry.abort_task();
            } else {
                entry.set_remote_end();
            }
            Ok(())
        }
        SessionStatus::KeepAlive => Ok(()),
    }
}

async fn run_server_session<C>(
    carrier: Arc<Carrier>,
    connector: Arc<C>,
    entry: Arc<SessionEntry>,
    target: Destination,
    mut rx: mpsc::Receiver<InboundChunk>,
) where
    C: MuxConnector + ?Sized + 'static,
{
    let id = entry.id;
    let mut prefix = Vec::new();
    let mut uplink = SniffUplink {
        rx: &mut rx,
        partial: None,
    };
    let connect = connector.connect_with_payload(target, &mut uplink, &mut prefix);
    let session_cancel = entry.cancel.clone();
    let carrier_cancel = carrier.cancel_token();
    let connect_result = if let Some(timeout) = carrier.limits.connect_timeout {
        tokio::select! {
            biased;
            _ = session_cancel.cancelled() => {
                carrier.remove_session(id, &entry);
                return;
            }
            _ = carrier_cancel.cancelled() => {
                carrier.remove_session(id, &entry);
                return;
            }
            result = tokio::time::timeout(timeout, connect) => match result {
                Ok(result) => result,
                Err(_) => Err(MuxSessionError::Connect(format!(
                    "target connect timed out after {timeout:?}"
                ))),
            },
        }
    } else {
        tokio::select! {
            biased;
            _ = session_cancel.cancelled() => {
                carrier.remove_session(id, &entry);
                return;
            }
            _ = carrier_cancel.cancelled() => {
                carrier.remove_session(id, &entry);
                return;
            }
            result = connect => result,
        }
    };
    let stream = match connect_result {
        Ok(stream) => stream,
        Err(_) => {
            send_end_best_effort(&carrier, &entry, true).await;
            carrier.remove_session(id, &entry);
            entry.cancel.cancel();
            return;
        }
    };

    let (mut target_read, mut target_write) = tokio::io::split(stream);
    let partial = uplink.partial;
    let upstream = async {
        if !prefix.is_empty() {
            target_write
                .write_all(&prefix)
                .await
                .map_err(|error| error.to_string())?;
            if let Some((chunk, read)) = partial {
                target_write
                    .write_all(&chunk.data[read..])
                    .await
                    .map_err(|error| error.to_string())?;
            }
            target_write
                .flush()
                .await
                .map_err(|error| error.to_string())?;
        }
        loop {
            match rx.recv().await {
                Some(chunk) => {
                    if let Err(error) = target_write.write_all(&chunk.data).await {
                        return Err(format!("target write failed: {error}"));
                    }
                    if let Err(error) = target_write.flush().await {
                        return Err(format!("target flush failed: {error}"));
                    }
                }
                None => {
                    return match entry.remote_state() {
                        RemoteState::End => match target_write.shutdown().await {
                            Ok(()) => Ok(()),
                            Err(error) => Err(format!("target shutdown failed: {error}")),
                        },
                        RemoteState::Error(failure) => Err(failure.message),
                        RemoteState::Open => Err("mux stream input closed".into()),
                    };
                }
            }
        }
    };
    let downstream = async {
        let mut buffer = vec![0u8; MAX_FRAME_PAYLOAD_SIZE];
        loop {
            let read = match target_read.read(&mut buffer).await {
                Ok(0) => {
                    send_end_once(&carrier, id, &entry, false)
                        .await
                        .map_err(|error| error.to_string())?;
                    return Ok(());
                }
                Ok(read) => read,
                Err(error) => return Err(format!("target read failed: {error}")),
            };
            let bytes =
                encode_data_frame(id, &buffer[..read]).map_err(|error| error.to_string())?;
            carrier
                .send_frame_bytes(bytes)
                .await
                .map_err(|error| error.to_string())?;
        }
    };
    tokio::pin!(upstream);
    tokio::pin!(downstream);
    let mut upstream_done = false;
    let mut downstream_done = false;
    let mut failure: Option<String> = None;
    loop {
        tokio::select! {
            biased;
            _ = session_cancel.cancelled() => break,
            _ = carrier_cancel.cancelled() => break,
            result = &mut upstream, if !upstream_done => {
                upstream_done = true;
                if let Err(message) = result {
                    failure = Some(message);
                    break;
                }
            }
            result = &mut downstream, if !downstream_done => {
                downstream_done = true;
                if let Err(message) = result {
                    failure = Some(message);
                    break;
                }
            }
        }
        if upstream_done && downstream_done {
            break;
        }
    }
    if let Some(message) = failure {
        if !carrier.is_closed() {
            let _ = send_end_once(&carrier, id, &entry, true).await;
        }
        entry.set_remote_error(StreamFailure::new(io::ErrorKind::ConnectionReset, message));
    }
    carrier.remove_session(id, &entry);
    entry.cancel.cancel();
}

// Borrow the stream's queue only during dial. A read may end inside a frame;
// retain that chunk (and its queue permit) for the normal relay.
struct SniffUplink<'a> {
    rx: &'a mut mpsc::Receiver<InboundChunk>,
    partial: Option<(InboundChunk, usize)>,
}

impl AsyncRead for SniffUplink<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let (chunk, offset) = match self.partial.take() {
            Some(partial) => partial,
            None => loop {
                match ready!(self.rx.poll_recv(cx)) {
                    Some(chunk) if !chunk.data.is_empty() => break (chunk, 0),
                    Some(_) => {}
                    None => return Poll::Ready(Ok(())),
                }
            },
        };
        let end = offset + (chunk.data.len() - offset).min(buf.remaining());
        buf.put_slice(&chunk.data[offset..end]);
        if end < chunk.data.len() {
            self.partial = Some((chunk, end));
        }
        Poll::Ready(Ok(()))
    }
}
