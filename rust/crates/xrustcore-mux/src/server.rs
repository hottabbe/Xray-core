//! Server-side mux.cool carrier: frame dispatch, target connector and
//! bidirectional stream forwarding.

use std::{io, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};
use xrustcore_net::{Destination, Network};

use crate::frame::{FrameOption, MAX_FRAME_PAYLOAD_SIZE, SessionStatus};
use crate::session::{
    Carrier, InboundChunk, MuxCloseReason, MuxConnector, MuxOptions, MuxSessionError, OwnedFrame,
    RemoteState, SessionEntry, StreamFailure, encode_data_frame, encode_end_frame, enqueue_data,
    idle_task, keepalive_task, read_frame, send_end_best_effort, send_end_once, writer_task,
};

/// Server-side mux.cool handler.
///
/// Holds the target [`MuxConnector`] and [`MuxOptions`]; call [`Self::serve`]
/// for each accepted underlying stream.
pub struct MuxServer<C: MuxConnector + ?Sized + 'static> {
    connector: Arc<C>,
    options: MuxOptions,
}

impl<C: MuxConnector + ?Sized + 'static> MuxServer<C> {
    /// Creates a server handler using the supplied connector and options.
    pub fn new(connector: Arc<C>, options: MuxOptions) -> Self {
        Self { connector, options }
    }

    /// Serves one mux.cool carrier until clean EOF, idle timeout, cancellation
    /// or a protocol/I/O error.
    pub async fn serve<S>(&self, stream: S) -> Result<(), MuxSessionError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        serve_mux(stream, Arc::clone(&self.connector), self.options.clone()).await
    }
}

/// Serves one mux.cool carrier with the supplied connector and options.
///
/// Frames are read sequentially and dispatched to per-stream tasks; all writes
/// go through one bounded writer queue. Returns `Ok(())` on clean peer EOF,
/// idle timeout or external cancellation, and an error on malformed frames,
/// carrier I/O failures or protocol violations.
pub async fn serve_mux<S, C>(
    stream: S,
    connector: Arc<C>,
    options: MuxOptions,
) -> Result<(), MuxSessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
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
                if let Err(error) = dispatch_server_frame(&carrier, &connector, frame).await {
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
            if target.network != Network::Tcp {
                // UDP/XUDP routing is deferred in this layer: reject the
                // logical session explicitly without closing the carrier.
                let bytes = encode_end_frame(metadata.session_id, true)?;
                let _ = carrier.send_frame_bytes(bytes).await;
                return Ok(());
            }
            // Go aborts a previous session using the same wire ID before
            // admitting the replacement; take_session does that.
            let _ = carrier.take_session(metadata.session_id);
            let (entry, rx) = match carrier.insert_server_session(metadata.session_id) {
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
                return Ok(());
            };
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
    let connect = connector.connect(target);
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
    let upstream = async {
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
