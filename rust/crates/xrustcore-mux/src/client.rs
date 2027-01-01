//! Client-side mux.cool carrier: session allocation, frame demultiplexing and
//! [`MuxStream`] lifecycle.

use std::{
    marker::PhantomData,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, mpsc},
    task::JoinHandle,
};
use xrustcore_net::{Destination, Network};

use crate::session::{
    Carrier, MuxCloseReason, MuxOptions, MuxSessionError, MuxStream, OutboundMessage, StreamLimit,
    encode_end_frame, encode_new_frame, idle_task, keepalive_task, lock, run_client_reader,
    send_end_once, writer_task,
};
use crate::udp::{MuxUdpSocket, validate_udp_target};

const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

/// A client mux.cool carrier wrapping one byte stream.
///
/// The stream is split into a background frame reader and a bounded writer
/// task. `open_stream` allocates a session ID, sends a `New` frame and returns
/// a [`MuxStream`]. Dropping/closing the client cancels all background tasks
/// and wakes every logical stream with an error.
pub struct MuxClient<S> {
    carrier: Arc<Carrier>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    _stream: PhantomData<fn() -> S>,
}

impl<S> MuxClient<S> {
    /// Returns the reason the carrier closed, if it has closed.
    pub fn close_reason(&self) -> Option<MuxCloseReason> {
        self.carrier.close_reason()
    }

    /// Returns true once the carrier is closed or closing.
    pub fn is_closed(&self) -> bool {
        self.carrier.is_closed()
    }

    /// Returns the number of currently registered logical streams.
    pub fn active_streams(&self) -> usize {
        self.carrier.active_streams()
    }

    /// Returns the current maximum concurrent logical streams for this carrier.
    pub fn max_streams(&self) -> usize {
        self.carrier.stream_limit().get()
    }

    /// Lowers this carrier's concurrent-stream cap. Existing streams continue;
    /// future admissions fail with `StreamLimit` until streams close.
    pub fn lower_max_streams(&self, limit: usize) -> usize {
        self.carrier.stream_limit().lower(limit)
    }

    /// Returns a shared handle that can lower the stream cap.
    pub fn stream_limit(&self) -> StreamLimit {
        self.carrier.stream_limit().clone()
    }

    /// Wake one pool waiter when a TCP or UDP session releases a slot.
    /// A notification is only a hint; recheck `active_streams` before opening.
    pub fn set_stream_release_notify(&self, notify: Arc<Notify>) {
        self.carrier.set_stream_release_notify(notify);
    }

    /// Opens a new logical TCP stream to `target`.
    ///
    /// The returned stream sends `New` immediately and later `Keep` + `Data`
    /// frames. Only TCP targets are supported by this layer; UDP/XUDP targets
    /// are rejected before any frame is written. An error means `New` was
    /// not enqueued; there is no suspension point after a successful enqueue.
    pub async fn open_stream(&self, target: Destination) -> Result<MuxStream, MuxSessionError> {
        if target.network != Network::Tcp {
            return Err(MuxSessionError::UnsupportedNetwork(target.network));
        }
        let (id, entry, rx) = self.carrier.insert_stream()?;
        let bytes = match encode_new_frame(id, &target) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.carrier.remove_session(id, &entry);
                return Err(error);
            }
        };
        // Own the registration before waiting for write-queue capacity:
        // callers may cancel admission while the carrier is backpressured.
        let stream = MuxStream::new(id, Arc::clone(&self.carrier), entry, rx);
        self.carrier.send_frame_bytes(bytes).await?;
        Ok(stream)
    }

    /// Opens a UDP/XUDP datagram session with a zero GlobalID.
    ///
    /// The session ID is allocated immediately; the first `New` frame is sent
    /// lazily by the first [`MuxUdpSocket::send_to`]. UDP policies from
    /// [`MuxOptions`] (`hray_no_udp_mux`, `xudp_proxy_udp_443`) are enforced
    /// before any session ID is allocated or bytes are written.
    pub async fn open_udp_session(
        &self,
        target: Destination,
    ) -> Result<MuxUdpSocket, MuxSessionError> {
        self.open_udp_session_with_global_id(target, [0; 8]).await
    }

    /// Opens a UDP/XUDP datagram session with an explicit GlobalID.
    ///
    /// A non-zero `global_id` selects Go's sticky XUDP association on the
    /// server (`XUDPManager`): subsequent sessions carrying the same GlobalID
    /// reuse the UDP socket/flow until it expires after being detached.
    pub async fn open_udp_session_with_global_id(
        &self,
        target: Destination,
        global_id: [u8; 8],
    ) -> Result<MuxUdpSocket, MuxSessionError> {
        validate_udp_target(&self.carrier.limits, &target)?;
        let (id, entry, rx) = self.carrier.insert_udp_stream()?;
        Ok(MuxUdpSocket::new(
            id,
            global_id,
            Arc::clone(&self.carrier),
            entry,
            rx,
            target,
        ))
    }

    /// Opens Go's `singleXUDP` datagram session with mux session ID zero.
    ///
    /// Go's VMess/VLESS standalone UDP path (`Port != 53 && Port != 443`)
    /// writes raw XUDP frames with session ID zero on a dedicated carrier.
    /// Ordinary mux sessions allocate IDs starting at one.
    pub async fn open_single_udp_session(
        &self,
        target: Destination,
    ) -> Result<MuxUdpSocket, MuxSessionError> {
        self.open_single_udp_session_with_global_id(target, [0; 8])
            .await
    }

    /// Opens Go's `singleXUDP` session (ID zero) with an explicit GlobalID.
    pub async fn open_single_udp_session_with_global_id(
        &self,
        target: Destination,
        global_id: [u8; 8],
    ) -> Result<MuxUdpSocket, MuxSessionError> {
        validate_udp_target(&self.carrier.limits, &target)?;
        let (id, entry, rx) = self.carrier.insert_fixed_udp_stream(0)?;
        Ok(MuxUdpSocket::new(
            id,
            global_id,
            Arc::clone(&self.carrier),
            entry,
            rx,
            target,
        ))
    }

    /// Immediately closes the carrier, all streams and background tasks.
    ///
    /// `End` frames are queued on a best-effort basis before cancellation.
    /// Use [`Self::shutdown`] for a flush-aware graceful close.
    pub fn close(&self) {
        if !self.carrier.is_closed() {
            self.carrier.begin_shutdown();
            for (id, entry) in self.carrier.session_snapshot() {
                if entry.swap_end_queued(true) {
                    continue;
                }
                if let Ok(bytes) = encode_end_frame(id, false) {
                    let _ = self.carrier.try_send_frame(bytes);
                }
            }
            self.carrier.fail(MuxCloseReason::LocalShutdown);
        }
    }

    /// Gracefully closes the carrier.
    ///
    /// New streams are rejected, every active stream gets an `End` frame, and
    /// the write queue is flushed (bounded by a short timeout) before all
    /// streams are failed and background tasks are aborted and awaited.
    pub async fn shutdown(&self) {
        if !self.carrier.is_closed() {
            self.carrier.begin_shutdown();
            for (id, entry) in self.carrier.session_snapshot() {
                let _ = send_end_once(&self.carrier, id, &entry, false).await;
            }
            let _ = tokio::time::timeout(SHUTDOWN_FLUSH_TIMEOUT, self.carrier.flush()).await;
            self.carrier.fail(MuxCloseReason::LocalShutdown);
        }
        let tasks = std::mem::take(&mut *lock(&self.tasks));
        for handle in &tasks {
            handle.abort();
        }
        for handle in tasks {
            let _ = handle.await;
        }
    }
}

impl<S> MuxClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Wraps one connected stream (for example a TCP or TLS stream).
    ///
    /// Must be called inside a Tokio runtime.
    pub fn new(stream: S, options: MuxOptions) -> Self {
        let (carrier, write_rx) = Carrier::new(&options);
        Self::from_carrier(stream, carrier, write_rx)
    }

    /// Wraps a stream with an externally shared stream-limit handle. Used by
    /// capability negotiation so a response can lower the limit before the
    /// first mux frame is consumed.
    pub fn new_with_limit(stream: S, options: MuxOptions, limit: StreamLimit) -> Self {
        let (carrier, write_rx) = Carrier::new_with_limit(&options, limit);
        Self::from_carrier(stream, carrier, write_rx)
    }

    fn from_carrier(
        stream: S,
        carrier: Arc<Carrier>,
        write_rx: mpsc::Receiver<OutboundMessage>,
    ) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        let mut tasks = Vec::new();
        tasks.push(tokio::spawn(writer_task(
            write_half,
            write_rx,
            Arc::clone(&carrier),
        )));
        tasks.push(tokio::spawn(run_client_reader(
            read_half,
            Arc::clone(&carrier),
        )));
        if let Some(timeout) = carrier.limits.idle_timeout {
            tasks.push(tokio::spawn(idle_task(Arc::clone(&carrier), timeout)));
        }
        if let Some(interval) = carrier.limits.keepalive_interval {
            tasks.push(tokio::spawn(keepalive_task(Arc::clone(&carrier), interval)));
        }
        Self {
            carrier,
            tasks: Mutex::new(tasks),
            _stream: PhantomData,
        }
    }
}

impl<S> Drop for MuxClient<S> {
    fn drop(&mut self) {
        self.close();
    }
}
