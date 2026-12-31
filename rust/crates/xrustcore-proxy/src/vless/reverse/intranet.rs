//! Intranet reverse worker: keeps outgoing VLESS `Rvs` carriers to a public
//! endpoint and dispatches sessions opened by the public side to local targets.

use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy, split},
    sync::{Mutex as AsyncMutex, mpsc},
    task::{JoinHandle, JoinSet},
};
use xrustcore_mux::{
    CancellationToken, FrameEndpoints, FrameOption, MuxSessionError, SessionStatus,
    UdpConnector as MuxUdpConnector, UdpSession as MuxUdpSession, XudpEndpoint, XudpManager,
    new_xudp_binding_id,
};
use xrustcore_net::{Address, Destination, Network};
use xrustcore_proto::xray::app::proxyman::SniffingConfig;
use xrustcore_proto::xray::proxy::vless::Reverse;

use super::super::{
    RequestCommand, VlessClientConfig, VlessStream,
    client::{read_response_header, request_wire, wrap_carrier_flow, write_request},
    vision::Flow,
};
use super::{
    INTERNAL_DOMAIN, ReverseError,
    control::{control_is_active, decode_control},
    mux::{
        CarrierConfig, CarrierInner, CarrierRole, CloseReason, InboundChunk, MAX_PAYLOAD,
        OwnedFrame, ReverseSessionStream, SessionEntry, SessionKind, StreamFailure,
        encode_end_frame, encode_keep_udp_frame, read_frame_async, run_idle, run_writer,
    },
};
use crate::{BoxStream, Connector, ProxyError};

const DEFAULT_WORKER_INTERVAL: Duration = Duration::from_secs(2);
/// Go `StartIntranet` opens another worker once the average active connection
/// count per worker exceeds 16.
const DEFAULT_MAX_CONNECTIONS_PER_WORKER: u32 = 16;
const DEFAULT_CARRIER_IDLE: Duration = Duration::from_secs(60);
const DEFAULT_MAX_STREAMS_PER_WORKER: usize = 4096;
const DEFAULT_STREAM_QUEUE: usize = 32;
const DEFAULT_GLOBAL_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_WRITE_QUEUE: usize = 128;

/// Target and metadata of one session opened by the public portal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReverseRequest {
    /// Intranet reverse tag from the outbound account (`reverse.tag`). Go
    /// places it in `session.Inbound.Tag` ("bridge"/"vless-reverse").
    pub tag: String,
    /// Requested destination (from the mux `New` frame).
    pub target: Destination,
    /// Reverse-mode source/local endpoints carried in the mux `New` metadata,
    /// if present. Go copies valid endpoints into the inbound session.
    pub endpoints: Option<FrameEndpoints>,
}

/// Local dispatch hook for intranet sessions opened by the public side.
///
/// Runtime integration can route `request.target` through the router and
/// return the resulting byte stream; the narrow default is
/// [`ConnectorDispatcher`], which calls [`Connector::connect`] directly.
#[async_trait]
pub trait IntranetDispatcher: Send + Sync {
    /// Opens a stream to the requested local target.
    async fn dispatch(&self, request: ReverseRequest) -> Result<BoxStream, ProxyError>;

    /// Opens a target stream, optionally inspecting the logical uplink first.
    /// Implementations append all consumed bytes to `prefix` for replay.
    async fn dispatch_with_payload(
        &self,
        request: ReverseRequest,
        _uplink: &mut (dyn AsyncRead + Unpin + Send),
        _prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, ProxyError> {
        self.dispatch(request).await
    }

    /// Opens a UDP datagram session for a reverse `New` frame whose target is
    /// UDP. Implementations wire the local target through their UDP router.
    async fn dispatch_udp(
        &self,
        request: ReverseRequest,
        _initial_payload: &[u8],
    ) -> Result<Option<Box<dyn crate::udp::UdpSession>>, ProxyError> {
        let _ = request;
        Err(ProxyError::Unsupported("reverse UDP dispatch"))
    }
}

/// Dispatches intranet sessions through an existing [`Connector`].
pub struct ConnectorDispatcher<C: Connector + ?Sized> {
    connector: Arc<C>,
    tag: String,
}

impl<C: Connector + ?Sized> ConnectorDispatcher<C> {
    /// Wraps `connector`; `tag` is exposed through [`Self::tag`] for runtime
    /// diagnostics and is kept in dispatched [`ReverseRequest::tag`].
    pub fn new(connector: Arc<C>, tag: impl Into<String>) -> Self {
        Self {
            connector,
            tag: tag.into(),
        }
    }

    /// Returns the configured intranet tag.
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Returns the wrapped connector.
    pub fn get_ref(&self) -> &Arc<C> {
        &self.connector
    }
}

#[async_trait]
impl<C: Connector + ?Sized> IntranetDispatcher for ConnectorDispatcher<C> {
    async fn dispatch(&self, request: ReverseRequest) -> Result<BoxStream, ProxyError> {
        self.connector.connect(request.target).await
    }
}

/// Intranet worker configuration (Go outbound account `reverse` + reverse
/// outbound server endpoint).
#[derive(Clone)]
pub struct IntranetConfig {
    /// Reverse tag from the outbound account (`reverse.tag`), used as inbound
    /// tag when dispatching reverse sessions and kept in [`ReverseRequest`].
    pub tag: String,
    /// Optional reverse sniffing config from the outbound account proto.
    pub sniffing: Option<SniffingConfig>,
    /// Public VLESS endpoint destination dialed through [`Connector`].
    pub server: Destination,
    /// VLESS client credentials (UUID, flow, handshake timeout).
    pub client: super::super::VlessClientConfig,
    /// Worker monitor interval and reconnect delay (Go `2s`).
    pub worker_interval: Duration,
    /// Open another worker when the average active connection count per
    /// worker exceeds this threshold (Go `16`).
    pub max_connections_per_worker: u32,
    /// Close a carrier after this much inactivity with no active sessions
    /// (Go server-side carrier idle timeout is 60 s).
    pub carrier_idle_timeout: Duration,
    /// Maximum concurrently registered mux sessions on one physical carrier.
    pub max_streams_per_worker: usize,
    /// Per-session inbound frame queue capacity (frames).
    pub stream_queue_capacity: usize,
    /// Global budget for queued inbound payload bytes across the carrier.
    pub global_queue_bytes: usize,
    /// Bounded carrier write queue capacity (frames).
    pub write_queue_capacity: usize,
    /// Optional timeout for [`IntranetDispatcher::dispatch`].
    pub dispatch_timeout: Option<Duration>,
    /// Shared server-side XUDP association table used to drive reverse UDP
    /// sessions through the same flow/mailbox machinery as forward mux.
    pub xudp: Option<Arc<XudpManager>>,
}

impl std::fmt::Debug for IntranetConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IntranetConfig")
            .field("tag", &self.tag)
            .field("sniffing", &self.sniffing.is_some())
            .field("server", &self.server)
            .field("client", &self.client)
            .field("worker_interval", &self.worker_interval)
            .field(
                "max_connections_per_worker",
                &self.max_connections_per_worker,
            )
            .field("carrier_idle_timeout", &self.carrier_idle_timeout)
            .field("max_streams_per_worker", &self.max_streams_per_worker)
            .field("stream_queue_capacity", &self.stream_queue_capacity)
            .field("global_queue_bytes", &self.global_queue_bytes)
            .field("write_queue_capacity", &self.write_queue_capacity)
            .field("dispatch_timeout", &self.dispatch_timeout)
            .field("xudp", &self.xudp.is_some())
            .finish()
    }
}

impl IntranetConfig {
    /// Creates an intranet configuration with Go-compatible defaults.
    pub fn new(
        tag: impl Into<String>,
        server: Destination,
        client: super::super::VlessClientConfig,
    ) -> Self {
        Self {
            tag: tag.into(),
            sniffing: None,
            server,
            client,
            worker_interval: DEFAULT_WORKER_INTERVAL,
            max_connections_per_worker: DEFAULT_MAX_CONNECTIONS_PER_WORKER,
            carrier_idle_timeout: DEFAULT_CARRIER_IDLE,
            max_streams_per_worker: DEFAULT_MAX_STREAMS_PER_WORKER,
            stream_queue_capacity: DEFAULT_STREAM_QUEUE,
            global_queue_bytes: DEFAULT_GLOBAL_QUEUE_BYTES,
            write_queue_capacity: DEFAULT_WRITE_QUEUE,
            dispatch_timeout: None,
            xudp: None,
        }
    }

    /// Builds an intranet configuration from the VLESS outbound account
    /// `Reverse` proto, the public server destination and VLESS credentials.
    pub fn from_proto(
        reverse: &Reverse,
        server: Destination,
        client: super::super::VlessClientConfig,
    ) -> Result<Self, ReverseError> {
        if reverse.tag.is_empty() {
            return Err(ReverseError::Config(
                "VLESS reverse tag must not be empty".into(),
            ));
        }
        let mut config = Self::new(reverse.tag.clone(), server, client);
        config.sniffing = reverse.sniffing.clone();
        Ok(config)
    }

    /// Sets the worker monitor/reconnect interval.
    pub fn with_worker_interval(mut self, interval: Duration) -> Self {
        self.worker_interval = interval;
        self
    }

    /// Sets the average active-connections threshold for opening a worker.
    pub fn with_max_connections_per_worker(mut self, threshold: u32) -> Self {
        self.max_connections_per_worker = threshold;
        self
    }

    /// Sets the carrier idle timeout.
    pub fn with_carrier_idle_timeout(mut self, timeout: Duration) -> Self {
        self.carrier_idle_timeout = timeout;
        self
    }

    /// Validates fields that are required before dialing.
    pub fn validate(&self) -> Result<(), ReverseError> {
        if self.tag.is_empty() {
            return Err(ReverseError::Config(
                "VLESS reverse tag must not be empty".into(),
            ));
        }
        if self.server.network != Network::Tcp {
            return Err(ReverseError::Config(
                "reverse public server must be a TCP destination".into(),
            ));
        }
        Flow::parse_outbound(self.client.user.flow.as_deref().unwrap_or(""))
            .map_err(|error| ReverseError::Config(error.to_string()))?;
        Ok(())
    }

    /// Uses a shared server-side XUDP manager for reverse UDP sessions.
    pub fn with_xudp_manager(mut self, xudp: Arc<XudpManager>) -> Self {
        self.xudp = Some(xudp);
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

struct IntranetCarrier {
    inner: Arc<CarrierInner>,
    /// 0 = ACTIVE, 1 = DRAIN (from the public endpoint's Control stream).
    state: Arc<AtomicU8>,
    tasks: Vec<JoinHandle<()>>,
    reader: JoinHandle<()>,
}

impl IntranetCarrier {
    fn active_connections(&self) -> usize {
        self.inner.active_sessions()
    }

    fn is_active(&self) -> bool {
        self.state.load(Ordering::Acquire) == 0
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    fn close(&self) {
        self.inner.close();
    }

    async fn cleanup(self) {
        self.inner.close();
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks {
            let _ = task.await;
        }
        let _ = self.reader.await;
    }
}

struct IntranetStats {
    active_workers: AtomicUsize,
    connect_attempts: AtomicU64,
    connect_successes: AtomicU64,
    connect_failures: AtomicU64,
}

impl IntranetStats {
    fn new() -> Self {
        Self {
            active_workers: AtomicUsize::new(0),
            connect_attempts: AtomicU64::new(0),
            connect_successes: AtomicU64::new(0),
            connect_failures: AtomicU64::new(0),
        }
    }
}

/// Handle to a running [`IntranetWorker`].
pub struct IntranetHandle {
    cancel: CancellationToken,
    task: Option<JoinHandle<Result<(), ProxyError>>>,
    stats: Arc<IntranetStats>,
}

impl IntranetHandle {
    /// Requests cancellation; the background task closes all carriers.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Reports whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Number of active (non-draining, non-closed) physical workers.
    pub fn active_workers(&self) -> usize {
        self.stats.active_workers.load(Ordering::Acquire)
    }

    /// Number of physical connection attempts (initial + reconnects).
    pub fn connect_attempts(&self) -> u64 {
        self.stats.connect_attempts.load(Ordering::Acquire)
    }

    /// Number of successful physical connections.
    pub fn connect_successes(&self) -> u64 {
        self.stats.connect_successes.load(Ordering::Acquire)
    }

    /// Number of failed physical connection attempts.
    pub fn connect_failures(&self) -> u64 {
        self.stats.connect_failures.load(Ordering::Acquire)
    }

    /// Cancels the worker loop, waits for cleanup and returns its result.
    pub async fn shutdown(mut self) -> Result<(), ProxyError> {
        self.cancel.cancel();
        let Some(task) = self.task.take() else {
            return Ok(());
        };
        match task.await {
            Ok(result) => result,
            Err(error) => Err(ReverseError::Task(error.to_string()).into()),
        }
    }
}

impl Drop for IntranetHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Intranet reverse worker manager (Go `reverse.StartIntranet`).
pub struct IntranetWorker {
    connector: Arc<dyn Connector>,
    dispatcher: Arc<dyn IntranetDispatcher>,
    config: IntranetConfig,
}

impl IntranetWorker {
    /// Wraps a connector to the public endpoint and a local target dispatcher.
    pub fn new<C, D>(connector: Arc<C>, dispatcher: Arc<D>, config: IntranetConfig) -> Self
    where
        C: Connector + 'static,
        D: IntranetDispatcher + 'static,
    {
        let connector: Arc<dyn Connector> = connector;
        let dispatcher: Arc<dyn IntranetDispatcher> = dispatcher;
        Self {
            connector,
            dispatcher,
            config,
        }
    }

    /// Creates a worker from already type-erased transport/dispatcher handles.
    pub fn from_dyn(
        connector: Arc<dyn Connector>,
        dispatcher: Arc<dyn IntranetDispatcher>,
        config: IntranetConfig,
    ) -> Self {
        Self {
            connector,
            dispatcher,
            config,
        }
    }

    /// Returns the intranet configuration.
    pub fn config(&self) -> &IntranetConfig {
        &self.config
    }

    /// Starts the worker loop on the current Tokio runtime.
    pub fn spawn(self) -> IntranetHandle {
        self.spawn_with_cancel(CancellationToken::new())
    }

    /// Starts the worker loop with an external cancellation token.
    pub fn spawn_with_cancel(self, cancel: CancellationToken) -> IntranetHandle {
        let stats = Arc::new(IntranetStats::new());
        let task_cancel = cancel.clone();
        let task_stats = Arc::clone(&stats);
        let task = tokio::spawn(async move {
            run_intranet(
                self.connector,
                self.dispatcher,
                self.config,
                task_cancel,
                task_stats,
            )
            .await
        });
        IntranetHandle {
            cancel,
            task: Some(task),
            stats,
        }
    }

    /// Runs the worker loop until cancelled.
    pub async fn run(self, cancel: CancellationToken) -> Result<(), ProxyError> {
        let stats = Arc::new(IntranetStats::new());
        run_intranet(self.connector, self.dispatcher, self.config, cancel, stats).await
    }
}

/// Starts an intranet worker with an external cancellation token.
pub fn spawn_intranet<C, D>(
    connector: Arc<C>,
    dispatcher: Arc<D>,
    config: IntranetConfig,
) -> IntranetHandle
where
    C: Connector + 'static,
    D: IntranetDispatcher + 'static,
{
    IntranetWorker::new(connector, dispatcher, config).spawn()
}

/// Serves intranet reverse workers until `cancel` fires.
pub async fn serve_intranet<C, D>(
    connector: Arc<C>,
    dispatcher: Arc<D>,
    config: IntranetConfig,
    cancel: CancellationToken,
) -> Result<(), ProxyError>
where
    C: Connector + 'static,
    D: IntranetDispatcher + 'static,
{
    IntranetWorker::new(connector, dispatcher, config)
        .run(cancel)
        .await
}

/// Opens a VLESS Rvs carrier on an already established outer stream.
///
/// With Vision, the request and a long empty Continue block are flushed
/// together before waiting for the public portal's response.
pub async fn connect_vless_reverse<S>(
    mut stream: S,
    config: &VlessClientConfig,
) -> Result<VlessStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let flow = Flow::parse_outbound(config.user.flow.as_deref().unwrap_or(""))
        .map_err(|_| ProxyError::Unsupported("VLESS flow"))?;
    let header = request_wire(config, flow, RequestCommand::Rvs, rvs_destination())?;
    if !flow.is_vision() {
        write_request(&mut stream, config.handshake_timeout, &header).await?;
    }
    let mut stream = wrap_carrier_flow(stream, config, flow);
    if let VlessStream::Vision(vision) = &mut stream {
        vision.buffer_request_header(&header);
        crate::timed(
            config.handshake_timeout,
            "VLESS Vision initial padding",
            async {
                vision.write_empty_padding().await?;
                Ok(())
            },
        )
        .await?;
    }
    let raw = match &mut stream {
        VlessStream::Plain(raw) => raw,
        VlessStream::Vision(vision) => vision.get_mut(),
    };
    crate::timed(
        config.handshake_timeout,
        "VLESS response",
        read_response_header(raw),
    )
    .await?;
    Ok(stream)
}

async fn open_intranet_carrier(
    connector: Arc<dyn Connector>,
    dispatcher: Arc<dyn IntranetDispatcher>,
    config: &IntranetConfig,
    cancel: &CancellationToken,
) -> Result<IntranetCarrier, ProxyError> {
    let stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ReverseError::Closed("cancelled".into()).into()),
        result = crate::timed(
            config.client.handshake_timeout,
            "reverse dial",
            connector.connect(config.server.clone()),
        ) => result?,
    };

    let stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(ReverseError::Closed("cancelled".into()).into()),
        result = connect_vless_reverse(stream, &config.client) => result?,
    };

    let carrier_config = config.carrier_config();
    let idle_timeout = carrier_config
        .idle_timeout
        .filter(|timeout| !timeout.is_zero());
    let (inner, write_rx) = CarrierInner::new(
        &carrier_config,
        CarrierRole::Server,
        Some(cancel.child_token()),
    );
    let (read_half, write_half) = split(stream);
    let state = Arc::new(AtomicU8::new(0));
    let mut tasks = Vec::new();
    tasks.push(tokio::spawn(run_writer(
        write_half,
        write_rx,
        Arc::clone(&inner),
    )));
    let reader = tokio::spawn(run_server_reader(
        read_half,
        Arc::clone(&inner),
        Arc::clone(&state),
        dispatcher,
        config.tag.clone(),
        config.dispatch_timeout,
        config.xudp.clone(),
    ));
    if let Some(timeout) = idle_timeout {
        tasks.push(tokio::spawn(run_idle(Arc::clone(&inner), timeout)));
    }
    Ok(IntranetCarrier {
        inner,
        state,
        tasks,
        reader,
    })
}

fn rvs_destination() -> Destination {
    Destination {
        network: Network::Tcp,
        address: Address::Domain("v1.rvs.cool".into()),
        port: Default::default(),
    }
}

fn is_internal_target(target: &Destination) -> bool {
    matches!(&target.address, Address::Domain(domain) if domain == INTERNAL_DOMAIN)
}

async fn run_server_reader<S: tokio::io::AsyncRead + Unpin>(
    mut read_half: tokio::io::ReadHalf<S>,
    inner: Arc<CarrierInner>,
    state: Arc<AtomicU8>,
    dispatcher: Arc<dyn IntranetDispatcher>,
    tag: String,
    dispatch_timeout: Option<Duration>,
    xudp: Option<Arc<XudpManager>>,
) {
    let cancel = inner.cancel.clone();
    let mut sessions = JoinSet::new();
    loop {
        // Reap between frames: cancelling a partial frame read loses its prefix.
        while sessions.try_join_next().is_some() {}
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = read_frame_async(&mut read_half, true) => result,
        };
        match result {
            Ok(Some(frame)) => {
                inner.touch_activity();
                if let Err(error) = handle_server_frame(
                    &inner,
                    &state,
                    frame,
                    &dispatcher,
                    &tag,
                    dispatch_timeout,
                    &mut sessions,
                    &xudp,
                )
                .await
                {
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
    sessions.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_frame(
    inner: &Arc<CarrierInner>,
    state: &Arc<AtomicU8>,
    frame: OwnedFrame,
    dispatcher: &Arc<dyn IntranetDispatcher>,
    tag: &str,
    dispatch_timeout: Option<Duration>,
    sessions: &mut JoinSet<()>,
    xudp: &Option<Arc<XudpManager>>,
) -> Result<(), ReverseError> {
    let OwnedFrame { metadata, payload } = frame;
    match metadata.status {
        SessionStatus::New => {
            let target = metadata
                .target
                .clone()
                .ok_or_else(|| ReverseError::Protocol("New frame is missing its target".into()))?;
            let id = metadata.session_id;
            if is_internal_target(&target) {
                let (entry, _) = match inner.insert_server_session(id, SessionKind::Control, false)
                {
                    Ok(value) => value,
                    Err(ReverseError::StreamLimit) => {
                        let _ = inner.send_end_frame(id, true).await;
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                if let Some(data) = payload
                    && !data.is_empty()
                    && let Err(error) = apply_control_message(state, &data)
                {
                    inner.remove_session(id, &entry);
                    entry.set_remote_error(StreamFailure::new(
                        std::io::ErrorKind::ConnectionReset,
                        error.to_string(),
                    ));
                    entry.cancel.cancel();
                    let _ = inner.send_end_frame(id, true).await;
                }
                return Ok(());
            }
            if target.network == Network::Udp {
                let (entry, rx) = match inner.insert_server_session(id, SessionKind::Udp, true) {
                    Ok(value) => value,
                    Err(ReverseError::StreamLimit) => {
                        let _ = inner.send_end_frame(id, true).await;
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                let Some(rx) = rx else {
                    return Err(ReverseError::Protocol(
                        "reverse UDP session has no queue".into(),
                    ));
                };
                let endpoints = metadata.endpoints.clone();
                let request = ReverseRequest {
                    tag: tag.to_owned(),
                    target: target.clone(),
                    endpoints,
                };
                let task_inner = Arc::clone(inner);
                let task_entry = Arc::clone(&entry);
                let task_dispatcher = Arc::clone(dispatcher);
                let task_xudp = xudp.clone();
                sessions.spawn(async move {
                    run_intranet_udp_session(
                        task_inner,
                        task_entry,
                        rx,
                        request,
                        task_dispatcher,
                        dispatch_timeout,
                        task_xudp,
                        payload,
                    )
                    .await;
                });
                return Ok(());
            }
            if target.network != Network::Tcp {
                let _ = inner.send_end_frame(id, true).await;
                return Ok(());
            }
            let (entry, rx) = match inner.insert_server_session(id, SessionKind::Stream, true) {
                Ok(value) => value,
                Err(ReverseError::StreamLimit) => {
                    let _ = inner.send_end_frame(id, true).await;
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            let Some(rx) = rx else {
                return Err(ReverseError::Protocol(
                    "reverse stream session has no queue".into(),
                ));
            };
            let endpoints = metadata.endpoints.clone();
            let request = ReverseRequest {
                tag: tag.to_owned(),
                target,
                endpoints,
            };
            let task_inner = Arc::clone(inner);
            let task_entry = Arc::clone(&entry);
            let task_dispatcher = Arc::clone(dispatcher);
            sessions.spawn(async move {
                run_intranet_session(
                    task_inner,
                    task_entry,
                    rx,
                    request,
                    task_dispatcher,
                    dispatch_timeout,
                )
                .await;
            });
            if let Some(data) = payload
                && !data.is_empty()
            {
                let _ = inner.enqueue(&entry, data).await;
            }
            Ok(())
        }
        SessionStatus::Keep => {
            let Some(entry) = inner.get_session(metadata.session_id) else {
                // Go `unknownEnd`: answer a data-bearing Keep for an unknown
                // session ID with one graceful End.
                if payload.is_some() {
                    let _ = inner.send_end_frame(metadata.session_id, false).await;
                }
                return Ok(());
            };
            if entry.kind == SessionKind::Control {
                if let Some(data) = payload
                    && !data.is_empty()
                    && let Err(error) = apply_control_message(state, &data)
                {
                    inner.remove_session(metadata.session_id, &entry);
                    entry.set_remote_error(StreamFailure::new(
                        std::io::ErrorKind::ConnectionReset,
                        error.to_string(),
                    ));
                    entry.cancel.cancel();
                    let _ = inner.send_end_frame(metadata.session_id, true).await;
                }
                return Ok(());
            }
            if metadata.target.is_some() && entry.kind != SessionKind::Udp {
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
                entry.swap_end_queued(true);
                if metadata.option.contains(FrameOption::ERROR) {
                    entry.set_remote_error(StreamFailure::new(
                        std::io::ErrorKind::ConnectionReset,
                        "peer ended reverse session with error",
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

fn apply_control_message(state: &Arc<AtomicU8>, data: &[u8]) -> Result<(), ReverseError> {
    let control = decode_control(data)?;
    let value = if control_is_active(&control) { 0 } else { 1 };
    state.store(value, Ordering::Release);
    Ok(())
}

struct ReverseUdpEndpoint {
    binding_id: u64,
    session_id: u16,
    entry: Arc<SessionEntry>,
    carrier: Weak<CarrierInner>,
}

#[async_trait]
impl XudpEndpoint for ReverseUdpEndpoint {
    fn binding_id(&self) -> u64 {
        self.binding_id
    }

    fn session_id(&self) -> u16 {
        self.session_id
    }

    fn cancel_token(&self) -> CancellationToken {
        self.entry.cancel.clone()
    }

    fn failed(&self, message: &str) {
        self.entry.set_remote_error(StreamFailure::new(
            std::io::ErrorKind::ConnectionReset,
            message.to_owned(),
        ));
        if let Some(carrier) = self.carrier.upgrade() {
            if !carrier.is_closed()
                && let Ok(bytes) = encode_end_frame(self.session_id, true)
            {
                let _ = carrier.try_send_frame(bytes);
            }
            carrier.remove_session(self.session_id, &self.entry);
        }
        self.entry.cancel.cancel();
    }

    async fn send_reply(&self, source: &Destination, payload: Vec<u8>) -> bool {
        let Some(carrier) = self.carrier.upgrade() else {
            return false;
        };
        let Ok(bytes) = encode_keep_udp_frame(self.session_id, Some(source), &payload) else {
            return false;
        };
        carrier.send_frame_bytes(bytes).await.is_ok()
    }
}

struct ReverseUdpConnector {
    dispatcher: Arc<dyn IntranetDispatcher>,
    request: ReverseRequest,
    dispatch_timeout: Option<Duration>,
}

struct SharedUdpSession {
    session: Arc<dyn crate::udp::UdpSession>,
    supports_change: bool,
    target: Destination,
}

#[derive(Default)]
struct SwitchState {
    primary: Option<SharedUdpSession>,
    secondary: std::collections::HashMap<Destination, Arc<dyn crate::udp::UdpSession>>,
}

struct ReverseMuxUdpSession {
    dispatcher: Arc<dyn IntranetDispatcher>,
    request: ReverseRequest,
    dispatch_timeout: Option<Duration>,
    state: AsyncMutex<SwitchState>,
    replies: mpsc::Sender<(Destination, Vec<u8>)>,
    reply_rx: AsyncMutex<mpsc::Receiver<(Destination, Vec<u8>)>>,
    cancel: CancellationToken,
}

impl Drop for ReverseMuxUdpSession {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl ReverseMuxUdpSession {
    fn new(
        dispatcher: Arc<dyn IntranetDispatcher>,
        request: ReverseRequest,
        dispatch_timeout: Option<Duration>,
    ) -> Self {
        let (replies, reply_rx) = mpsc::channel(64);
        Self {
            dispatcher,
            request,
            dispatch_timeout,
            state: AsyncMutex::new(SwitchState::default()),
            replies,
            reply_rx: AsyncMutex::new(reply_rx),
            cancel: CancellationToken::new(),
        }
    }

    fn spawn_reader(&self, session: Arc<dyn crate::udp::UdpSession>) {
        let replies = self.replies.clone();
        let cancel = self.cancel.child_token();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_PAYLOAD + 1];
            loop {
                let result = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    result = session.recv_from(&mut buffer) => result,
                };
                let Ok((length, source)) = result else {
                    break;
                };
                if length == 0 || length > MAX_PAYLOAD {
                    continue;
                }
                let payload = buffer[..length].to_vec();
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    result = replies.send((source, payload)) => {
                        if result.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    async fn connect_target(
        &self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<Option<Arc<dyn crate::udp::UdpSession>>, MuxSessionError> {
        let request = ReverseRequest {
            target: target.clone(),
            ..self.request.clone()
        };
        let dispatch = self.dispatcher.dispatch_udp(request, payload);
        let result = match self.dispatch_timeout {
            Some(timeout) => tokio::time::timeout(timeout, dispatch)
                .await
                .map_err(|_| MuxSessionError::Connect("reverse UDP dispatch timed out".into()))?,
            None => dispatch.await,
        };
        match result {
            Ok(Some(session)) => Ok(Some(Arc::from(session))),
            Ok(None) => Ok(None),
            Err(error) => Err(MuxSessionError::Connect(error.to_string())),
        }
    }
}

#[async_trait]
impl MuxUdpConnector for ReverseUdpConnector {
    async fn connect_udp(
        &self,
        _initial_target: Destination,
    ) -> Result<Box<dyn MuxUdpSession>, MuxSessionError> {
        Ok(Box::new(ReverseMuxUdpSession::new(
            Arc::clone(&self.dispatcher),
            self.request.clone(),
            self.dispatch_timeout,
        )))
    }
}

#[async_trait]
impl MuxUdpSession for ReverseMuxUdpSession {
    async fn send_to(&self, target: &Destination, payload: &[u8]) -> Result<(), MuxSessionError> {
        let mut state = self.state.lock().await;
        if let Some(primary) = &state.primary
            && (primary.supports_change || primary.target == *target)
        {
            let session = Arc::clone(&primary.session);
            drop(state);
            return session
                .send_to(target, payload)
                .await
                .map_err(|error| MuxSessionError::Connect(error.to_string()));
        }
        if let Some(session) = state.secondary.get(target).cloned() {
            drop(state);
            return session
                .send_to(target, payload)
                .await
                .map_err(|error| MuxSessionError::Connect(error.to_string()));
        }
        let Some(session) = self.connect_target(target, payload).await? else {
            return Ok(());
        };
        let supports_change = session.supports_target_change();
        self.spawn_reader(Arc::clone(&session));
        if state.primary.is_none() {
            state.primary = Some(SharedUdpSession {
                session: Arc::clone(&session),
                supports_change,
                target: target.clone(),
            });
        } else {
            state.secondary.insert(target.clone(), Arc::clone(&session));
        }
        drop(state);
        session
            .send_to(target, payload)
            .await
            .map_err(|error| MuxSessionError::Connect(error.to_string()))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Destination), MuxSessionError> {
        let mut rx = self.reply_rx.lock().await;
        let (source, payload) = rx
            .recv()
            .await
            .ok_or_else(|| MuxSessionError::Connect("reverse UDP session closed".into()))?;
        let count = payload.len().min(buf.len());
        buf[..count].copy_from_slice(&payload[..count]);
        Ok((count, source))
    }
}

fn send_end_best_effort(inner: &CarrierInner, id: u16, failed: bool) {
    if let Ok(bytes) = encode_end_frame(id, failed) {
        let _ = inner.try_send_frame(bytes);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_intranet_udp_session(
    inner: Arc<CarrierInner>,
    entry: Arc<SessionEntry>,
    mut rx: mpsc::Receiver<InboundChunk>,
    request: ReverseRequest,
    dispatcher: Arc<dyn IntranetDispatcher>,
    dispatch_timeout: Option<Duration>,
    xudp: Option<Arc<XudpManager>>,
    initial: Option<Vec<u8>>,
) {
    let id = entry.id;
    let mut target = request.target.clone();
    if let Some(manager) = xudp {
        let endpoint = Arc::new(ReverseUdpEndpoint {
            binding_id: new_xudp_binding_id(),
            session_id: id,
            entry: Arc::clone(&entry),
            carrier: Arc::downgrade(&inner),
        });
        let connector: Arc<dyn MuxUdpConnector> = Arc::new(ReverseUdpConnector {
            dispatcher,
            request: request.clone(),
            dispatch_timeout,
        });
        let handle = match manager
            .bind_transient(connector, target.clone(), dispatch_timeout, endpoint)
            .await
        {
            Ok(handle) => handle,
            Err(_) => {
                entry.swap_end_queued(true);
                send_end_best_effort(&inner, id, true);
                inner.remove_session(id, &entry);
                entry.cancel.cancel();
                return;
            }
        };
        if let Some(payload) = initial
            && !payload.is_empty()
            && !handle.send(target.clone(), payload).await
        {
            drop(handle);
            inner.remove_session(id, &entry);
            entry.cancel.cancel();
            return;
        }
        loop {
            tokio::select! {
                biased;
                () = entry.cancel.cancelled() => break,
                () = inner.cancel.cancelled() => break,
                chunk = rx.recv() => {
                    let Some(chunk) = chunk else { break };
                    if chunk.data.is_empty() {
                        continue;
                    }
                    if let Some(next) = chunk.target {
                        target = next;
                    }
                    if !handle.send(target.clone(), chunk.data).await {
                        break;
                    }
                }
            }
        }
        drop(handle);
        inner.remove_session(id, &entry);
        entry.cancel.cancel();
        return;
    }

    let connector = ReverseUdpConnector {
        dispatcher,
        request: request.clone(),
        dispatch_timeout,
    };
    let session = match connector.connect_udp(target.clone()).await {
        Ok(session) => session,
        Err(_) => {
            if !entry.swap_end_queued(true) {
                let _ = inner.send_end_frame(id, true).await;
            }
            inner.remove_session(id, &entry);
            entry.cancel.cancel();
            return;
        }
    };
    let mut failure = false;
    if let Some(payload) = initial
        && !payload.is_empty()
        && session.send_to(&target, &payload).await.is_err()
    {
        failure = true;
    }
    let mut buffer = vec![0u8; MAX_PAYLOAD + 1];
    while !failure {
        tokio::select! {
            biased;
            () = entry.cancel.cancelled() => break,
            () = inner.cancel.cancelled() => break,
            chunk = rx.recv() => {
                let Some(chunk) = chunk else { break };
                if chunk.data.is_empty() {
                    continue;
                }
                if let Some(next) = chunk.target {
                    target = next;
                }
                if session.send_to(&target, &chunk.data).await.is_err() {
                    failure = true;
                }
            }
            result = session.recv_from(&mut buffer) => {
                match result {
                    Ok((length, source)) => {
                        if length == 0 || length > MAX_PAYLOAD {
                            continue;
                        }
                        let Ok(bytes) = encode_keep_udp_frame(id, Some(&source), &buffer[..length]) else {
                            continue;
                        };
                        if inner.send_frame_bytes(bytes).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        failure = true;
                    }
                }
            }
        }
    }
    if failure && !entry.swap_end_queued(true) {
        let _ = inner.send_end_frame(id, true).await;
    }
    inner.remove_session(id, &entry);
    entry.cancel.cancel();
}

async fn run_intranet_session(
    inner: Arc<CarrierInner>,
    entry: Arc<SessionEntry>,
    rx: mpsc::Receiver<InboundChunk>,
    request: ReverseRequest,
    dispatcher: Arc<dyn IntranetDispatcher>,
    dispatch_timeout: Option<Duration>,
) {
    let id = entry.id;
    let mut session = ReverseSessionStream::new(id, inner.clone(), entry.clone(), rx);
    let mut prefix = Vec::new();
    let dispatch_future = dispatcher.dispatch_with_payload(request, &mut session, &mut prefix);
    let connected = tokio::select! {
        biased;
        _ = entry.cancel.cancelled() => None,
        _ = inner.cancel.cancelled() => None,
        result = async move {
            match dispatch_timeout {
                Some(timeout) => match tokio::time::timeout(timeout, dispatch_future).await {
                    Ok(result) => result,
                    Err(_) => Err(ProxyError::Timeout("reverse dispatch")),
                },
                None => dispatch_future.await,
            }
        } => Some(result),
    };
    let stream = match connected {
        None => return,
        Some(Ok(stream)) => stream,
        Some(Err(_)) => {
            if !entry.swap_end_queued(true) {
                let _ = inner.send_end_frame(id, true).await;
            }
            return;
        }
    };
    let (mut target_read, mut target_write) = split(stream);
    let (mut uplink, mut downlink) = split(session);
    let result = tokio::select! {
        biased;
        _ = entry.cancel.cancelled() => return,
        result = async {
            target_write.write_all(&prefix).await?;
            copy(&mut uplink, &mut target_write).await
        } => result,
        result = copy(&mut target_read, &mut downlink) => result,
    };
    if !entry.swap_end_queued(true) {
        let _ = inner.send_end_frame(id, result.is_err()).await;
    }
}

async fn run_intranet(
    connector: Arc<dyn Connector>,
    dispatcher: Arc<dyn IntranetDispatcher>,
    config: IntranetConfig,
    cancel: CancellationToken,
    stats: Arc<IntranetStats>,
) -> Result<(), ProxyError> {
    config.validate()?;
    let cancel = cancel.child_token();
    let _cancel_on_drop = cancel.clone().drop_guard();
    let interval = if config.worker_interval.is_zero() {
        Duration::from_millis(1)
    } else {
        config.worker_interval
    };
    let mut active: Vec<IntranetCarrier> = Vec::new();
    let mut draining: Vec<IntranetCarrier> = Vec::new();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(interval) => {}
        }
        if cancel.is_cancelled() {
            break;
        }

        let mut still_active = Vec::new();
        for carrier in active.drain(..) {
            if !carrier.is_closed() && carrier.is_active() {
                still_active.push(carrier);
            } else {
                draining.push(carrier);
            }
        }
        active = still_active;

        let mut still_draining = Vec::new();
        for carrier in draining.drain(..) {
            if carrier.is_closed() {
                carrier.cleanup().await;
            } else {
                still_draining.push(carrier);
            }
        }
        draining = still_draining;
        stats.active_workers.store(active.len(), Ordering::Release);

        let total_connections: u64 = active
            .iter()
            .map(|carrier| carrier.active_connections() as u64)
            .sum();
        let threshold = u64::from(config.max_connections_per_worker);
        if !active.is_empty() && total_connections / active.len() as u64 <= threshold {
            continue;
        }

        stats.connect_attempts.fetch_add(1, Ordering::AcqRel);
        let opened = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = open_intranet_carrier(
                Arc::clone(&connector),
                Arc::clone(&dispatcher),
                &config,
                &cancel,
            ) => result,
        };
        match opened {
            Ok(carrier) => {
                stats.connect_successes.fetch_add(1, Ordering::AcqRel);
                active.push(carrier);
            }
            Err(_) => {
                stats.connect_failures.fetch_add(1, Ordering::AcqRel);
            }
        }
        stats.active_workers.store(active.len(), Ordering::Release);
    }

    stats.active_workers.store(0, Ordering::Release);
    for carrier in active.iter().chain(draining.iter()) {
        carrier.close();
    }
    for carrier in active {
        carrier.cleanup().await;
    }
    for carrier in draining {
        carrier.cleanup().await;
    }
    Ok(())
}
