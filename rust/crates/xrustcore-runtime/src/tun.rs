//! Runtime `protocol: tun` inbound: native/attached packet device, userspace
//! stack, Hray uplink pacing and TCP/UDP dispatch through the shared router.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional},
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use xrustcore_apps::log::Level;
use xrustcore_buf::IdleTimeout;
use xrustcore_core::{CancellationToken, ComponentResult};
use xrustcore_net::Network;
use xrustcore_proto::xray::{app::policy, proxy::tun as proto};
use xrustcore_proxy::{Connector, ProxyError, udp::UdpConnector};
use xrustcore_transport::PrefixedStream;
use xrustcore_tun::{
    Config, DEFAULT_UDP_IDLE_TIMEOUT, IncomingTcp, IncomingUdp, IpDevice, IpPrefix, NativeTun,
    Stack,
};
use xrustcore_util::{PlatformEnv, Uuid};

use crate::{
    SettingsResult,
    config::{connection_idle, handshake},
    dispatch::{Dispatcher, RoutedConnector},
    inbound::{InboundConfig, endpoint},
    log::RuntimeLogger,
    stats::Traffic,
};

/// Decides whether an incoming TUN flow may be dispatched. Returning `false`
/// closes the flow before routing. It receives the client source and the
/// flow's destination (the first target for a UDP full-cone flow).
pub type TunFlowAdmission = Arc<dyn Fn(SocketAddr, SocketAddr) -> bool + Send + Sync>;

const MAX_TCP_FLOWS: usize = 1024;
const MAX_UDP_FLOWS: usize = 1024;
const MAX_UDP_DESTINATIONS: usize = 64;
const UDP_QUEUE: usize = 8;
const REPLY_QUEUE: usize = 64;
const UDP_BUFFER: usize = 65_535;
const PACER_CHUNK: usize = 8192;
const DEFAULT_HANDSHAKE: Duration = Duration::from_secs(16);

pub(crate) struct TunInboundConfig {
    pub(crate) name: String,
    pub(crate) mtu: usize,
    pub(crate) addresses: Vec<IpPrefix>,
    pub(crate) user_level: u32,
    pub(crate) idle_timeout: Duration,
    pub(crate) handshake_timeout: Duration,
    pub(crate) reject_udp_443: bool,
    pub(crate) pacer: Option<Arc<HrayUplinkPacer>>,
    pub(crate) admission: Arc<RwLock<Option<TunFlowAdmission>>>,
    pub(crate) tun_fd_env: Option<String>,
    pub(crate) auto_system_routing_table: Vec<String>,
    pub(crate) auto_system_dns_to_gateway: bool,
    pub(crate) auto_outbounds_interface: String,
}

pub(crate) enum TunAttachment {
    Device(Arc<dyn IpDevice>),
    #[cfg(unix)]
    Fd(std::os::fd::OwnedFd),
}

/// Validates and converts the protobuf TUN settings. JSON schema validation
/// already checked the same fields; raw protobuf configs take this path too.
pub(crate) fn config(
    raw: proto::Config,
    policy: Option<&policy::Config>,
    env: &PlatformEnv,
) -> SettingsResult<TunInboundConfig> {
    let mtu = match raw.mtu {
        0 => 1500,
        68..=65535 => raw.mtu as usize,
        _ => return Err("TUN: mtu must be between 68 and 65535".into()),
    };
    if !raw.name.is_empty() {
        validate_interface_name(&raw.name, "name")?;
    }
    if !raw.guid.is_empty() && (raw.guid.len() != 36 || raw.guid.parse::<Uuid>().is_err()) {
        return Err("TUN: invalid GUID".into());
    }
    let mut addresses = Vec::with_capacity(raw.gateway.len());
    let mut seen = Vec::new();
    for address in &raw.gateway {
        let prefix = parse_prefix(address, "gateway")?;
        let ip = prefix.address();
        if prefix.bits() == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return Err(format!(
                "TUN: invalid gateway address {address:?}: expected a unicast interface address"
            )
            .into());
        }
        if seen.contains(&ip) {
            return Err(format!("TUN: duplicate gateway address {address:?}").into());
        }
        seen.push(ip);
        addresses.push(prefix);
    }
    for route in &raw.auto_system_routing_table {
        parse_prefix(route, "autoSystemRoutingTable")?;
    }
    for server in &raw.dns {
        if server.parse::<IpAddr>().is_err() {
            return Err(
                format!("TUN: invalid dns address {server:?}: expected an IP literal").into(),
            );
        }
    }
    if cfg!(any(target_os = "linux", target_os = "freebsd"))
        && raw.auto_system_dns_to_gateway
        && raw.gateway.is_empty()
    {
        return Err("TUN: autoSystemDnsToGateway needs gateway to be set".into());
    }
    if !raw.auto_outbounds_interface.is_empty()
        && !raw.auto_outbounds_interface.eq_ignore_ascii_case("auto")
    {
        validate_interface_name(&raw.auto_outbounds_interface, "autoOutboundsInterface")?;
    }
    let tun_fd_env = env
        .get_os("xray.tun.fd")
        .map(|value| value.to_string_lossy().into_owned())
        .filter(|value| !value.is_empty());

    Ok(TunInboundConfig {
        name: raw.name,
        mtu,
        addresses,
        user_level: raw.user_level,
        idle_timeout: connection_idle(policy, raw.user_level),
        handshake_timeout: handshake(policy, raw.user_level)
            .filter(|duration| !duration.is_zero())
            .unwrap_or(DEFAULT_HANDSHAKE),
        reject_udp_443: hray_flag(env, "hray.icmp.reject443") == Some("true"),
        pacer: HrayUplinkPacer::from_env(env),
        admission: Arc::new(RwLock::new(None)),
        tun_fd_env,
        auto_system_routing_table: raw.auto_system_routing_table,
        auto_system_dns_to_gateway: raw.auto_system_dns_to_gateway,
        auto_outbounds_interface: raw.auto_outbounds_interface,
    })
}

fn validate_interface_name(value: &str, field: &str) -> SettingsResult<()> {
    if value
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(format!(
            "TUN: invalid {field} {value:?}: control or whitespace characters are not allowed"
        )
        .into());
    }
    if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )) && value.len() > 15
    {
        return Err(format!("TUN: invalid {field} {value:?}: name is longer than 15 bytes").into());
    }
    Ok(())
}

fn parse_prefix(value: &str, field: &str) -> SettingsResult<IpPrefix> {
    let (host, bits) = value
        .split_once('/')
        .ok_or_else(|| format!("TUN: invalid {field} {value:?}: expected IPv4 or IPv6 CIDR"))?;
    if host.is_empty() || bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("TUN: invalid {field} {value:?}: expected IPv4 or IPv6 CIDR").into());
    }
    let ip: IpAddr = host
        .parse()
        .map_err(|_| format!("TUN: invalid {field} {value:?}: expected IPv4 or IPv6 CIDR"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits: u32 = bits
        .parse()
        .map_err(|_| format!("TUN: invalid {field} {value:?}: expected IPv4 or IPv6 CIDR"))?;
    if bits > max {
        return Err(format!(
            "TUN: invalid {field} CIDR {value:?}: prefix length {bits} exceeds {max}"
        )
        .into());
    }
    Ok(IpPrefix::new(ip, bits as u8)?)
}

fn hray_flag<'a>(env: &'a PlatformEnv, name: &str) -> Option<&'a str> {
    env.get(name).or_else(|| env.get(&format!("xray.{name}")))
}

/// Hray `hray.uplink.kibps` token bucket shared by every TCP flow of one TUN
/// inbound. The first 8 KiB burst is free; subsequent reads are paced at
/// `kibps * 1024` bytes per second, matching Go's `rate.NewLimiter` setup.
pub(crate) struct HrayUplinkPacer {
    pub(crate) kibps: u32,
    rate: f64,
    burst: f64,
    state: Mutex<PacerState>,
}

struct PacerState {
    tokens: f64,
    last: Option<Instant>,
}

impl HrayUplinkPacer {
    pub(crate) fn new(kibps: u32) -> Self {
        Self {
            kibps,
            rate: f64::from(kibps) * 1024.0,
            burst: PACER_CHUNK as f64,
            state: Mutex::new(PacerState {
                tokens: PACER_CHUNK as f64,
                last: None,
            }),
        }
    }

    pub(crate) fn from_env(env: &PlatformEnv) -> Option<Arc<Self>> {
        let raw = hray_flag(env, "hray.uplink.kibps")?;
        let value = raw.parse::<i64>().ok()?;
        if !(32..=32768).contains(&value) {
            return None;
        }
        Some(Arc::new(Self::new(value as u32)))
    }

    fn refill(&self, state: &mut PacerState, now: Instant) {
        if let Some(last) = state.last {
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            state.tokens = (state.tokens + elapsed * self.rate).min(self.burst);
        }
        state.last = Some(now);
    }

    async fn acquire(&self, bytes: usize, cancel: &CancellationToken) -> io::Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        if bytes > PACER_CHUNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hray uplink pacer chunk exceeds burst",
            ));
        }
        let wanted = bytes as f64;
        loop {
            if cancel.is_cancelled() {
                return Err(pacer_canceled());
            }
            let now = Instant::now();
            let wait = {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                self.refill(&mut state, now);
                if state.tokens >= wanted {
                    state.tokens -= wanted;
                    return Ok(());
                }
                let deficit = wanted - state.tokens;
                Duration::from_secs_f64((deficit / self.rate).max(0.0))
            };
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(pacer_canceled()),
                () = sleep(wait) => {}
            }
        }
    }
}

fn pacer_canceled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "Hray uplink pacer canceled")
}

async fn wait_or_cancel(
    pacer: Arc<HrayUplinkPacer>,
    bytes: usize,
    cancel: CancellationToken,
) -> io::Result<()> {
    pacer.acquire(bytes, &cancel).await
}

type PendingWait = Pin<Box<dyn Future<Output = Result<(), io::Error>> + Send>>;

/// Async read/write stream that charges each read (at most 8 KiB) to the
/// shared Hray uplink pacer before exposing it to sniffing/outbound code.
struct PacedStream<S> {
    inner: Pin<Box<S>>,
    pacer: Option<Arc<HrayUplinkPacer>>,
    cancel: CancellationToken,
    buffer: Vec<u8>,
    start: usize,
    len: usize,
    wait: Option<PendingWait>,
}

impl<S> PacedStream<S> {
    fn new(inner: S, pacer: Option<Arc<HrayUplinkPacer>>, cancel: CancellationToken) -> Self {
        let buffer = if pacer.is_some() {
            vec![0u8; PACER_CHUNK]
        } else {
            Vec::new()
        };
        Self {
            inner: Box::pin(inner),
            pacer,
            cancel,
            buffer,
            start: 0,
            len: 0,
            wait: None,
        }
    }
}

impl<S: AsyncRead> AsyncRead for PacedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let me = self.as_mut().get_mut();
        if me.pacer.is_none() {
            return me.inner.as_mut().poll_read(cx, buf);
        }
        loop {
            if let Some(wait) = me.wait.as_mut() {
                match wait.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        me.wait = None;
                        continue;
                    }
                    Poll::Ready(Err(error)) => {
                        me.wait = None;
                        return Poll::Ready(Err(error));
                    }
                }
            }
            if me.start < me.len {
                let available = &me.buffer[me.start..me.len];
                let count = available.len().min(buf.remaining());
                buf.put_slice(&available[..count]);
                me.start += count;
                if me.start == me.len {
                    me.start = 0;
                    me.len = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let mut read = ReadBuf::new(&mut me.buffer[..]);
            match me.inner.as_mut().poll_read(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let count = read.filled().len();
                    if count == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    me.start = 0;
                    me.len = count;
                    let Some(pacer) = me.pacer.as_ref().cloned() else {
                        return Poll::Ready(Ok(()));
                    };
                    let cancel = me.cancel.clone();
                    me.wait = Some(Box::pin(wait_or_cancel(pacer, count, cancel)));
                    continue;
                }
            }
        }
    }
}

impl<S: AsyncWrite> AsyncWrite for PacedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.as_mut().get_mut().inner.as_mut().poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.as_mut()
            .get_mut()
            .inner
            .as_mut()
            .poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.as_ref().is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().inner.as_mut().poll_shutdown(cx)
    }
}

struct TrafficStream<S> {
    inner: S,
    traffic: Traffic,
}

impl<S> TrafficStream<S> {
    fn new(inner: S, traffic: Traffic) -> Self {
        Self { inner, traffic }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrafficStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            let size = buf.filled().len().saturating_sub(before);
            if size > 0 {
                self.traffic.read(size);
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrafficStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(size)) = result
            && size > 0
        {
            self.traffic.written(size);
        }
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(size)) = result
            && size > 0
        {
            self.traffic.written(size);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct TunBinding {
    stack: Stack,
    device: Arc<dyn IpDevice>,
}

impl TunBinding {
    pub(crate) async fn close(self) {
        self.stack.close().await;
        self.device.close().await;
    }
}

pub(crate) async fn open(
    tag: &str,
    config: &TunInboundConfig,
    attachment: Option<TunAttachment>,
) -> SettingsResult<TunBinding> {
    let device: Arc<dyn IpDevice> = match attachment {
        Some(TunAttachment::Device(device)) => device,
        #[cfg(unix)]
        Some(TunAttachment::Fd(fd)) => Arc::new(
            NativeTun::from_owned_fd(fd)
                .map_err(|error| format!("inbound {tag:?}: attached TUN descriptor: {error}"))?,
        ),
        None => {
            if config.tun_fd_env.is_some() {
                return Err(format!(
                    "inbound {tag:?}: xray.tun.fd requires an attached descriptor via Runtime::attach_tun_fd"
                )
                .into());
            }
            #[cfg(target_os = "linux")]
            {
                Arc::new(
                    NativeTun::create(&config.name, config.mtu, &config.addresses, true).map_err(
                        |error| format!("inbound {tag:?}: could not create Linux TUN: {error}"),
                    )?,
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(format!(
                    "inbound {tag:?}: native TUN creation is not supported on this platform; attach a device with Runtime::attach_tun_device"
                )
                .into());
            }
        }
    };
    let mut stack_config = Config::local()
        .mtu(config.mtu)
        // The Go TUN stack runs in Local mode without checksum verification.
        .verify_checksums(false)
        .reject_udp_443(config.reject_udp_443)
        .idle_timeout((!config.idle_timeout.is_zero()).then_some(config.idle_timeout))
        .udp_idle_timeout(if config.idle_timeout.is_zero() {
            DEFAULT_UDP_IDLE_TIMEOUT
        } else {
            config.idle_timeout
        });
    stack_config.local_addresses = config.addresses.clone();
    if let Err(error) = stack_config.validate() {
        device.close().await;
        return Err(format!("inbound {tag:?}: invalid TUN stack config: {error}").into());
    }
    let stack = match Stack::start(stack_config, device.clone()) {
        Ok(stack) => stack,
        Err(error) => {
            device.close().await;
            return Err(format!("inbound {tag:?}: TUN stack: {error}").into());
        }
    };
    Ok(TunBinding { stack, device })
}

fn admitted(config: &TunInboundConfig, source: SocketAddr, destination: SocketAddr) -> bool {
    let admission = config
        .admission
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    admission.is_none_or(|admission| admission(source, destination))
}

fn connector(
    inbound: &Arc<InboundConfig>,
    config: &TunInboundConfig,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    network: Network,
    source: SocketAddr,
    cancel: CancellationToken,
) -> Arc<RoutedConnector> {
    let connector = inbound.connector(dispatcher, logger, cancel, network, source, None);
    connector.authenticated(None, config.user_level, None);
    Arc::new(connector)
}

pub(crate) async fn serve(
    binding: TunBinding,
    config: Arc<TunInboundConfig>,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    cancel: CancellationToken,
) -> ComponentResult {
    let TunBinding { stack, device } = binding;
    if let Some(pacer) = &config.pacer {
        let _ = logger.log(
            Level::Debug,
            format_args!("hray.uplink.pacing kib_per_sec={}", pacer.kibps),
        );
    }
    if config.reject_udp_443 {
        let _ = logger.log(Level::Debug, "hray.icmp.reject443");
    }
    if !config.auto_system_routing_table.is_empty()
        || config.auto_system_dns_to_gateway
        || (!config.auto_outbounds_interface.is_empty()
            && config.auto_outbounds_interface != "auto")
    {
        let _ = logger.log(
                Level::Debug,
                format_args!(
                    "inbound {:?}: autoSystemRoutingTable/system DNS/auto outbound interface are parsed but not applied by this build",
                    inbound.tag
                ),
            );
    }
    let flow_cancel = cancel.child_token();
    let (mut tcp, mut udp) = (JoinSet::new(), JoinSet::new());
    let mut accept_tcp = Box::pin(stack.accept_tcp());
    let mut accept_udp = Box::pin(stack.accept_udp());
    let result: ComponentResult = loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break Ok(()),
            Some(_) = tcp.join_next(), if !tcp.is_empty() => {}
            Some(_) = udp.join_next(), if !udp.is_empty() => {}
            connection = &mut accept_tcp, if tcp.len() < MAX_TCP_FLOWS => {
                let connection = match connection {
                    Ok(connection) => connection,
                    Err(error) => break Err(error.into()),
                };
                accept_tcp = Box::pin(stack.accept_tcp());
                let (config, inbound, dispatcher, logger) = (
                    config.clone(), inbound.clone(), dispatcher.clone(), logger.clone(),
                );
                let cancel = flow_cancel.child_token();
                tcp.spawn(async move {
                    if let Err(error) = serve_tcp(connection, config, inbound, dispatcher, logger.clone(), cancel).await {
                        let _ = logger.log(Level::Debug, format_args!("TUN TCP flow: {error}"));
                    }
                });
            }
            connection = &mut accept_udp, if udp.len() < MAX_UDP_FLOWS => {
                let connection = match connection {
                    Ok(connection) => connection,
                    Err(error) => break Err(error.into()),
                };
                accept_udp = Box::pin(stack.accept_udp());
                let (config, inbound, dispatcher, logger) = (
                    config.clone(), inbound.clone(), dispatcher.clone(), logger.clone(),
                );
                let cancel = flow_cancel.child_token();
                udp.spawn(async move {
                    if let Err(error) = serve_udp(connection, config, inbound, dispatcher, logger.clone(), cancel).await {
                        let _ = logger.log(Level::Debug, format_args!("TUN UDP flow: {error}"));
                    }
                });
            }
        }
    };
    flow_cancel.cancel();
    stack.close().await;
    tcp.abort_all();
    udp.abort_all();
    while tcp.join_next().await.is_some() {}
    while udp.join_next().await.is_some() {}
    device.close().await;
    result
}

async fn serve_tcp(
    connection: IncomingTcp,
    config: Arc<TunInboundConfig>,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    cancel: CancellationToken,
) -> Result<(), ProxyError> {
    let IncomingTcp {
        source,
        destination,
        stream,
    } = connection;
    if !admitted(&config, source, destination) {
        let _ = logger.log(
            Level::Debug,
            format_args!(
                "inbound {:?} TUN flow denied {source} -> {destination}",
                inbound.tag
            ),
        );
        return Ok(());
    }
    let target = endpoint(Network::Tcp, destination);
    let label = target.to_string();
    let connector = connector(
        &inbound,
        &config,
        dispatcher,
        logger.clone(),
        Network::Tcp,
        source,
        cancel.clone(),
    );
    let stream = PacedStream::new(stream, config.pacer.clone(), cancel.clone());
    let mut stream = TrafficStream::new(stream, inbound.traffic.clone());
    let mut prefix = Vec::new();
    let mut outbound = timeout(
        config.handshake_timeout,
        connector.connect_with_payload(target, &mut stream, &mut prefix),
    )
    .await
    .map_err(|_| ProxyError::Timeout("TUN TCP dial"))??;
    let mut inbound_stream =
        IdleTimeout::new(PrefixedStream::new(prefix, stream), config.idle_timeout);
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(()),
        result = copy_bidirectional(&mut inbound_stream, &mut outbound) => {
            result.map(|_| ()).map_err(ProxyError::Io)
        }
    };
    if let Err(error) = &result {
        let _ = logger.log(
            Level::Debug,
            format_args!(
                "inbound {:?} TUN TCP {source} -> {label}: {error}",
                inbound.tag
            ),
        );
    }
    result
}

async fn serve_udp(
    connection: IncomingUdp,
    config: Arc<TunInboundConfig>,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    cancel: CancellationToken,
) -> Result<(), ProxyError> {
    let IncomingUdp {
        source: _,
        destination: first_destination,
        flow,
    } = connection;
    let flow = Arc::new(flow);
    let source = flow.source();
    if !admitted(&config, source, first_destination) {
        let _ = logger.log(
            Level::Debug,
            format_args!(
                "inbound {:?} TUN flow denied {source} -> {first_destination}",
                inbound.tag
            ),
        );
        flow.close();
        return Ok(());
    }
    let connector = connector(
        &inbound,
        &config,
        dispatcher,
        logger.clone(),
        Network::Udp,
        source,
        cancel.clone(),
    );
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(REPLY_QUEUE);
    let mut targets = HashMap::<SocketAddr, mpsc::Sender<Vec<u8>>>::new();
    let mut tasks: JoinSet<()> = JoinSet::new();
    let idle = sleep(config.idle_timeout);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = &mut idle => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {
                targets.retain(|_, sender| !sender.is_closed());
            }
            Some((payload, from)) = reply_rx.recv() => {
                connector.inbound_datagram(false, payload.len());
                if flow.send_from(&payload, from).await.is_err() {
                    break;
                }
                idle.as_mut().reset(Instant::now() + config.idle_timeout);
            }
            datagram = flow.recv() => match datagram {
                Ok(datagram) => {
                    connector.inbound_datagram(true, datagram.data.len());
                    idle.as_mut().reset(Instant::now() + config.idle_timeout);
                    let destination = datagram.destination;
                    if let Some(sender) = targets.get(&destination).filter(|sender| !sender.is_closed()) {
                        if sender.capacity() > 0 {
                            let _ = sender.try_send(datagram.data);
                        }
                    } else if targets.len() < MAX_UDP_DESTINATIONS {
                        let (sender, receiver) = mpsc::channel(UDP_QUEUE);
                        let _ = sender.try_send(datagram.data);
                        targets.insert(destination, sender);
                        let connector = connector.clone();
                        let reply = reply_tx.clone();
                        let task_cancel = cancel.clone();
                        let handshake_timeout = config.handshake_timeout;
                        let idle_timeout = config.idle_timeout;
                        tasks.spawn(async move {
                            relay_udp_target(
                                connector,
                                source,
                                destination,
                                receiver,
                                reply,
                                handshake_timeout,
                                idle_timeout,
                                task_cancel,
                            )
                            .await;
                        });
                    }
                }
                Err(_) => break,
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    flow.close();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn relay_udp_target(
    connector: Arc<RoutedConnector>,
    source: SocketAddr,
    destination: SocketAddr,
    mut packets: mpsc::Receiver<Vec<u8>>,
    reply: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    cancel: CancellationToken,
) {
    let target = endpoint(Network::Udp, destination);
    let Some(first) = packets.recv().await else {
        return;
    };
    let session = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = timeout(
            handshake_timeout,
            connector.connect_udp_with_payload(source, target, &first),
        ) => match result {
            Ok(Ok(Some(session))) => session,
            _ => return,
        },
    };
    let sent = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = timeout(idle_timeout, session.send(&first)) => result,
    };
    if !matches!(sent, Ok(Ok(()))) {
        return;
    }
    let mut buffer = vec![0u8; UDP_BUFFER];
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            Some(payload) = packets.recv() => {
                let sent = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    result = timeout(idle_timeout, session.send(&payload)) => result,
                };
                if !matches!(sent, Ok(Ok(()))) {
                    break;
                }
            }
            result = timeout(idle_timeout, session.recv_from(&mut buffer)) => match result {
                Ok(Ok((size, _))) => {
                    let payload = buffer[..size.min(buffer.len())].to_vec();
                    if reply.try_send((payload, destination)).is_err() && reply.is_closed() {
                        break;
                    }
                }
                _ => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tun_proto() -> proto::Config {
        proto::Config {
            name: "tun0".into(),
            mtu: 1400,
            ..Default::default()
        }
    }

    #[test]
    fn hray_uplink_flag_parsing_and_bounds() {
        for (entries, want) in [
            (vec![], None),
            (vec![("hray.uplink.kibps", "0")], None),
            (vec![("hray.uplink.kibps", "31")], None),
            (vec![("hray.uplink.kibps", "32769")], None),
            (vec![("hray.uplink.kibps", "abc")], None),
            (vec![("hray.uplink.kibps", " 32")], None),
            (vec![("hray.uplink.kibps", "32")], Some(32)),
            (vec![("HRAY_UPLINK_KIBPS", "32768")], Some(32768)),
            (vec![("xray.hray.uplink.kibps", "1024")], Some(1024)),
            (vec![("XRAY_HRAY_UPLINK_KIBPS", "64")], Some(64)),
            (
                vec![
                    ("xray.hray.uplink.kibps", "1024"),
                    ("hray.uplink.kibps", "64"),
                ],
                Some(64),
            ),
        ] {
            let env: PlatformEnv = entries.into_iter().collect();
            let pacer = HrayUplinkPacer::from_env(&env);
            assert_eq!(pacer.map(|pacer| pacer.kibps), want);
        }
    }

    #[test]
    fn hray_icmp_flag_is_exact_true_and_accepts_aliases() {
        for (entries, want) in [
            (vec![], false),
            (vec![("hray.icmp.reject443", "false")], false),
            (vec![("hray.icmp.reject443", "TRUE")], false),
            (vec![("hray.icmp.reject443", "1")], false),
            (vec![("hray.icmp.reject443", "true")], true),
            (vec![("HRAY_ICMP_REJECT443", "true")], true),
            (vec![("xray.hray.icmp.reject443", "true")], true),
            (vec![("XRAY_HRAY_ICMP_REJECT443", "true")], true),
        ] {
            let env: PlatformEnv = entries.into_iter().collect();
            let config = config(tun_proto(), None, &env).unwrap();
            assert_eq!(config.reject_udp_443, want);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hray_pacer_first_burst_immediate_then_shared_and_captures_cancel() {
        let cancel = CancellationToken::new();
        let pacer = Arc::new(HrayUplinkPacer::new(32));
        let start = Instant::now();
        pacer.acquire(8192, &cancel).await.unwrap();
        assert_eq!(Instant::now(), start);
        pacer.acquire(8192, &cancel).await.unwrap();
        assert_eq!(Instant::now() - start, Duration::from_millis(250));

        let pacer = Arc::new(HrayUplinkPacer::new(32));
        pacer.acquire(8192, &cancel).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let pacer = pacer.clone();
            let cancel = cancel.clone();
            let tx = tx.clone();
            let started = Instant::now();
            tasks.push(tokio::spawn(async move {
                pacer.acquire(8192, &cancel).await.unwrap();
                let _ = tx.send(Instant::now() - started);
            }));
        }
        drop(tx);
        let mut waits = Vec::new();
        while let Some(wait) = rx.recv().await {
            waits.push(wait);
        }
        for task in tasks {
            task.await.unwrap();
        }
        waits.sort();
        assert_eq!(
            waits,
            [Duration::from_millis(250), Duration::from_millis(500)]
        );

        let pacer = Arc::new(HrayUplinkPacer::new(32));
        pacer.acquire(8192, &cancel).await.unwrap();
        let flow_cancel = cancel.child_token();
        let wait_cancel = flow_cancel.clone();
        let wait_pacer = pacer.clone();
        let handle = tokio::spawn(async move { wait_pacer.acquire(8192, &wait_cancel).await });
        tokio::task::yield_now().await;
        assert!(!handle.is_finished());
        let before = Instant::now();
        flow_cancel.cancel();
        assert!(handle.await.unwrap().is_err());
        assert_eq!(Instant::now(), before);
    }
}
