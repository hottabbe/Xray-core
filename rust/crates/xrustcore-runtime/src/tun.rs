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
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, mpsc},
    task::JoinSet,
    time::{Instant, sleep, sleep_until, timeout},
};
use xrustcore_apps::log::Level;
use xrustcore_buf::IdleTimeout;
use xrustcore_core::{CancellationToken, ComponentResult};
use xrustcore_net::Network;
use xrustcore_proto::xray::{app::policy, proxy::tun as proto};
use xrustcore_proxy::{
    Connector, ProxyError,
    udp::{UdpConnector, UdpSession},
};
use xrustcore_transport::PrefixedStream;
#[cfg(unix)]
use xrustcore_tun::NativeTun;
use xrustcore_tun::{
    Config, DEFAULT_UDP_IDLE_TIMEOUT, IncomingDatagram, IncomingTcp, IncomingUdp, InterfaceRef,
    IpDevice, IpPrefix, LARGE_RECEIVE_WINDOW, LARGE_SEND_BUFFER, Reject443Event, Stack, UdpFlow,
};
use xrustcore_util::{PlatformEnv, Uuid};

use crate::{
    SettingsResult,
    config::{connection_idle, downlink_only, handshake, uplink_only},
    dispatch::{Dispatcher, RoutedConnector},
    inbound::{InboundConfig, endpoint},
    log::RuntimeLogger,
    stats::Traffic,
    tun_platform::TunPlatform,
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

#[derive(Clone)]
pub(crate) struct TunInboundConfig {
    #[cfg(windows)]
    pub(crate) windows: xrustcore_tun::platform::windows::WindowsOptions,
    #[cfg(not(windows))]
    pub(crate) name: String,
    pub(crate) mtu: usize,
    pub(crate) addresses: Vec<IpPrefix>,
    pub(crate) user_level: u32,
    pub(crate) idle_timeout: Duration,
    pub(crate) handshake_timeout: Duration,
    pub(crate) uplink_only: Duration,
    pub(crate) downlink_only: Duration,
    pub(crate) reject_udp_443: bool,
    pub(crate) pacer: Option<Arc<HrayUplinkPacer>>,
    pub(crate) admission: Arc<RwLock<Option<TunFlowAdmission>>>,
    pub(crate) tun_fd_env: Option<String>,
    pub(crate) auto_system_routing_table: Vec<IpPrefix>,
    pub(crate) auto_system_dns_to_gateway: bool,
    pub(crate) auto_outbounds_interface: String,
    pub(crate) dns_may_use_system_resolver: bool,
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
    dns_may_use_system_resolver: bool,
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
    let mut auto_system_routing_table = Vec::with_capacity(raw.auto_system_routing_table.len());
    for route in &raw.auto_system_routing_table {
        auto_system_routing_table.push(parse_prefix(route, "autoSystemRoutingTable")?);
    }
    let dns = raw
        .dns
        .iter()
        .map(|server| {
            server
                .parse::<IpAddr>()
                .map_err(|_| format!("TUN: invalid dns address {server:?}: expected an IP literal"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (leaks, blocks_dns) =
        xrustcore_tun::platform::expand_leaks(&raw.auto_system_wfp_block_leak)?;
    if cfg!(windows) {
        if !leaks.is_empty() && auto_system_routing_table.is_empty() {
            return Err(
                "TUN: autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set".into(),
            );
        }
        if blocks_dns && dns.is_empty() {
            return Err("TUN: autoSystemWfpBlockLeak needs dns to be set".into());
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
        #[cfg(windows)]
        windows: xrustcore_tun::platform::windows::WindowsOptions {
            name: raw.name,
            desc: raw.desc,
            guid: raw.guid,
            mtu,
            addresses: addresses.clone(),
            routes: auto_system_routing_table.clone(),
            dns,
            leaks,
            dll: env
                .get_os("xray.wintun.dll")
                .filter(|p| !p.is_empty())
                .map(Into::into),
        },
        #[cfg(not(windows))]
        name: raw.name,
        mtu,
        addresses,
        user_level: raw.user_level,
        idle_timeout: connection_idle(policy, raw.user_level),
        handshake_timeout: handshake(policy, raw.user_level)
            .filter(|duration| !duration.is_zero())
            .unwrap_or(DEFAULT_HANDSHAKE),
        uplink_only: uplink_only(policy, raw.user_level),
        downlink_only: downlink_only(policy, raw.user_level),
        reject_udp_443: hray_flag(env, "hray.icmp.reject443") == Some("true"),
        pacer: HrayUplinkPacer::from_env(env),
        admission: Arc::new(RwLock::new(None)),
        tun_fd_env,
        auto_system_routing_table,
        auto_system_dns_to_gateway: raw.auto_system_dns_to_gateway,
        auto_outbounds_interface: raw.auto_outbounds_interface,
        dns_may_use_system_resolver,
    })
}

fn validate_interface_name(value: &str, field: &str) -> SettingsResult<()> {
    if value
        .chars()
        .any(|ch| ch.is_control() || (!cfg!(windows) && ch.is_whitespace()))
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
    state: tokio::sync::Mutex<PacerState>,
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
            state: tokio::sync::Mutex::new(PacerState {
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
            state.tokens = (state.tokens + elapsed * self.rate).min(PACER_CHUNK as f64);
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
        // Go's limiter reserves bytes in arrival order. Keep the FIFO lock
        // until this read is paid for so a smaller read cannot steal credit.
        // Canceling the wait leaves the credit available to the next reader.
        let mut state = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(pacer_canceled()),
            state = self.state.lock() => state,
        };
        loop {
            self.refill(&mut state, Instant::now());
            if state.tokens >= wanted {
                state.tokens -= wanted;
                return Ok(());
            }
            let wait = Duration::from_secs_f64((wanted - state.tokens) / self.rate);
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
        if me.cancel.is_cancelled() {
            return Poll::Ready(Err(pacer_canceled()));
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
    logger: Arc<RuntimeLogger>,
    stack: Stack,
    device: Arc<dyn IpDevice>,
    platform: TunPlatform,
}

impl TunBinding {
    pub(crate) async fn close(mut self) {
        self.stack.close().await;
        for warning in self.platform.close_device(self.device.as_ref()).await {
            let _ = self
                .logger
                .log(Level::Warning, format_args!("[tun] {warning}"));
        }
    }
}

fn validate_tun_fd_env(value: &str) -> Result<i32, String> {
    let fd: i32 = value
        .parse()
        .map_err(|error| format!("invalid xray.tun.fd {value:?}: {error}"))?;
    if fd < 3 {
        return Err(format!(
            "invalid xray.tun.fd: file descriptor must be >= 3 (got {fd})"
        ));
    }
    Ok(fd)
}

pub(crate) async fn open(
    tag: &str,
    config: &TunInboundConfig,
    attachment: Option<TunAttachment>,
    dispatcher: &Dispatcher,
    logger: &Arc<RuntimeLogger>,
) -> SettingsResult<TunBinding> {
    let inherited_fd = config
        .tun_fd_env
        .as_deref()
        .filter(|_| attachment.is_none())
        .map(validate_tun_fd_env)
        .transpose()
        .map_err(|error| format!("inbound {tag:?}: {error}"))?;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    if inherited_fd.is_some() {
        return Err(format!(
            "inbound {tag:?}: xray.tun.fd requires an attached descriptor via Runtime::attach_tun_fd on this platform"
        )
        .into());
    }
    #[cfg(windows)]
    if attachment.is_some()
        && (!config.windows.routes.is_empty()
            || !config.windows.dns.is_empty()
            || !config.windows.leaks.is_empty())
    {
        return Err(format!(
            "inbound {tag:?}: Windows routes, dns and WFP require a native Wintun adapter"
        )
        .into());
    }
    #[cfg(windows)]
    let mut activated = None;
    #[cfg(not(windows))]
    let activated = None;
    let device: Arc<dyn IpDevice> = match (attachment, inherited_fd) {
        (Some(TunAttachment::Device(device)), _) => device,
        #[cfg(unix)]
        (Some(TunAttachment::Fd(fd)), _) => Arc::new(
            NativeTun::from_owned_fd(fd)
                .map_err(|error| format!("inbound {tag:?}: attached TUN descriptor: {error}"))?,
        ),
        #[cfg(target_os = "linux")]
        (None, Some(fd)) => Arc::new(
            NativeTun::from_inherited_fd(fd, &config.name)
                .map_err(|error| format!("inbound {tag:?}: invalid xray.tun.fd {fd}: {error}"))?,
        ),
        #[cfg(any(
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        ))]
        (None, Some(fd)) => Arc::new(
            NativeTun::from_inherited_fd(fd)
                .map_err(|error| format!("inbound {tag:?}: invalid xray.tun.fd {fd}: {error}"))?,
        ),
        (None, _) => {
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
            {
                let os = if cfg!(target_os = "linux") {
                    "Linux"
                } else {
                    std::env::consts::OS
                };
                Arc::new(
                    NativeTun::create(&config.name, config.mtu, &config.addresses, true).map_err(
                        |error| format!("inbound {tag:?}: could not create {os} TUN: {error}"),
                    )?,
                )
            }
            #[cfg(windows)]
            {
                use xrustcore_tun::platform::windows::WindowsAdapter;
                let options = config.windows.clone();
                let adapter = tokio::task::spawn_blocking(move || WindowsAdapter::open(options))
                    .await?
                    .map_err(|e| format!("inbound {tag:?}: could not open Windows TUN: {e}"))?;
                let interface = adapter.interface_ref()?;
                let platform =
                    TunPlatform::apply(tag, config, Some(interface), dispatcher, logger).await?;
                // Keep the outbound guard with the blocking task even if the
                // caller cancels during IP Helper retries or WFP setup.
                let (tun, platform) =
                    tokio::task::spawn_blocking(move || (adapter.start(), platform)).await?;
                activated = Some(platform);
                Arc::new(tun.map_err(|e| format!("inbound {tag:?}: configuring Windows TUN: {e}"))?)
            }
            #[cfg(not(any(
                windows,
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd"
            )))]
            {
                return Err(format!(
                    "inbound {tag:?}: native TUN creation is not supported on this platform; attach a device with Runtime::attach_tun_device"
                )
                .into());
            }
        }
    };
    if let Some(raw) = &config.tun_fd_env
        && let Err(error) = validate_tun_fd_env(raw)
    {
        device.close().await;
        return Err(format!("inbound {tag:?}: {error}").into());
    }
    let interface: Option<InterfaceRef> = device.interface_ref();
    let mut stack_config = Config::local()
        .mtu(config.mtu)
        // The Go TUN stack runs in Local mode without checksum verification.
        .verify_checksums(false)
        .reject_udp_443(config.reject_udp_443)
        .udp_idle_timeout(if config.idle_timeout.is_zero() {
            DEFAULT_UDP_IDLE_TIMEOUT
        } else {
            config.idle_timeout
        });
    if device.vnet_hdr_len() != 0 {
        stack_config = stack_config
            .receive_window(LARGE_RECEIVE_WINDOW)
            .max_send_buffer(LARGE_SEND_BUFFER)
            .egress_gro(true);
    }
    if let Some(pacer) = &config.pacer {
        let _ = logger.log(
            Level::Debug,
            format_args!("proxy/tun: hray.uplink.pacing kib_per_sec={}", pacer.kibps),
        );
    }
    if config.reject_udp_443 {
        let _ = logger.log(Level::Debug, "proxy/tun: hray.icmp.reject443");
        let log = logger.clone();
        stack_config = stack_config.reject_udp_443_event(Reject443Event::new(move || {
            let _ = log.log(Level::Debug, "proxy/tun: hray.udp443.icmp");
        }));
    }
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
    let platform = if let Some(platform) = activated {
        platform
    } else {
        let inherited_config = inherited_fd.filter(|_| cfg!(target_os = "linux")).map(|_| {
            // Go leaves addresses and routes owned by the inherited Linux
            // interface's creator, while still allowing per-link system DNS.
            let mut config = config.clone();
            config.auto_system_routing_table.clear();
            config
        });
        match TunPlatform::apply(
            tag,
            inherited_config.as_ref().unwrap_or(config),
            interface,
            dispatcher,
            logger,
        )
        .await
        {
            Ok(platform) => platform,
            Err(error) => {
                stack.close().await;
                device.close().await;
                return Err(error);
            }
        }
    };
    Ok(TunBinding {
        logger: logger.clone(),
        stack,
        device,
        platform,
    })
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
    let TunBinding {
        stack,
        device,
        mut platform,
        ..
    } = binding;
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
    for warning in platform.close_device(device.as_ref()).await {
        let _ = logger.log(
            Level::Info,
            format_args!("inbound {:?}: {warning}", inbound.tag),
        );
    }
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
    let trace = crate::dial_debug::optional(&logger);
    let dial = timeout(
        config.handshake_timeout,
        crate::dial_debug::scope_optional(trace.clone(), async {
            crate::dial_debug::emit(&logger, "tun.tcp", "start", "");
            connector
                .connect_with_payload(target, &mut stream, &mut prefix)
                .await
        }),
    )
    .await;
    let outbound = match dial {
        Ok(Ok(outbound)) => {
            crate::dial_debug::emit(&logger, "tun.tcp", "ok", "");
            outbound
        }
        Ok(Err(error)) => {
            crate::dial_debug::emit(&logger, "tun.tcp", "failed", &format!("error={error}"));
            return Err(error);
        }
        Err(_) => {
            if let Some(trace) = trace {
                let last = trace.last_summary();
                let _ = logger.log(
                    Level::Debug,
                    format_args!(
                        "dial stage=tun.tcp status=timeout timeout_ms={} last={last}",
                        config.handshake_timeout.as_millis()
                    ),
                );
            }
            return Err(ProxyError::Timeout("TUN TCP dial"));
        }
    };
    let inbound_stream = PrefixedStream::new(prefix, stream);
    let result = relay_tcp(
        inbound_stream,
        outbound,
        config.idle_timeout,
        config.uplink_only,
        config.downlink_only,
        &cancel,
    )
    .await
    .map_err(ProxyError::Io);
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
    let source = flow.source();
    if !admitted(&config, source, first_destination) {
        let _ = logger.log(
            Level::Debug,
            format_args!(
                "inbound {:?} TUN flow denied {source} -> {first_destination}",
                inbound.tag
            ),
        );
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
    let first = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        datagram = flow.recv() => match datagram {
            Ok(datagram) => datagram,
            Err(_) => return Ok(()),
        },
    };
    connector.inbound_datagram(true, first.data.len());
    let Some(session) = open_udp_target(
        &connector,
        source,
        &first,
        config.handshake_timeout,
        &cancel,
    )
    .await
    else {
        return Ok(());
    };
    if session.supports_target_change() || session.rejection().is_some() {
        relay_udp_flow(
            &flow,
            &connector,
            session.as_ref(),
            first,
            config.idle_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    // Some UDP adapters only expose a fixed-target session. Preserve their
    // existing per-target delivery until they can carry destination metadata.
    let (reply_tx, mut reply_rx) = mpsc::channel(REPLY_QUEUE);
    let mut targets = HashMap::<SocketAddr, mpsc::Sender<Vec<u8>>>::new();
    let mut tasks: JoinSet<()> = JoinSet::new();
    let (sender, receiver) = mpsc::channel(UDP_QUEUE);
    targets.insert(first_destination, sender);
    tasks.spawn(relay_udp_target(
        session,
        first,
        receiver,
        reply_tx.clone(),
        config.idle_timeout,
        cancel.clone(),
    ));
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
            Some((payload, from, destination)) = reply_rx.recv() => {
                let from = udp_reply_source(from, source, destination);
                if flow.send_from(&payload, from).await.is_err() {
                    break;
                }
                connector.inbound_datagram(false, payload.len());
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
                        targets.insert(destination, sender);
                        let connector = connector.clone();
                        let reply = reply_tx.clone();
                        let task_cancel = cancel.clone();
                        let handshake_timeout = config.handshake_timeout;
                        let idle_timeout = config.idle_timeout;
                        tasks.spawn(async move {
                            if let Some(session) = open_udp_target(
                                &connector,
                                source,
                                &datagram,
                                handshake_timeout,
                                &task_cancel,
                            )
                            .await {
                                relay_udp_target(
                                    session, datagram, receiver, reply, idle_timeout, task_cancel,
                                ).await;
                            }
                        });
                    }
                }
                Err(_) => break,
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

fn udp_reply_source(
    from: xrustcore_net::Destination,
    source: SocketAddr,
    fallback: SocketAddr,
) -> SocketAddr {
    // Domain replies carry no IP that can go on the wire. Go falls back to
    // the original target in that case.
    from.socket_addr()
        .map(|from| SocketAddr::new(from.ip().to_canonical(), from.port()))
        .filter(|from| {
            from.port() != 0
                && !from.ip().is_unspecified()
                && xrustcore_tun::ip::addresses_allowed(from.ip(), source.ip())
        })
        .unwrap_or(fallback)
}

async fn open_udp_target(
    connector: &RoutedConnector,
    source: SocketAddr,
    first: &IncomingDatagram,
    handshake_timeout: Duration,
    cancel: &CancellationToken,
) -> Option<Box<dyn UdpSession>> {
    let target = endpoint(Network::Udp, first.destination);
    let logger = connector.logger.clone();
    let trace = crate::dial_debug::optional(&logger);
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            crate::dial_debug::emit(&logger, "tun.udp", "cancelled", "reason=cancel");
            return None;
        }
        result = timeout(
            handshake_timeout,
            crate::dial_debug::scope_optional(trace.clone(), async {
                crate::dial_debug::emit(&logger, "tun.udp", "start", "");
                connector.connect_udp_with_payload(source, target, &first.data).await
            }),
        ) => result,
    };
    match result {
        Ok(Ok(Some(session))) => {
            crate::dial_debug::emit(&logger, "tun.udp", "ok", "");
            Some(session)
        }
        Ok(Ok(None)) => {
            crate::dial_debug::emit(&logger, "tun.udp", "ok", "session=none");
            None
        }
        Ok(Err(error)) => {
            crate::dial_debug::emit(&logger, "tun.udp", "failed", &format!("error={error}"));
            None
        }
        Err(_) => {
            if let Some(trace) = trace {
                let last = trace.last_summary();
                let _ = logger.log(
                    Level::Debug,
                    format_args!(
                        "dial stage=tun.udp status=timeout timeout_ms={} last={last}",
                        handshake_timeout.as_millis()
                    ),
                );
            }
            None
        }
    }
}

async fn relay_udp_flow(
    flow: &UdpFlow,
    connector: &RoutedConnector,
    session: &dyn UdpSession,
    first: IncomingDatagram,
    idle_timeout: Duration,
    cancel: &CancellationToken,
) {
    // The engine uses its default idle timeout for a zero-valued policy;
    // the runtime still treats an explicit zero as immediate expiry.
    if idle_timeout.is_zero() {
        return;
    }
    let uplink = async {
        let mut datagram = first;
        loop {
            let target = endpoint(Network::Udp, datagram.destination);
            if !matches!(
                timeout(idle_timeout, session.send_to(&target, &datagram.data)).await,
                Ok(Ok(()))
            ) {
                break;
            }
            let Ok(next) = flow.recv().await else { break };
            connector.inbound_datagram(true, next.data.len());
            datagram = next;
        }
    };
    let downlink = async {
        let mut buffer = vec![0u8; UDP_BUFFER];
        while let Ok((size, from)) = session.recv_from(&mut buffer).await {
            let from = udp_reply_source(from, flow.source(), flow.destination());
            let payload = &buffer[..size.min(buffer.len())];
            if flow.send_from(payload, from).await.is_err() {
                break;
            }
            connector.inbound_datagram(false, payload.len());
        }
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => (),
        () = uplink => (),
        () = downlink => (),
    }
}

type UdpReply = (Vec<u8>, xrustcore_net::Destination, SocketAddr);

async fn relay_udp_target(
    session: Box<dyn UdpSession>,
    first: IncomingDatagram,
    mut packets: mpsc::Receiver<Vec<u8>>,
    reply: mpsc::Sender<UdpReply>,
    idle_timeout: Duration,
    cancel: CancellationToken,
) {
    let sent = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = timeout(idle_timeout, session.send(&first.data)) => result,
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
                Ok(Ok((size, from))) => {
                    let payload = buffer[..size.min(buffer.len())].to_vec();
                    if reply.try_send((payload, from, first.destination)).is_err() && reply.is_closed() {
                        break;
                    }
                }
                _ => break,
            }
        }
    }
}

struct DirectionBudget {
    state: Mutex<BudgetState>,
    notify: Notify,
}

struct BudgetState {
    timeout: Option<Duration>,
    deadline: Option<Instant>,
}

impl DirectionBudget {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(BudgetState {
                timeout: None,
                deadline: None,
            }),
            notify: Notify::new(),
        })
    }

    /// Arms the remaining direction with Go's `UplinkOnly`/`DownlinkOnly`
    /// inactivity timeout; zero expires immediately.
    fn arm(&self, timeout: Duration) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        state.timeout = Some(timeout);
        state.deadline = Instant::now().checked_add(timeout);
        drop(state);
        self.notify.notify_one();
    }

    fn touch(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(timeout) = state.timeout {
            state.deadline = Instant::now().checked_add(timeout);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .deadline
    }
}

async fn sleep_until_option(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

fn interrupted(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, what)
}

fn timed_out() -> io::Error {
    io::Error::from(io::ErrorKind::TimedOut)
}

async fn copy_direction<R, W>(
    mut reader: R,
    mut writer: W,
    budget: Arc<DirectionBudget>,
    cancel: &CancellationToken,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        if cancel.is_cancelled() {
            return Err(interrupted("TUN relay canceled"));
        }
        let deadline = budget.deadline();
        let read = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(interrupted("TUN relay canceled")),
            () = sleep_until_option(deadline) => return Err(timed_out()),
            () = budget.notify.notified() => continue,
            result = reader.read(&mut buffer) => result,
        };
        let size = match read {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return Ok(total);
            }
            Ok(size) => size,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let deadline = budget.deadline();
        let write = writer.write_all(&buffer[..size]);
        tokio::pin!(write);
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(interrupted("TUN relay canceled")),
            () = sleep_until_option(deadline) => return Err(timed_out()),
            result = &mut write => result?,
        }
        total += size as u64;
        budget.touch();
    }
}

/// Bidirectional TCP copy with Go-compatible policy timers: the shared
/// `connectionIdle` applies while both directions are open; after one
/// direction finishes the remaining direction gets `DownlinkOnly` (uplink
/// finished) or `UplinkOnly` (downlink finished), resetting on activity.
async fn relay_tcp<I, O>(
    inbound: I,
    outbound: O,
    connection_idle: Duration,
    uplink_only_timeout: Duration,
    downlink_only_timeout: Duration,
    cancel: &CancellationToken,
) -> io::Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    if cancel.is_cancelled() {
        return Ok(());
    }
    let inbound = IdleTimeout::new(inbound, connection_idle);
    let (mut inbound_reader, mut inbound_writer) = tokio::io::split(inbound);
    let (mut outbound_reader, mut outbound_writer) = tokio::io::split(outbound);
    let uplink_budget = DirectionBudget::new();
    let downlink_budget = DirectionBudget::new();
    let uplink = copy_direction(
        &mut inbound_reader,
        &mut outbound_writer,
        uplink_budget.clone(),
        cancel,
    );
    let downlink = copy_direction(
        &mut outbound_reader,
        &mut inbound_writer,
        downlink_budget.clone(),
        cancel,
    );
    tokio::pin!(uplink, downlink);
    let (mut uplink_done, mut downlink_done) = (false, false);
    loop {
        if uplink_done && downlink_done {
            break Ok(());
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => break Ok(()),
            result = &mut uplink, if !uplink_done => {
                uplink_done = true;
                match result {
                    Ok(_) => downlink_budget.arm(downlink_only_timeout),
                    Err(error) => break Err(error),
                }
            }
            result = &mut downlink, if !downlink_done => {
                downlink_done = true;
                match result {
                    Ok(_) => uplink_budget.arm(uplink_only_timeout),
                    Err(error) => break Err(error),
                }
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
            let config = config(tun_proto(), None, &env, false).unwrap();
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

    #[tokio::test(start_paused = true)]
    async fn hray_pacer_queues_small_reads_behind_earlier_large_reads() {
        let cancel = CancellationToken::new();
        let pacer = Arc::new(HrayUplinkPacer::new(32));
        pacer.acquire(PACER_CHUNK, &cancel).await.unwrap();
        let start = Instant::now();
        let full = {
            let pacer = pacer.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                pacer.acquire(PACER_CHUNK, &cancel).await.unwrap();
                Instant::now() - start
            })
        };
        sleep(Duration::from_millis(100)).await;
        pacer.acquire(1024, &cancel).await.unwrap();
        assert_eq!(full.await.unwrap(), Duration::from_millis(250));
        let elapsed = Instant::now() - start;
        assert!((Duration::from_millis(281)..=Duration::from_millis(283)).contains(&elapsed));
    }

    #[tokio::test(start_paused = true)]
    async fn hray_udp443_rejects_while_the_tcp_bucket_is_empty() {
        use xrustcore_tun::{
            MemoryTun,
            ip::{PROTO_ICMP, PROTO_UDP, build_ip_packet, parse_ip_packet},
            udp::build_udp_datagram,
        };

        let cancel = CancellationToken::new();
        let pacer = Arc::new(HrayUplinkPacer::new(32));
        pacer.acquire(PACER_CHUNK, &cancel).await.unwrap();
        let start = Instant::now();
        let tcp_wait = tokio::spawn(wait_or_cancel(pacer, PACER_CHUNK, cancel));
        let device = MemoryTun::new(8);
        let stack = Stack::start(Config::local().reject_udp_443(true), device.clone()).unwrap();

        let src = "10.0.0.2".parse().unwrap();
        let dst = "192.0.2.1".parse().unwrap();
        let udp = build_udp_datagram(src, dst, 12345, 443, b"quic").unwrap();
        let packet = build_ip_packet(src, dst, PROTO_UDP, &udp).unwrap();
        for _ in 0..8 {
            device.inject(packet.clone()).await.unwrap();
        }
        for _ in 0..8 {
            let reply = timeout(Duration::from_millis(50), device.recv_outbound())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(parse_ip_packet(&reply).unwrap().protocol, PROTO_ICMP);
        }
        assert_eq!(Instant::now(), start);
        assert!(!tcp_wait.is_finished());
        tcp_wait.await.unwrap().unwrap();
        assert_eq!(Instant::now() - start, Duration::from_millis(250));
        stack.close().await;
    }

    #[test]
    fn tun_fd_env_validation_and_aliases() {
        assert!(
            validate_tun_fd_env("abc")
                .unwrap_err()
                .contains("invalid xray.tun.fd")
        );
        assert!(validate_tun_fd_env("2").unwrap_err().contains(">= 3"));
        assert!(validate_tun_fd_env("-1").unwrap_err().contains(">= 3"));
        assert_eq!(validate_tun_fd_env("3").unwrap(), 3);
        assert_eq!(validate_tun_fd_env("99").unwrap(), 99);
        for key in ["xray.tun.fd", "XRAY_TUN_FD"] {
            let env: PlatformEnv = [(key, "42")].into_iter().collect();
            let config = config(tun_proto(), None, &env, false).unwrap();
            assert_eq!(config.tun_fd_env.as_deref(), Some("42"), "{key}");
        }
        let config = config(tun_proto(), None, &PlatformEnv::default(), false).unwrap();
        assert_eq!(config.tun_fd_env, None);
    }

    #[test]
    fn policy_uplink_and_downlink_only_timeouts_default_and_override() {
        let default = config(tun_proto(), None, &PlatformEnv::default(), false).unwrap();
        assert_eq!(default.uplink_only, Duration::from_secs(1));
        assert_eq!(default.downlink_only, Duration::from_secs(1));

        let mut policy = policy::Config::default();
        policy.level.insert(
            5,
            policy::Policy {
                timeout: Some(policy::policy::Timeout {
                    uplink_only: Some(policy::Second { value: 2 }),
                    downlink_only: Some(policy::Second { value: 0 }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let mut raw = tun_proto();
        raw.user_level = 5;
        let configured = config(raw, Some(&policy), &PlatformEnv::default(), false).unwrap();
        assert_eq!(configured.uplink_only, Duration::from_secs(2));
        assert_eq!(configured.downlink_only, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_connection_idle_is_reset_by_traffic() {
        let cancel = CancellationToken::new();
        let (mut client, inbound) = tokio::io::duplex(256);
        let (outbound, mut peer) = tokio::io::duplex(256);
        let relay = tokio::spawn(async move {
            relay_tcp(
                inbound,
                outbound,
                Duration::from_secs(2),
                Duration::from_secs(1),
                Duration::from_secs(1),
                &cancel,
            )
            .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(1500)).await;
        peer.write_all(b"x").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'x');
        tokio::time::advance(Duration::from_millis(1500)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            relay.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_downlink_only_times_out_after_uplink_finishes() {
        let cancel = CancellationToken::new();
        let (mut client, inbound) = tokio::io::duplex(256);
        let (outbound, mut peer) = tokio::io::duplex(256);
        let token = cancel.clone();
        let relay = tokio::spawn(async move {
            relay_tcp(
                inbound,
                outbound,
                Duration::from_secs(10),
                Duration::from_secs(5),
                Duration::from_secs(1),
                &token,
            )
            .await
        });
        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"hi");
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(900)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let result = relay.await.unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_uplink_only_times_out_after_downlink_finishes_and_activity_resets() {
        let cancel = CancellationToken::new();
        let (mut client, inbound) = tokio::io::duplex(256);
        let (outbound, mut peer) = tokio::io::duplex(256);
        let token = cancel.clone();
        let relay = tokio::spawn(async move {
            relay_tcp(
                inbound,
                outbound,
                Duration::from_secs(10),
                Duration::from_secs(1),
                Duration::from_secs(5),
                &token,
            )
            .await
        });
        peer.write_all(b"hello").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"hello");
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        // Activity in the remaining direction keeps resetting UplinkOnly.
        for _ in 0..2 {
            tokio::time::advance(Duration::from_millis(600)).await;
            client.write_all(b"x").await.unwrap();
            let mut byte = [0u8; 1];
            peer.read_exact(&mut byte).await.unwrap();
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert!(!relay.is_finished());
        }
        tokio::time::advance(Duration::from_millis(1100)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let result = relay.await.unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_closes_cleanly_when_both_directions_finish() {
        let cancel = CancellationToken::new();
        let (mut client, inbound) = tokio::io::duplex(256);
        let (outbound, mut peer) = tokio::io::duplex(256);
        let token = cancel.clone();
        let relay = tokio::spawn(async move {
            relay_tcp(
                inbound,
                outbound,
                Duration::from_secs(10),
                Duration::from_secs(5),
                Duration::from_secs(5),
                &token,
            )
            .await
        });
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"ping");
        peer.write_all(b"pong").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"pong");
        assert!(relay.await.unwrap().is_ok());
    }
}
