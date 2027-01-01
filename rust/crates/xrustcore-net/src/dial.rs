use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd};
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    time::{Instant, sleep_until, timeout},
};
use xrustcore_util::PlatformEnv;

use crate::{
    Address, AddressAttempt, AddressAttempts, Destination, DialDiagnostics, Network, SocketError,
    SocketOptions, TcpKeepAliveConfig,
    socket::{DEFAULT_CONNECT_TIMEOUT, resolve, try_addresses, with_tcp_socket},
};

const FALLBACK_DELAY: Duration = Duration::from_millis(300);
const MIN_ATTEMPT_BUDGET: Duration = Duration::from_secs(2);
const MAX_PARALLEL_ATTEMPTS: usize = 2;

/// Racing policy for a caller-provided DNS result.
#[derive(Clone, Copy, Debug)]
pub struct TcpRace {
    pub prioritize_ipv6: bool,
    pub interleave: u32,
    pub delay: Duration,
    pub concurrency: usize,
}

struct OutboundBinding {
    interface: Option<String>,
    owner: u64,
}

fn outbound_binding_slot() -> &'static RwLock<Option<OutboundBinding>> {
    static SLOT: OnceLock<RwLock<Option<OutboundBinding>>> = OnceLock::new();
    SLOT.get_or_init(|| RwLock::new(None))
}

static NEXT_BINDING_OWNER: AtomicU64 = AtomicU64::new(1);

/// RAII activation of the TUN `autoOutboundsInterface` socket binding.
///
/// While the guard is alive every non-loopback TCP/UDP dial made through
/// [`DialOptions`] binds its socket to the selected interface. Passing `None`
/// marks the binding as unavailable: non-loopback dials then fail instead of
/// leaking out unbound (Go's `iface == nil` controller path). Dropping the
/// guard clears the binding unless another guard replaced it.
pub struct OutboundInterfaceGuard {
    owner: u64,
}

impl OutboundInterfaceGuard {
    /// Refresh a monitored binding without taking ownership away from a
    /// newer TUN inbound. `None` makes non-loopback dials fail closed.
    pub fn update(&self, interface: Option<&str>) {
        let mut slot = outbound_binding_slot()
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(binding) = slot.as_mut()
            && binding.owner == self.owner
        {
            binding.interface = interface.map(str::to_owned);
        }
    }
}

impl Drop for OutboundInterfaceGuard {
    fn drop(&mut self) {
        let mut slot = outbound_binding_slot()
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        if slot
            .as_ref()
            .is_some_and(|binding| binding.owner == self.owner)
        {
            *slot = None;
        }
    }
}

/// Installs the process-wide outbound interface binding for TUN traffic.
pub fn install_outbound_interface(interface: Option<&str>) -> OutboundInterfaceGuard {
    let owner = NEXT_BINDING_OWNER.fetch_add(1, Ordering::Relaxed);
    let mut slot = outbound_binding_slot()
        .write()
        .unwrap_or_else(|poison| poison.into_inner());
    *slot = Some(OutboundBinding {
        interface: interface.map(str::to_owned),
        owner,
    });
    OutboundInterfaceGuard { owner }
}

/// Current outbound interface binding: outer `None` means no TUN binding is
/// installed, `Some(None)` means installed but unavailable (fail closed),
/// `Some(Some(name))` is the bound interface.
pub fn outbound_interface() -> Option<Option<String>> {
    outbound_binding_slot()
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .as_ref()
        .map(|binding| binding.interface.clone())
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ipv4| ipv4.is_loopback())
        }
    }
}

fn outbound_interface_for(ip: IpAddr) -> io::Result<Option<String>> {
    let binding = outbound_binding_slot()
        .read()
        .unwrap_or_else(|poison| poison.into_inner());
    let Some(binding) = binding.as_ref() else {
        return Ok(None);
    };
    if is_loopback_ip(ip) {
        return Ok(None);
    }
    match &binding.interface {
        Some(interface) => Ok(Some(interface.clone())),
        None => Err(io::Error::other("iface not found")),
    }
}

#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_os = "fuchsia")
))]
fn bind_device_fd<S: AsFd>(socket: &S, interface: &str) -> io::Result<()> {
    SockRef::from(socket).bind_device(Some(interface.as_bytes()))
}

#[cfg(not(windows))]
#[cfg(not(all(
    unix,
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "fuchsia",
        target_os = "macos",
        target_os = "freebsd"
    )
)))]
fn bind_device_fd<S>(_socket: &S, interface: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "binding an outbound socket to interface {interface:?} is not supported on this platform"
        ),
    ))
}

#[cfg(unix)]
fn apply_outbound_interface<S: AsFd>(socket: &S, peer: IpAddr) -> io::Result<()> {
    if let Some(interface) = outbound_interface_for(peer)? {
        #[cfg(target_os = "macos")]
        crate::sockopt::bind_interface(&SockRef::from(socket), &interface, peer.is_ipv6())?;
        #[cfg(target_os = "freebsd")]
        {
            // Routing table 1 mirrors the selected interface's physical
            // defaults. SO_SETFIB must precede bind/connect.
            let _ = interface;
            SockRef::from(socket).set_fib(1)?;
        }
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        bind_device_fd(socket, &interface)?;
    }
    Ok(())
}

#[cfg(windows)]
fn apply_outbound_interface(socket: &Socket, peer: IpAddr) -> io::Result<()> {
    if let Some(interface) = outbound_interface_for(peer)? {
        crate::sockopt::bind_interface(&SockRef::from(socket), &interface, peer.is_ipv6())?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn apply_outbound_interface<S>(_socket: &S, peer: IpAddr) -> io::Result<()> {
    if let Some(interface) = outbound_interface_for(peer)? {
        bind_device_fd(_socket, &interface)?;
    }
    Ok(())
}

/// Default TCP dial timeout using the process environment.
pub fn default_dial_timeout() -> Duration {
    default_dial_timeout_with_env(&PlatformEnv::from_process_env())
}

/// Six seconds when [`hray_fast_dial`] is enabled,
/// otherwise sixteen seconds. The dotted spelling takes precedence.
pub fn default_dial_timeout_with_env(env: &PlatformEnv) -> Duration {
    if hray_fast_dial(env) {
        Duration::from_secs(6)
    } else {
        DEFAULT_CONNECT_TIMEOUT
    }
}

/// Hray fast TCP dial budget. Accepts the XRustCore and Go flag names.
pub fn hray_fast_dial(env: &PlatformEnv) -> bool {
    env.get_os("xray.hray.dial.fast")
        .or_else(|| env.get_os("hray.dial.fast"))
        .is_some_and(|value| value == "true")
}

/// Policy for domain lookups. M2 uses the OS resolver for all three variants.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DomainStrategy {
    /// Resolve at the point of opening the socket.
    #[default]
    AsIs,
    /// Reserved for routing integration; currently behaves like `AsIs`.
    IpIfNonMatch,
    /// Reserved for routing integration; currently behaves like `AsIs`.
    IpOnDemand,
}

/// Address family selection, independent of domain strategy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AddressFamilyPreference {
    /// Start with the system resolver's first family.
    #[default]
    System,
    /// Try IPv6 first, with IPv4 fallback.
    PreferIpv6,
    /// Reject IPv6 candidates, including literal IPv6 destinations.
    Ipv4Only,
}

/// System dial options. Each dial owns its socket attempts; dropping the
/// future cancels them. An OS resolver call already in progress may finish in
/// the background, but cannot start socket attempts after cancellation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DialOptions {
    /// Enable TCP Happy Eyeballs (staggered attempts, at most two in flight).
    pub happy_eyeballs: bool,
    /// Total time for DNS and all socket attempts. Zero expires immediately.
    pub connect_timeout: Duration,
    /// Domain lookup policy; M2 always resolves via the OS.
    pub domain_strategy: DomainStrategy,
    /// Address family preference or constraint.
    pub address_family: AddressFamilyPreference,
    /// Local IP to bind with an ephemeral port before connecting.
    pub source_ip: Option<IpAddr>,
    /// Socket options applied before connect/bind (mark, interface, tproxy,
    /// TCP options and keepalive).
    pub socket: SocketOptions,
    /// Validate keepalive and source/interface binding, but let socket option
    /// failures be logged by the system dialer control callback as in Go.
    pub best_effort_socket_options: bool,
    /// Optional structured observer for debug dial diagnostics.
    pub diagnostics: Option<DialDiagnostics>,
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            happy_eyeballs: true,
            connect_timeout: default_dial_timeout(),
            domain_strategy: DomainStrategy::AsIs,
            address_family: AddressFamilyPreference::System,
            source_ip: None,
            socket: SocketOptions::default(),
            best_effort_socket_options: false,
            diagnostics: None,
        }
    }
}

impl DialOptions {
    fn emit(&self, stage: &str, status: &str, detail: &str) {
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.emit(stage, status, detail);
        }
    }
}

/// Dials a TCP stream with the specified overall timeout and default strategy.
pub async fn dial_tcp(dest: &Destination, timeout: Duration) -> Result<TcpStream, SocketError> {
    DialOptions {
        connect_timeout: timeout,
        ..DialOptions::default()
    }
    .dial_tcp(dest)
    .await
}

/// Opens a connected UDP socket using the default dial options.
pub async fn dial_udp(dest: &Destination) -> Result<UdpSocket, SocketError> {
    DialOptions::default().dial_udp(dest).await
}

impl DialOptions {
    /// Dials a TCP stream, returning the first successful attempt.
    pub async fn dial_tcp(&self, dest: &Destination) -> Result<TcpStream, SocketError> {
        let keepalive = match self.configured_keepalive() {
            Ok(keepalive) => keepalive,
            Err(error) => {
                self.emit("options", "failed", &format!("error={error}"));
                return Err(error);
            }
        };
        self.dial_tcp_inner(dest, keepalive, None).await
    }

    /// Race the supplied IPs without resolving the logical destination again.
    pub async fn dial_tcp_candidates(
        &self,
        dest: &Destination,
        candidates: &[IpAddr],
        race: TcpRace,
    ) -> Result<TcpStream, SocketError> {
        let keepalive = match self.configured_keepalive() {
            Ok(keepalive) => keepalive,
            Err(error) => {
                self.emit("options", "failed", &format!("error={error}"));
                return Err(error);
            }
        };
        self.dial_tcp_inner(dest, keepalive, Some((candidates, race)))
            .await
    }

    fn configured_keepalive(&self) -> Result<TcpKeepAliveConfig, SocketError> {
        self.socket
            .dial_keepalive()
            .map_err(|error| SocketError::InvalidOption {
                option: "tcpKeepAliveIdle",
                reason: error.to_string(),
            })
    }

    /// Dials a TCP stream with a caller-supplied keepalive policy.
    pub async fn dial_tcp_with_keepalive(
        &self,
        dest: &Destination,
        keepalive: TcpKeepAliveConfig,
    ) -> Result<TcpStream, SocketError> {
        self.dial_tcp_inner(dest, keepalive, None).await
    }

    fn emit_deadline_timeout(&self, dest: &Destination) {
        self.emit(
            "deadline",
            "timeout",
            &format!(
                "network={} timeout_ms={}",
                dest.network,
                self.connect_timeout.as_millis()
            ),
        );
    }

    async fn dial_tcp_inner(
        &self,
        dest: &Destination,
        keepalive: TcpKeepAliveConfig,
        race: Option<(&[IpAddr], TcpRace)>,
    ) -> Result<TcpStream, SocketError> {
        self.with_deadline(dest, async {
            if let Err(error) = self.validate_socket(Network::Tcp) {
                self.emit("options", "failed", &format!("error={error}"));
                return Err(error);
            }
            let started = Instant::now();
            let (addresses, concurrency, delay) = if let Some((candidates, race)) = race {
                if dest.network != Network::Tcp || dest.port.get() == 0 {
                    let error = SocketError::InvalidEndpoint {
                        destination: dest.clone(),
                        reason: "TCP candidates require a TCP endpoint with a nonzero port",
                    };
                    self.emit("connect", "failed", &format!("error={error}"));
                    return Err(error);
                }
                let addresses = candidates
                    .iter()
                    .map(|&ip| SocketAddr::new(ip.to_canonical(), dest.port.get()))
                    .collect();
                let addresses = self.filter_addresses(dest, Network::Tcp, addresses)?;
                let addresses =
                    interleave_families(addresses, race.prioritize_ipv6, race.interleave);
                (addresses, race.concurrency.max(1), race.delay)
            } else {
                let is_domain = matches!(dest.address, Address::Domain(_));
                if is_domain && self.diagnostics.is_some() {
                    self.emit("resolve", "start", "network=tcp destination=domain");
                }
                let addresses = match self.addresses(dest, Network::Tcp).await {
                    Ok(addresses) => {
                        if is_domain && self.diagnostics.is_some() {
                            self.emit(
                                "resolve",
                                "ok",
                                &format!("network=tcp addresses={}", addresses.len()),
                            );
                        }
                        addresses
                    }
                    Err(error) => {
                        self.emit("resolve", "failed", &format!("error={error}"));
                        return Err(error);
                    }
                };
                let (addresses, concurrency) = if self.happy_eyeballs {
                    (interleave(addresses), MAX_PARALLEL_ATTEMPTS)
                } else {
                    (addresses, 1)
                };
                (addresses, concurrency, FALLBACK_DELAY)
            };
            let budget = self.connect_timeout.saturating_sub(started.elapsed());
            let options = self.clone();
            match tcp_attempts(
                addresses,
                concurrency,
                race.is_none().then_some(budget),
                delay.min(budget),
                move |address| connect_with_keepalive(address, keepalive, options.clone()),
            )
            .await
            {
                Ok(stream) => Ok(stream),
                Err(attempts) => {
                    let error = connect_error(dest, attempts);
                    self.emit("connect", "failed", &format!("network=tcp error={error}"));
                    Err(error)
                }
            }
        })
        .await
    }

    /// Binds the configured source (or a wildcard matching the peer family) and connects the
    /// socket. UDP connect selects a peer; it does not verify reachability.
    pub async fn dial_udp(&self, dest: &Destination) -> Result<UdpSocket, SocketError> {
        self.with_deadline(dest, async {
            if let Err(error) = self.validate_socket(Network::Udp) {
                self.emit("options", "failed", &format!("error={error}"));
                return Err(error);
            }
            let is_domain = matches!(dest.address, Address::Domain(_));
            if is_domain && self.diagnostics.is_some() {
                self.emit("resolve", "start", "network=udp destination=domain");
            }
            let addresses = match self.addresses(dest, Network::Udp).await {
                Ok(addresses) => {
                    if is_domain && self.diagnostics.is_some() {
                        self.emit(
                            "resolve",
                            "ok",
                            &format!("network=udp addresses={}", addresses.len()),
                        );
                    }
                    addresses
                }
                Err(error) => {
                    self.emit("resolve", "failed", &format!("error={error}"));
                    return Err(error);
                }
            };
            let options = self.clone();
            match try_addresses(addresses, move |peer| connect_udp(peer, options.clone())).await {
                Ok(socket) => Ok(socket),
                Err(attempts) => {
                    let error = connect_error(dest, attempts);
                    self.emit("connect", "failed", &format!("network=udp error={error}"));
                    Err(error)
                }
            }
        })
        .await
    }

    /// Bind an unconnected UDP socket using the options and family of the peer.
    pub fn bind_udp_for_peer(&self, peer: SocketAddr) -> io::Result<UdpSocket> {
        self.validate_socket(Network::Udp)
            .map_err(io::Error::other)?;
        self.bind_udp(peer, true)
    }

    fn validate_socket(&self, network: Network) -> Result<(), SocketError> {
        if self.best_effort_socket_options {
            Ok(())
        } else {
            self.socket.validate(network, false, true)
        }
    }

    fn validate_custom_family(&self, network: Network, ipv6: bool) -> Result<(), SocketError> {
        if self.best_effort_socket_options {
            Ok(())
        } else {
            self.socket.validate_custom_family(network, ipv6)
        }
    }

    fn apply_dial_keepalive(
        &self,
        socket: &SockRef<'_>,
        keepalive: TcpKeepAliveConfig,
    ) -> io::Result<()> {
        let result = keepalive.apply(socket);
        if self.best_effort_socket_options
            && let Err(error) = &result
        {
            tracing::info!(%error, "failed to apply TCP keepalive");
            return Ok(());
        }
        result
    }

    fn bind_udp(&self, peer: SocketAddr, separate_families: bool) -> io::Result<UdpSocket> {
        self.validate_custom_family(Network::Udp, peer.is_ipv6())
            .map_err(io::Error::other)?;
        let local = local_addr(self.source_ip, peer)?.unwrap_or_else(|| match peer {
            SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
        });
        let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
        if separate_families && peer.is_ipv6() {
            // A mapped IPv4 source must not bypass the IPv4 source/interface
            // binding or appear under a second key in a packet mask.
            socket.set_only_v6(true)?;
        }
        socket.set_nonblocking(true)?;
        #[cfg(unix)]
        crate::controller::check_dialer(
            socket.as_raw_fd(),
            Network::Udp,
            peer,
            self.diagnostics.as_ref(),
        )?;
        if let Err(error) = apply_outbound_interface(&socket, peer.ip()) {
            self.emit("options", "failed", &format!("error={error}"));
            return Err(error);
        }
        if let Err(error) =
            self.socket
                .apply_outbound(&SockRef::from(&socket), Network::Udp, peer.is_ipv6())
        {
            self.emit("options", "failed", &format!("error={error}"));
            return Err(error);
        }
        socket.bind(&local.into())?;
        let std_socket: std::net::UdpSocket = socket.into();
        UdpSocket::from_std(std_socket)
    }

    async fn addresses(
        &self,
        dest: &Destination,
        network: Network,
    ) -> Result<Vec<SocketAddr>, SocketError> {
        let addresses = match self.domain_strategy {
            DomainStrategy::AsIs | DomainStrategy::IpIfNonMatch | DomainStrategy::IpOnDemand => {
                resolve(dest, network, true).await?
            }
        };
        self.filter_addresses(dest, network, addresses)
    }

    fn filter_addresses(
        &self,
        dest: &Destination,
        network: Network,
        mut addresses: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, SocketError> {
        match self.address_family {
            AddressFamilyPreference::System => {}
            AddressFamilyPreference::PreferIpv6 => addresses.sort_by_key(SocketAddr::is_ipv4),
            AddressFamilyPreference::Ipv4Only => addresses.retain(SocketAddr::is_ipv4),
        }
        if addresses.is_empty() {
            return Err(SocketError::NoAddresses(dest.clone()));
        }
        if let [address] = addresses.as_slice() {
            self.validate_custom_family(network, address.is_ipv6())?;
        }
        Ok(addresses)
    }

    async fn with_deadline<T>(
        &self,
        dest: &Destination,
        operation: impl Future<Output = Result<T, SocketError>>,
    ) -> Result<T, SocketError> {
        let timed_out = || SocketError::TimedOut {
            destination: dest.clone(),
            timeout: self.connect_timeout,
        };
        if self.connect_timeout.is_zero() {
            self.emit_deadline_timeout(dest);
            return Err(timed_out());
        }
        timeout(self.connect_timeout, operation)
            .await
            .map_err(|_| {
                self.emit_deadline_timeout(dest);
                timed_out()
            })?
    }
}

async fn connect_with_keepalive(
    address: SocketAddr,
    keepalive: TcpKeepAliveConfig,
    options: DialOptions,
) -> io::Result<TcpStream> {
    let options = &options;
    options
        .validate_custom_family(Network::Tcp, address.is_ipv6())
        .map_err(io::Error::other)?;
    let socket_options = &options.socket;
    let local = local_addr(options.source_ip, address)?;
    with_tcp_socket(address, socket_options.tcp_mptcp, |socket| async move {
        socket.set_nonblocking(true)?;
        #[cfg(unix)]
        crate::controller::check_dialer(
            socket.as_raw_fd(),
            Network::Tcp,
            address,
            options.diagnostics.as_ref(),
        )?;
        if let Err(error) = apply_outbound_interface(&socket, address.ip()) {
            options.emit("options", "failed", &format!("error={error}"));
            return Err(error);
        }
        let reference = SockRef::from(&socket);
        // Go only reapplies keepalive after the control callback when its
        // dialer policy enables it. A custom option can override the off default.
        if keepalive == TcpKeepAliveConfig::Disabled
            && let Err(error) = options.apply_dial_keepalive(&reference, keepalive)
        {
            options.emit("options", "failed", &format!("error={error}"));
            return Err(error);
        }
        if let Err(error) =
            socket_options.apply_outbound(&reference, Network::Tcp, address.is_ipv6())
        {
            options.emit("options", "failed", &format!("error={error}"));
            return Err(error);
        }
        if keepalive != TcpKeepAliveConfig::Disabled
            && let Err(error) = options.apply_dial_keepalive(&reference, keepalive)
        {
            options.emit("options", "failed", &format!("error={error}"));
            return Err(error);
        }
        options.emit("options", "ok", "order=protect,socket_options,connect");
        if let Some(local) = local {
            socket.bind(&local.into())?;
        }
        let std_stream: std::net::TcpStream = socket.into();
        let socket = TcpSocket::from_std_stream(std_stream);
        options.emit("connect", "start", "transport=tcp");
        let stream = match socket.connect(address).await {
            Ok(stream) => {
                options.emit("connect", "ok", "transport=tcp");
                stream
            }
            Err(error) => {
                options.emit("connect", "failed", &format!("transport=tcp error={error}"));
                return Err(error);
            }
        };
        // Go's net package enables TCP_NODELAY on every TCP connection.
        let _ = stream.set_nodelay(true);
        Ok(stream)
    })
    .await
}

async fn connect_udp(peer: SocketAddr, options: DialOptions) -> io::Result<UdpSocket> {
    options.emit("connect", "start", "transport=udp");
    let socket = match options.bind_udp(peer, false) {
        Ok(socket) => socket,
        Err(error) => {
            options.emit("options", "failed", &format!("error={error}"));
            return Err(error);
        }
    };
    match socket.connect(peer).await {
        Ok(()) => {
            options.emit("connect", "ok", "transport=udp");
            Ok(socket)
        }
        Err(error) => {
            options.emit("connect", "failed", &format!("transport=udp error={error}"));
            Err(error)
        }
    }
}

fn local_addr(source: Option<IpAddr>, peer: SocketAddr) -> io::Result<Option<SocketAddr>> {
    // Go treats AnyIP (0.0.0.0) as no LocalAddr; net.Dial also accepts
    // the IPv6 wildcard for IPv4 TCP candidates.
    let source = source
        .map(|ip| ip.to_canonical())
        .filter(|ip| *ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if let Some(source) = source {
        if source.is_ipv4() != peer.is_ipv4() {
            if source.is_unspecified() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("source address {source} has no suitable address family for {peer}"),
            ));
        }
        return Ok(Some(SocketAddr::new(source, 0)));
    }
    Ok(None)
}

fn connect_error(dest: &Destination, attempts: AddressAttempts) -> SocketError {
    SocketError::AttemptsFailed {
        operation: "connect to",
        destination: dest.clone(),
        attempts,
    }
}

fn interleave(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let v6_first = addresses.first().is_some_and(SocketAddr::is_ipv6);
    interleave_families(addresses, v6_first, 1)
}

fn interleave_families(addresses: Vec<SocketAddr>, v6_first: bool, count: u32) -> Vec<SocketAddr> {
    let (primary, secondary): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|addr| addr.is_ipv6() == v6_first);
    let mut ordered = Vec::with_capacity(primary.len() + secondary.len());
    // Go takes all of the preferred family first when interleave is zero.
    let count = if count == 0 {
        usize::MAX
    } else {
        count as usize
    };
    let mut primary = primary.into_iter();
    let mut secondary = secondary.into_iter();
    while primary.len() != 0 || secondary.len() != 0 {
        ordered.extend(primary.by_ref().take(count));
        ordered.extend(secondary.by_ref().take(count));
    }
    ordered
}

async fn tcp_attempts<T>(
    addresses: Vec<SocketAddr>,
    concurrency: usize,
    budget: Option<Duration>,
    delay: Duration,
    connect: impl AsyncFn(SocketAddr) -> io::Result<T>,
) -> Result<T, AddressAttempts> {
    if addresses.len() == 1 && concurrency >= 1 {
        let address = addresses[0];
        return connect(address)
            .await
            .map_err(|source| AddressAttempts(vec![AddressAttempt { address, source }]));
    }
    let started = Instant::now();
    let mut launch_at = started;
    let mut remaining = addresses.into_iter();
    let mut active = FuturesUnordered::new();
    let mut failures = Vec::new();
    while !active.is_empty() || remaining.len() != 0 {
        tokio::select! {
            biased;
            Some(result) = active.next(), if !active.is_empty() => {
                match result {
                    Ok(stream) => return Ok(stream),
                    Err(error) => failures.push(error),
                }
                // A failed attempt frees a slot without waiting out the delay.
                launch_at = Instant::now();
            }
            () = sleep_until(launch_at), if remaining.len() != 0 && active.len() < concurrency => {
                if let Some(address) = remaining.next() {
                    // Like Go, share the remaining time among candidates, with a
                    // floor for the system resolver's serial fallback. In a
                    // configured race only the outer deadline caps attempts.
                    let share = budget.and_then(|budget| {
                        let left = budget.saturating_sub(started.elapsed());
                        let count = u32::try_from(remaining.len() + 1).unwrap_or(u32::MAX);
                        let share = (left / count).max(MIN_ATTEMPT_BUDGET);
                        (share < left).then_some(share)
                    });
                    let connect = &connect;
                    active.push(async move {
                        let result = if let Some(share) = share {
                            timeout(share, connect(address)).await.map_err(io::Error::from)
                                .and_then(|result| result)
                        } else {
                            connect(address).await
                        };
                        result.map_err(|source| AddressAttempt { address, source })
                    });
                    launch_at = Instant::now() + delay;
                }
            }
        }
    }
    Err(AddressAttempts(failures))
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, future::pending, net::Ipv6Addr};

    use super::*;

    const FIRST: SocketAddr = SocketAddr::new(std::net::IpAddr::V6(Ipv6Addr::LOCALHOST), 80);
    const FALLBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
    const BUDGET: Duration = Duration::from_secs(10);

    struct CountDrop<'a>(&'a Cell<usize>);

    impl Drop for CountDrop<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn fast_dial_requires_exact_true_and_honors_flag_precedence() {
        for (flags, seconds) in [
            (vec![], 16),
            (vec![("xray.hray.dial.fast", "true")], 6),
            (vec![("XRAY_HRAY_DIAL_FAST", "true")], 6),
            (vec![("xray.hray.dial.fast", "TRUE")], 16),
            (vec![("xray.hray.dial.fast", "1")], 16),
            (
                vec![
                    ("xray.hray.dial.fast", "false"),
                    ("XRAY_HRAY_DIAL_FAST", "true"),
                ],
                16,
            ),
        ] {
            let env = flags.into_iter().collect();
            assert_eq!(
                default_dial_timeout_with_env(&env),
                Duration::from_secs(seconds)
            );
        }
    }

    #[test]
    fn interleaves_families_without_reordering_within_a_family() {
        let v6_alt = SocketAddr::new(FIRST.ip(), 81);
        let v4_alt = SocketAddr::new(FALLBACK.ip(), 81);
        let v4_last = SocketAddr::new(FALLBACK.ip(), 82);
        assert_eq!(
            interleave(vec![FIRST, v6_alt, FALLBACK, v4_alt, v4_last]),
            vec![FIRST, FALLBACK, v6_alt, v4_alt, v4_last]
        );
        assert_eq!(
            interleave(vec![FALLBACK, v4_alt, FIRST]),
            vec![FALLBACK, FIRST, v4_alt]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn staggered_winner_drops_pending_loser() -> Result<(), AddressAttempts> {
        let start = Instant::now();
        let drops = Cell::new(0);
        let result = tcp_attempts(
            vec![FIRST, FALLBACK],
            2,
            Some(BUDGET),
            FALLBACK_DELAY,
            async |address| {
                if address == FIRST {
                    assert_eq!(start.elapsed(), Duration::ZERO);
                    let _guard = CountDrop(&drops);
                    pending().await
                } else {
                    assert_eq!(start.elapsed(), FALLBACK_DELAY);
                    Ok(address)
                }
            },
        )
        .await?;
        assert_eq!(result, FALLBACK);
        assert_eq!(drops.get(), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn immediate_failure_accelerates_and_errors_include_each_address() {
        let start = Instant::now();
        let result = tcp_attempts(
            vec![FIRST, FALLBACK],
            2,
            Some(BUDGET),
            FALLBACK_DELAY,
            async |_| {
                assert_eq!(start.elapsed(), Duration::ZERO);
                Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
            },
        )
        .await;
        let errors = result.expect_err("both connections should be refused");
        assert_eq!(
            errors
                .0
                .iter()
                .map(|error| error.address)
                .collect::<Vec<_>>(),
            vec![FIRST, FALLBACK]
        );
        assert!(errors.to_string().contains(&FIRST.to_string()));
        assert!(errors.to_string().contains(&FALLBACK.to_string()));
    }

    #[tokio::test(start_paused = true)]
    async fn serial_dial_shares_timeout_with_later_addresses() -> Result<(), AddressAttempts> {
        let start = Instant::now();
        let result = tcp_attempts(
            vec![FIRST, FALLBACK],
            1,
            Some(BUDGET),
            FALLBACK_DELAY,
            async |address| {
                if address == FIRST {
                    pending().await
                } else {
                    assert_eq!(start.elapsed(), BUDGET / 2);
                    Ok(address)
                }
            },
        )
        .await?;
        assert_eq!(result, FALLBACK);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn total_deadline_closes_attempts_and_caps_concurrency() {
        let dest = Destination {
            network: Network::Tcp,
            address: crate::Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: crate::Port::new(80),
        };
        let deadline = Duration::from_secs(1);
        let options = DialOptions {
            connect_timeout: deadline,
            ..DialOptions::default()
        };
        let start = Instant::now();
        let drops = Cell::new(0);
        let result = options
            .with_deadline(&dest, async {
                tcp_attempts(
                    vec![FIRST, FALLBACK, SocketAddr::new(FIRST.ip(), 81)],
                    MAX_PARALLEL_ATTEMPTS,
                    Some(deadline),
                    FALLBACK_DELAY,
                    async |_| {
                        let _guard = CountDrop(&drops);
                        pending::<io::Result<()>>().await
                    },
                )
                .await
                .map_err(|attempts| connect_error(&dest, attempts))
            })
            .await;
        assert!(matches!(result, Err(SocketError::TimedOut { .. })));
        assert_eq!(start.elapsed(), deadline);
        assert_eq!(drops.get(), 2);
    }

    #[test]
    fn outbound_interface_guard_lifecycle_and_loopback_bypass() {
        let _guard = install_outbound_interface(Some("lo"));
        assert_eq!(outbound_interface(), Some(Some("lo".to_owned())));
        assert_eq!(
            outbound_interface_for(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap(),
            None
        );
        assert_eq!(
            outbound_interface_for("203.0.113.1".parse().unwrap()).unwrap(),
            Some("lo".to_owned())
        );

        // A nested guard replaces the first one; the first drop must not
        // clear the newer binding.
        let first = install_outbound_interface(Some("lo"));
        first.update(Some("en0"));
        assert_eq!(outbound_interface(), Some(Some("en0".into())));
        #[cfg(target_os = "macos")]
        {
            // Exercise the actual pre-connect hook with both socket families
            // while this test owns the process-wide guard. No packets sent.
            first.update(Some("lo0"));
            let index = nix::net::if_::if_nametoindex("lo0").unwrap();
            for kind in [Type::STREAM, Type::DGRAM] {
                let v4 = Socket::new(Domain::IPV4, kind, None).unwrap();
                apply_outbound_interface(&v4, "192.0.2.1".parse().unwrap()).unwrap();
                assert_eq!(v4.device_index_v4().unwrap().unwrap().get(), index);
                let v6 = Socket::new(Domain::IPV6, kind, None).unwrap();
                apply_outbound_interface(&v6, "2001:db8::1".parse().unwrap()).unwrap();
                assert_eq!(v6.device_index_v6().unwrap().unwrap().get(), index);
            }
        }
        let second = install_outbound_interface(None);
        first.update(Some("en1"));
        drop(first);
        assert_eq!(outbound_interface(), Some(None));
        assert!(
            outbound_interface_for("203.0.113.1".parse().unwrap())
                .unwrap_err()
                .to_string()
                .contains("iface not found")
        );
        drop(second);
        assert_eq!(outbound_interface(), None);
    }

    #[cfg(all(
        target_os = "linux",
        any(target_os = "linux", target_os = "android", target_os = "fuchsia")
    ))]
    #[test]
    fn socket_device_binding_uses_so_bindtodevice() {
        let socket = TcpSocket::new_v4().unwrap();
        if let Err(error) = bind_device_fd(&socket, "lo") {
            if error.kind() == io::ErrorKind::PermissionDenied {
                return;
            }
            panic!("bind lo failed: {error}");
        }
        assert_eq!(
            SockRef::from(&socket).device().unwrap(),
            Some(b"lo".to_vec())
        );
        let error = bind_device_fd(&socket, "definitely-missing0").unwrap_err();
        assert!(error.raw_os_error().is_some(), "expected OS error: {error}");
    }

    #[tokio::test(start_paused = true)]
    async fn caller_can_cancel_before_fallback() {
        let drops = Cell::new(0);
        let result = timeout(
            FALLBACK_DELAY / 2,
            tcp_attempts(
                vec![FIRST, FALLBACK],
                2,
                Some(BUDGET),
                FALLBACK_DELAY,
                async |address| {
                    assert_eq!(address, FIRST);
                    let _guard = CountDrop(&drops);
                    pending::<io::Result<()>>().await
                },
            ),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(drops.get(), 1);
    }
}
