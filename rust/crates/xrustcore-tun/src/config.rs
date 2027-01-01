//! Stack configuration, local prefixes and longest-prefix-match routes.

use std::{fmt, net::IpAddr, str::FromStr, sync::Arc, time::Duration};

use crate::{
    error::Error,
    ip::{DEFAULT_FRAGMENT_TIMEOUT, DEFAULT_MAX_FRAGMENTS, DEFAULT_MTU},
};

/// Default receive window when accepting local TUN traffic.
pub const DEFAULT_RECEIVE_WINDOW: usize = 256 * 1024;
/// Receive window for tunnel/remote stacks (matches Go `tcpLargeWindow`).
pub const LARGE_RECEIVE_WINDOW: usize = 1 << 20;
/// Default maximum buffered user writes per TCP connection.
pub const DEFAULT_SEND_BUFFER: usize = 512 * 1024;
/// Default maximum buffered user writes for a remote/large-window connection.
pub const LARGE_SEND_BUFFER: usize = 1 << 20;
/// Default per-UDP-queue datagram limit and byte limit.
pub const DEFAULT_UDP_QUEUE_DATAGRAMS: usize = 1024;
pub const DEFAULT_UDP_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum number of full-cone UDP flows.
pub const DEFAULT_MAX_UDP_FLOWS: usize = 1024;
/// Default maximum established connections waiting for `accept_tcp`/`accept_udp`.
pub const DEFAULT_MAX_ACCEPT_BACKLOG: usize = 256;
/// Default and maximum opening count, above which incoming SYNs are dropped.
pub const DEFAULT_MAX_HANDSHAKES: usize = u16::MAX as usize;
/// Legacy TCP idle setting. The relay owns TCP idle expiry.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Default UDP full-cone flow idle timeout.
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default initial RTO (matches three 100 ms Go ticks).
pub const DEFAULT_RTO_INITIAL: Duration = Duration::from_millis(300);
pub const DEFAULT_RTO_MIN: Duration = DEFAULT_RTO_INITIAL;
pub const DEFAULT_RTO_MAX: Duration = Duration::from_secs(60);
/// Default delayed-ACK timeout.
pub const DEFAULT_DELAYED_ACK: Duration = Duration::from_millis(100);
/// Default TCP linger before a reset when the peer never sends FIN.
pub const DEFAULT_LINGER_TIMEOUT: Duration = Duration::from_secs(30);
/// Default zero-window probe interval.
pub const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// Default SYN retransmission limit.
pub const DEFAULT_SYN_RETRIES: u32 = 5;
/// Legacy established data retry limit; established loss is timed in ticks.
pub const DEFAULT_MAX_RETRANSMITS: u32 = 12;
/// TCP window scale advertised by this stack (matches Go `tcpWindowShift`).
pub const WINDOW_SHIFT: u8 = 5;

/// Hray `hray.udp443.icmp` debug event emitted once for every rejected IPv4
/// UDP/443 packet for which an ICMP port unreachable is attempted.
#[derive(Clone)]
pub struct Reject443Event(Arc<dyn Fn() + Send + Sync>);

impl std::fmt::Debug for Reject443Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reject443Event").finish_non_exhaustive()
    }
}

impl Reject443Event {
    pub fn new(callback: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(callback))
    }

    pub fn emit(&self) {
        (self.0)();
    }
}

/// Stack mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// TUN/WireGuard/MASQUE server side: accepts incoming SYNs/UDP for any
    /// unicast destination, answers echo and dispatches flows.
    Local,
    /// Tunnel/client side: verifies checksums, uses timestamps and a large
    /// window; connections are opened with `dial_tcp`/`dial_udp`.
    Remote,
}

/// An IPv4 or IPv6 prefix, retaining host bits for local interface addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpPrefix {
    address: IpAddr,
    bits: u8,
}

impl IpPrefix {
    /// Creates a prefix, validating the number of bits for the address family.
    pub fn new(address: IpAddr, bits: u8) -> Result<Self, Error> {
        let max = if address.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return Err(Error::Config("invalid prefix length"));
        }
        Ok(Self { address, bits })
    }

    /// A single-host prefix (`/32` or `/128`).
    pub fn host(address: IpAddr) -> Self {
        let bits = if address.is_ipv4() { 32 } else { 128 };
        Self { address, bits }
    }

    pub fn address(self) -> IpAddr {
        self.address
    }

    pub fn bits(self) -> u8 {
        self.bits
    }

    /// Returns true when `ip` is inside this prefix.
    pub fn contains(self, ip: IpAddr) -> bool {
        if ip.is_ipv4() != self.address.is_ipv4() {
            return false;
        }
        match (self.address, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.bits))
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.bits))
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.bits)
    }
}

impl FromStr for IpPrefix {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || Error::Config("expected IPv4 or IPv6 CIDR");
        let (ip, bits) = s.split_once('/').ok_or_else(invalid)?;
        if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let bits = bits.parse::<u8>().map_err(|_| invalid())?;
        Self::new(ip.parse().map_err(|_| invalid())?, bits)
    }
}

/// A route entry: destination prefix and optional source address selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub prefix: IpPrefix,
    /// Local address to use as source for destinations matched by this route.
    pub source: Option<IpAddr>,
}

impl Route {
    pub fn new(prefix: IpPrefix) -> Self {
        Self {
            prefix,
            source: None,
        }
    }

    pub fn via_source(mut self, source: IpAddr) -> Self {
        self.source = Some(source);
        self
    }
}

/// Stack configuration. Build with [`Config::local`] or [`Config::remote`] and
/// the chainable setters.
#[derive(Clone, Debug)]
pub struct Config {
    pub mtu: usize,
    pub mode: Mode,
    /// Local interface addresses (with their prefixes). Needed for dialing and
    /// for matching UDP sockets / ICMP echo in dial-only mode.
    pub local_addresses: Vec<IpPrefix>,
    /// Longest-prefix-match routes. Empty means "all destinations allowed"
    /// with source chosen from `local_addresses`.
    pub routes: Vec<Route>,
    /// Accept incoming TCP connections and UDP full-cone flows. Defaults to
    /// true in `Local` mode and false in `Remote` mode.
    pub accept_incoming: bool,
    pub verify_checksums: bool,
    pub timestamps: bool,
    pub receive_window: usize,
    pub max_send_buffer: usize,
    pub max_udp_queue: usize,
    pub max_udp_queue_bytes: usize,
    pub max_udp_flows: usize,
    pub max_fragments: usize,
    pub fragment_timeout: Duration,
    /// Drop new incoming SYNs when this many opens are pending (both
    /// directions combined). Values above the Go ceiling are capped.
    pub max_handshakes: usize,
    pub max_accept_backlog: usize,
    /// Retained for callers that pass relay settings through to the stack.
    /// The TCP engine does not enforce idle expiry.
    pub idle_timeout: Option<Duration>,
    pub udp_idle_timeout: Duration,
    /// Optional idle expiry for dialed UDP sockets (default: never expire; the
    /// caller owns the socket lifetime, as in Go).
    pub udp_socket_idle_timeout: Option<Duration>,
    pub rto_initial: Duration,
    pub rto_min: Duration,
    pub rto_max: Duration,
    pub syn_retries: u32,
    /// Legacy setting. Established connections use the Go loss budget.
    pub max_retransmits: u32,
    pub delayed_ack: Duration,
    pub linger_timeout: Duration,
    pub probe_interval: Duration,
    pub keepalive: Option<Duration>,
    /// Hray `hray.icmp.reject443`: drop accepted UDP/443 and answer ICMPv4
    /// port unreachable.
    pub reject_udp_443: bool,
    /// Optional debug event hook invoked when `reject_udp_443` rejects an
    /// IPv4 packet (and attempts to send ICMP).
    pub reject_udp_443_event: Option<Reject443Event>,
    /// Answer packets to a closed UDP port on a local address with ICMP port
    /// unreachable (enabled by default).
    pub icmp_port_unreachable: bool,
    /// Fixed PRNG seed for deterministic tests (ISNs, ephemeral ports, IP IDs,
    /// timestamp bases). When `None`, OS randomness seeds the generator.
    pub random_seed: Option<u64>,
    /// Optional egress GRO coalescing on a virtio-net (`IFF_VNET_HDR`) device.
    /// Disabled by default; when enabled, the async writer batches adjacent
    /// TCP/UDP packets of the same flow into GSO superpackets carrying a
    /// `NEEDS_CSUM` virtio header. Ignored for raw devices.
    pub egress_gro: bool,
}

impl Config {
    /// Local/TUN/server defaults: accepts incoming TCP and UDP, 1500-byte MTU,
    /// 256 KiB receive window, no TCP timestamps, checksums verified.
    pub fn local() -> Self {
        Self {
            mtu: DEFAULT_MTU,
            mode: Mode::Local,
            local_addresses: Vec::new(),
            routes: Vec::new(),
            accept_incoming: true,
            verify_checksums: true,
            timestamps: false,
            receive_window: DEFAULT_RECEIVE_WINDOW,
            max_send_buffer: DEFAULT_SEND_BUFFER,
            max_udp_queue: DEFAULT_UDP_QUEUE_DATAGRAMS,
            max_udp_queue_bytes: DEFAULT_UDP_QUEUE_BYTES,
            max_udp_flows: DEFAULT_MAX_UDP_FLOWS,
            max_fragments: DEFAULT_MAX_FRAGMENTS,
            fragment_timeout: DEFAULT_FRAGMENT_TIMEOUT,
            max_handshakes: DEFAULT_MAX_HANDSHAKES,
            max_accept_backlog: DEFAULT_MAX_ACCEPT_BACKLOG,
            idle_timeout: None,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            udp_socket_idle_timeout: None,
            rto_initial: DEFAULT_RTO_INITIAL,
            rto_min: DEFAULT_RTO_MIN,
            rto_max: DEFAULT_RTO_MAX,
            syn_retries: DEFAULT_SYN_RETRIES,
            max_retransmits: DEFAULT_MAX_RETRANSMITS,
            delayed_ack: DEFAULT_DELAYED_ACK,
            linger_timeout: DEFAULT_LINGER_TIMEOUT,
            probe_interval: DEFAULT_PROBE_INTERVAL,
            keepalive: None,
            reject_udp_443: false,
            reject_udp_443_event: None,
            icmp_port_unreachable: true,
            random_seed: None,
            egress_gro: false,
        }
    }

    /// Remote/tunnel/client defaults: incoming connections disabled by default
    /// (`accept_incoming(false)` can re-enable them for WireGuard/MASQUE
    /// servers), 1 MiB window, TCP timestamps and checksum verification on.
    /// Unbound UDP ports are silent, as in Go's dial-only stack.
    pub fn remote() -> Self {
        let mut config = Self::local();
        config.mode = Mode::Remote;
        config.accept_incoming = false;
        config.timestamps = true;
        config.icmp_port_unreachable = false;
        config.receive_window = LARGE_RECEIVE_WINDOW;
        config.max_send_buffer = LARGE_SEND_BUFFER;
        config
    }

    pub fn mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }

    pub fn mode(mut self, mode: Mode) -> Self {
        self.mode = mode;
        self
    }

    pub fn address(mut self, address: IpAddr) -> Self {
        self.local_addresses.push(IpPrefix::host(address));
        self
    }

    pub fn address_prefix(mut self, prefix: IpPrefix) -> Self {
        self.local_addresses.push(prefix);
        self
    }

    pub fn route(mut self, route: Route) -> Self {
        self.routes.push(route);
        self
    }

    pub fn accept_incoming(mut self, accept: bool) -> Self {
        self.accept_incoming = accept;
        self
    }

    pub fn verify_checksums(mut self, verify: bool) -> Self {
        self.verify_checksums = verify;
        self
    }

    pub fn timestamps(mut self, enabled: bool) -> Self {
        self.timestamps = enabled;
        self
    }

    pub fn receive_window(mut self, window: usize) -> Self {
        self.receive_window = window;
        self
    }

    pub fn max_send_buffer(mut self, buffer: usize) -> Self {
        self.max_send_buffer = buffer;
        self
    }

    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    pub fn udp_idle_timeout(mut self, timeout: Duration) -> Self {
        self.udp_idle_timeout = timeout;
        self
    }

    pub fn udp_socket_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.udp_socket_idle_timeout = timeout;
        self
    }

    pub fn rto_initial(mut self, rto: Duration) -> Self {
        self.rto_initial = rto;
        self
    }

    pub fn rto_min(mut self, rto: Duration) -> Self {
        self.rto_min = rto;
        self
    }

    pub fn rto_max(mut self, rto: Duration) -> Self {
        self.rto_max = rto;
        self
    }

    pub fn syn_retries(mut self, retries: u32) -> Self {
        self.syn_retries = retries;
        self
    }

    pub fn max_retransmits(mut self, retries: u32) -> Self {
        self.max_retransmits = retries;
        self
    }

    pub fn delayed_ack(mut self, delay: Duration) -> Self {
        self.delayed_ack = delay;
        self
    }

    pub fn linger_timeout(mut self, timeout: Duration) -> Self {
        self.linger_timeout = timeout;
        self
    }

    pub fn probe_interval(mut self, interval: Duration) -> Self {
        self.probe_interval = interval;
        self
    }

    pub fn keepalive(mut self, interval: Option<Duration>) -> Self {
        self.keepalive = interval;
        self
    }

    pub fn reject_udp_443(mut self, reject: bool) -> Self {
        self.reject_udp_443 = reject;
        self
    }

    pub fn reject_udp_443_event(mut self, event: Reject443Event) -> Self {
        self.reject_udp_443_event = Some(event);
        self
    }

    pub fn icmp_port_unreachable(mut self, enabled: bool) -> Self {
        self.icmp_port_unreachable = enabled;
        self
    }

    pub fn max_udp_flows(mut self, flows: usize) -> Self {
        self.max_udp_flows = flows;
        self
    }

    pub fn max_accept_backlog(mut self, backlog: usize) -> Self {
        self.max_accept_backlog = backlog;
        self
    }

    pub fn max_handshakes(mut self, handshakes: usize) -> Self {
        self.max_handshakes = handshakes;
        self
    }

    pub fn max_fragments(mut self, fragments: usize) -> Self {
        self.max_fragments = fragments;
        self
    }

    pub fn fragment_timeout(mut self, timeout: Duration) -> Self {
        self.fragment_timeout = timeout;
        self
    }

    pub fn max_udp_queue(mut self, datagrams: usize) -> Self {
        self.max_udp_queue = datagrams;
        self
    }

    pub fn max_udp_queue_bytes(mut self, bytes: usize) -> Self {
        self.max_udp_queue_bytes = bytes;
        self
    }

    pub fn seed(mut self, seed: u64) -> Self {
        self.random_seed = Some(seed);
        self
    }

    /// Enables optional egress GRO coalescing for virtio-net devices.
    pub fn egress_gro(mut self, enabled: bool) -> Self {
        self.egress_gro = enabled;
        self
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), Error> {
        if !(68..=65535).contains(&self.mtu) {
            return Err(Error::Config("MTU must be in 68..=65535"));
        }
        if self.receive_window == 0 || self.receive_window > 16 * 1024 * 1024 {
            return Err(Error::Config("receive window must be in 1..=16MiB"));
        }
        if self.receive_window > 0x7fff_ffff {
            return Err(Error::Config("receive window is too large"));
        }
        if self.max_send_buffer == 0 || self.max_send_buffer > 16 * 1024 * 1024 {
            return Err(Error::Config("send buffer must be in 1..=16MiB"));
        }
        if self.max_udp_queue == 0 || self.max_udp_flows == 0 {
            return Err(Error::Config("UDP limits must be positive"));
        }
        if self.max_udp_queue_bytes == 0 {
            return Err(Error::Config("UDP byte limit must be positive"));
        }
        if self.max_fragments == 0 || self.max_handshakes == 0 || self.max_accept_backlog == 0 {
            return Err(Error::Config("packet/connection limits must be positive"));
        }
        if self.rto_initial.is_zero()
            || self.rto_min.is_zero()
            || self.rto_max < self.rto_min
            || self.delayed_ack.is_zero()
            || self.probe_interval.is_zero()
            || self.udp_idle_timeout.is_zero()
        {
            return Err(Error::Config("invalid timer configuration"));
        }
        if self.linger_timeout.is_zero() || self.fragment_timeout.is_zero() {
            return Err(Error::Config("invalid timeout configuration"));
        }
        if self.local_addresses.iter().any(|p| {
            let address = p.address();
            address.is_unspecified() || address.is_loopback() || address.is_multicast()
        }) {
            return Err(Error::Config("invalid local address"));
        }
        let mut seen = Vec::new();
        for prefix in &self.local_addresses {
            if seen.contains(&prefix.address()) {
                return Err(Error::Config("duplicate local address"));
            }
            seen.push(prefix.address());
        }
        let mut route_count = 0usize;
        for route in &self.routes {
            route_count += 1;
            if route_count > 4096 {
                return Err(Error::Config("too many routes"));
            }
            if let Some(source) = route.source {
                if source.is_ipv4() != route.prefix.address().is_ipv4() {
                    return Err(Error::Config("route source family mismatch"));
                }
                if !seen.contains(&source) {
                    return Err(Error::Config("route source is not a local address"));
                }
            } else if !self
                .local_addresses
                .iter()
                .any(|prefix| prefix.address().is_ipv4() == route.prefix.address().is_ipv4())
            {
                return Err(Error::Config("route has no local address of its family"));
            }
        }
        Ok(())
    }

    /// Longest-prefix-match route lookup. An exact prefix length ties to the
    /// last matching entry.
    pub fn lookup_route(&self, destination: IpAddr) -> Option<&Route> {
        let mut best: Option<(&Route, u8)> = None;
        for route in &self.routes {
            if route.prefix.contains(destination) {
                let bits = route.prefix.bits();
                if best.is_none_or(|(_, best_bits)| bits >= best_bits) {
                    best = Some((route, bits));
                }
            }
        }
        best.map(|(route, _)| route)
    }

    /// Selects the local source address for a destination, honoring LPM
    /// routes. Returns `NoRoute` when routes are configured and none match,
    /// and `NoAddress` when no local address of the family exists.
    pub fn source_for(&self, destination: IpAddr) -> Result<IpAddr, Error> {
        if self
            .local_addresses
            .iter()
            .any(|p| p.address() == destination)
        {
            return Err(Error::Loop);
        }
        if !self.routes.is_empty() {
            let route = self.lookup_route(destination).ok_or(Error::NoRoute)?;
            if let Some(source) = route.source {
                return Ok(source);
            }
        }
        self.local_addresses
            .iter()
            .map(|p| p.address())
            .find(|address| address.is_ipv4() == destination.is_ipv4())
            .ok_or(Error::NoAddress)
    }

    pub fn is_local_address(&self, address: IpAddr) -> bool {
        self.local_addresses
            .iter()
            .any(|prefix| prefix.address() == address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_lpm() {
        let prefix: IpPrefix = "10.0.0.2/24".parse().unwrap();
        assert_eq!(prefix.to_string(), "10.0.0.2/24");
        assert!(prefix.contains("10.0.0.99".parse().unwrap()));
        assert!(!prefix.contains("10.0.1.1".parse().unwrap()));
        assert!(!prefix.contains("fd00::1".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<IpPrefix>().is_err());
        assert!("fd00::/129".parse::<IpPrefix>().is_err());
        assert!("10.0.0.0".parse::<IpPrefix>().is_err());
        assert!("10.0.0.0/x".parse::<IpPrefix>().is_err());

        let config = Config::local()
            .address("10.0.0.2".parse().unwrap())
            .address("10.0.0.3".parse().unwrap())
            .address("fd00::2".parse().unwrap())
            .route(Route::new("10.0.0.0/8".parse().unwrap()))
            .route(
                Route::new("10.1.0.0/16".parse().unwrap()).via_source("10.0.0.3".parse().unwrap()),
            )
            .route(
                Route::new("10.1.2.0/24".parse().unwrap()).via_source("10.0.0.2".parse().unwrap()),
            );
        assert_eq!(
            config.source_for("10.9.9.9".parse().unwrap()),
            Ok("10.0.0.2".parse().unwrap())
        );
        assert_eq!(
            config.source_for("10.1.9.9".parse().unwrap()),
            Ok("10.0.0.3".parse().unwrap())
        );
        assert_eq!(
            config.source_for("10.1.2.9".parse().unwrap()),
            Ok("10.0.0.2".parse().unwrap())
        );
        assert_eq!(
            config.source_for("192.168.0.1".parse().unwrap()),
            Err(Error::NoRoute)
        );
        assert_eq!(
            config.source_for("fd00::2".parse().unwrap()),
            Err(Error::Loop)
        );
        assert_eq!(
            config.source_for("fd00::9".parse().unwrap()),
            Err(Error::NoRoute)
        );
        assert_eq!(
            Config::local()
                .address("10.0.0.2".parse().unwrap())
                .source_for("fd00::9".parse().unwrap()),
            Err(Error::NoAddress)
        );
        assert_eq!(
            config.source_for("10.0.0.2".parse().unwrap()),
            Err(Error::Loop)
        );
        // Tie on equal prefix length: last route wins.
        let tie = Config::local()
            .address("10.0.0.2".parse().unwrap())
            .address("10.0.0.3".parse().unwrap())
            .route(
                Route::new("10.0.0.0/8".parse().unwrap()).via_source("10.0.0.2".parse().unwrap()),
            )
            .route(
                Route::new("10.0.0.0/8".parse().unwrap()).via_source("10.0.0.3".parse().unwrap()),
            );
        assert_eq!(
            tie.source_for("10.1.1.1".parse().unwrap()),
            Ok("10.0.0.3".parse().unwrap())
        );
    }

    #[test]
    fn validation_rejects_bad_config() {
        assert!(Config::local().mtu(67).validate().is_err());
        assert!(Config::local().mtu(65536).validate().is_err());
        assert!(Config::local().receive_window(0).validate().is_err());
        assert!(
            Config::local()
                .address("10.0.0.1".parse().unwrap())
                .address("10.0.0.1".parse().unwrap())
                .validate()
                .is_err()
        );
        assert!(
            Config::local()
                .route(Route::new("10.0.0.0/8".parse().unwrap()))
                .validate()
                .is_err()
        );
        let good = Config::remote()
            .address_prefix("fd00::2/64".parse().unwrap())
            .route(Route::new("fd00::/8".parse().unwrap()));
        assert!(good.validate().is_ok());
    }
}
