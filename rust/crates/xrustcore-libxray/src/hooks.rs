//! Safe registration state and native runtime hooks.
//!
//! The public registration functions keep the Java/C callback objects alive
//! and translate them into the process-wide hooks used by `xrustcore-net`,
//! `xrustcore-dns` and the runtime TUN attachment path.

#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    future::Future,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};
use xrustcore_core::async_trait;
use xrustcore_dns::{
    DnsClient, DnsClientConfig, DnsDatagram, DnsStream, DomainStrategy, NameServer,
    UpstreamDispatcher,
};
use xrustcore_net::{
    Address, Destination, Network, Port, ProcessFinder as CoreProcessFinder, SocketController,
    SystemResolver,
};

/// Duplicates an application-owned TUN descriptor for a runtime inbound.
#[cfg(unix)]
pub trait TunFdProvider: Send + Sync {
    fn duplicate_tun_fd(&self, raw_fd: i32) -> Result<OwnedFd, String>;
}

/// Android `VpnService.protect` style callback.
pub type ProtectFd = Arc<dyn Fn(i32) -> bool + Send + Sync>;

/// Process lookup callback returning a UID (or `-1`).
pub type ProcessFindCallback = Arc<dyn Fn(&str, &str, u16, &str, u16) -> i64 + Send + Sync>;

#[derive(Default)]
struct HookState {
    dialer_controller: Option<ProtectFd>,
    listener_controller: Option<ProtectFd>,
    process_finder: Option<ProcessFindCallback>,
    process_finder_sdk_version: i32,
    previous_resolver: Option<Option<Arc<dyn SystemResolver>>>,
    #[cfg(unix)]
    tun_fd_provider: Option<Arc<dyn TunFdProvider>>,
}

fn state() -> &'static Mutex<HookState> {
    static STATE: OnceLock<Mutex<HookState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(HookState::default()))
}

fn with_state<R>(f: impl FnOnce(&mut HookState) -> R) -> R {
    let mut guard = state().lock().unwrap_or_else(|error| error.into_inner());
    f(&mut guard)
}

#[cfg(unix)]
pub fn set_tun_fd_provider(provider: Option<Arc<dyn TunFdProvider>>) {
    with_state(|state| state.tun_fd_provider = provider);
}

#[cfg(unix)]
pub(crate) fn tun_fd_provider() -> Option<Arc<dyn TunFdProvider>> {
    with_state(|state| state.tun_fd_provider.clone())
}

pub fn register_dialer_controller(controller: Option<ProtectFd>) {
    // Publish the stored callback and the process-wide network hook as one
    // serialized update so concurrent registrations cannot leave the two views
    // pointing at different controllers.
    with_state(|state| {
        state.dialer_controller = controller.clone();
        let socket_controller: Option<SocketController> = controller.map(|protect| {
            Arc::new(move |fd, _network: Network, _address: SocketAddr| protect(fd))
                as SocketController
        });
        xrustcore_net::set_dialer_controller(socket_controller);
    });
}

pub fn register_listener_controller(controller: Option<ProtectFd>) {
    with_state(|state| {
        state.listener_controller = controller.clone();
        let socket_controller: Option<SocketController> = controller.map(|protect| {
            Arc::new(move |fd, _network: Network, _address: SocketAddr| protect(fd))
                as SocketController
        });
        xrustcore_net::set_listener_controller(socket_controller);
    });
}

struct ProcessFinderAdapter(ProcessFindCallback);

impl CoreProcessFinder for ProcessFinderAdapter {
    fn find_process(
        &self,
        network: &str,
        src_ip: &str,
        src_port: u16,
        dest_ip: &str,
        dest_port: u16,
    ) -> i64 {
        (self.0)(network, src_ip, src_port, dest_ip, dest_port)
    }
}

pub fn register_process_finder(finder: Option<ProcessFindCallback>, sdk_version: i32) {
    with_state(|state| {
        state.process_finder = finder.clone();
        state.process_finder_sdk_version = sdk_version;
        let finder: Option<Arc<dyn CoreProcessFinder>> = finder
            .map(|callback| Arc::new(ProcessFinderAdapter(callback)) as Arc<dyn CoreProcessFinder>);
        xrustcore_net::set_process_finder(finder, sdk_version);
    });
}

pub fn set_dns(controller: ProtectFd, server: &str) -> Result<(), String> {
    let resolver = build_dns_resolver(server, controller)?;
    with_state(|state| {
        if state.previous_resolver.is_none() {
            state.previous_resolver = Some(xrustcore_net::system_resolver());
        }
        xrustcore_net::set_system_resolver(Some(resolver));
    });
    Ok(())
}

pub fn reset_dns() {
    with_state(|state| {
        if let Some(previous) = state.previous_resolver.take() {
            xrustcore_net::set_system_resolver(previous);
        }
    });
}

struct ServerZone {
    ip: Ipv6Addr,
    port: u16,
    zone: String,
}

struct ProtectedDnsDispatcher {
    protect: ProtectFd,
    server_zone: Option<ServerZone>,
}

#[cfg(unix)]
fn protect_socket<S: std::os::fd::AsRawFd>(socket: &S, protect: &ProtectFd) -> io::Result<()> {
    if protect(socket.as_raw_fd()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protect DNS connection failed",
        ))
    }
}

#[cfg(not(unix))]
fn protect_socket<S>(_socket: &S, _protect: &ProtectFd) -> io::Result<()> {
    Ok(())
}

impl ProtectedDnsDispatcher {
    fn destination_socket_addr(&self, target: &Destination) -> io::Result<SocketAddr> {
        let ip = match target.address {
            Address::Ipv4(ip) => IpAddr::V4(ip),
            Address::Ipv6(ip) => IpAddr::V6(ip),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DNS upstream must use an IP endpoint",
                ));
            }
        };
        let port = target.port.get();
        if let (IpAddr::V6(ip), Some(server)) = (ip, self.server_zone.as_ref())
            && server.ip == ip
            && server.port == port
        {
            // Zones are resolved lazily so set_dns accepts the same server
            // strings as Go's validation; an unknown interface fails the
            // lookup with a descriptive I/O error instead of registration.
            let scope_id = resolve_ipv6_zone(&server.zone).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "DNS server [{}%{}]:{}: {error}",
                        server.ip, server.zone, server.port
                    ),
                )
            })?;
            return Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)));
        }
        Ok(SocketAddr::new(ip, port))
    }
}

#[async_trait]
impl UpstreamDispatcher for ProtectedDnsDispatcher {
    async fn tcp(
        &self,
        _tag: &str,
        _protocol: &str,
        target: Destination,
    ) -> io::Result<Box<dyn DnsStream>> {
        let peer = self.destination_socket_addr(&target)?;
        let socket = match peer {
            SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
            SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
        };
        protect_socket(&socket, &self.protect)?;
        let stream = socket.connect(peer).await?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn udp(&self, _tag: &str, target: Destination) -> io::Result<Box<dyn DnsDatagram>> {
        let peer = self.destination_socket_addr(&target)?;
        let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        protect_socket(&socket, &self.protect)?;
        let local = match peer {
            SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
        };
        socket.bind(&local.into())?;
        socket.connect(&peer.into())?;
        let std_socket: std::net::UdpSocket = socket.into();
        let socket = tokio::net::UdpSocket::from_std(std_socket)?;
        Ok(Box::new(socket))
    }
}

struct DnsSystemResolver {
    client: Arc<DnsClient>,
}

impl SystemResolver for DnsSystemResolver {
    fn lookup(
        &self,
        host: String,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        let client = self.client.clone();
        Box::pin(async move {
            let addresses = client
                .resolve_ip(&host)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            let addresses: Vec<SocketAddr> = addresses
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            if addresses.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("lookup {host}: no such host"),
                ))
            } else {
                Ok(addresses)
            }
        })
    }
}

fn build_dns_resolver(server: &str, protect: ProtectFd) -> Result<Arc<dyn SystemResolver>, String> {
    build_dns_resolver_with_hosts(server, protect, load_system_hosts())
}

fn build_dns_resolver_with_hosts(
    server: &str,
    protect: ProtectFd,
    hosts: HashMap<String, Vec<IpAddr>>,
) -> Result<Arc<dyn SystemResolver>, String> {
    let spec = parse_dns_server(server)?;
    let destination = Destination::new(Network::Udp, Address::from(spec.ip), Port::new(spec.port))
        .map_err(|error| format!("invalid DNS server {server:?}: {error}"))?;
    let mut nameserver = NameServer::new(destination.clone());
    nameserver.timeout = Duration::from_secs(5);
    let server_zone = match (&destination.address, spec.zone) {
        (Address::Ipv6(ip), Some(zone)) => Some(ServerZone {
            ip: *ip,
            port: spec.port,
            zone,
        }),
        _ => None,
    };
    let client = DnsClient::with_upstream_dispatcher(
        DnsClientConfig {
            name_servers: vec![nameserver],
            hosts,
            strategy: DomainStrategy::UseIP,
            ..DnsClientConfig::default()
        },
        Arc::new(ProtectedDnsDispatcher {
            protect,
            server_zone,
        }),
    )
    .map_err(|error| error.to_string())?;
    Ok(Arc::new(DnsSystemResolver {
        client: Arc::new(client),
    }))
}

/// Probes the Hray Route12 cutoff path with the installed dialer controller
/// and resolver. Returns `false` for invalid input, missing Route12 settings,
/// timeout, or any transport failure.
pub fn probe_hray_route12(address: &str, port: i32, stream_json: &str) -> bool {
    if address.is_empty() || !(1..=65535).contains(&port) {
        return false;
    }
    let Ok(stream_settings) = serde_json::from_str::<serde_json::Value>(stream_json) else {
        return false;
    };
    let Ok(config) =
        xrustcore_config::build_config(&xrustcore_config::ConfigValue::Json(serde_json::json!({
            "outbounds": [{"protocol": "freedom", "streamSettings": stream_settings}]
        })))
    else {
        return false;
    };
    let Ok(sender) = config
        .outbound
        .into_iter()
        .next()
        .and_then(|outbound| outbound.sender_settings)
        .ok_or(())
        .and_then(|settings| {
            settings
                .unpack::<xrustcore_proto::xray::app::proxyman::SenderConfig>()
                .map_err(|_| ())
        })
    else {
        return false;
    };
    let Some(stream) = sender.stream_settings else {
        return false;
    };
    let Ok(memory) = xrustcore_transport::MemoryStreamConfig::try_from(stream) else {
        return false;
    };
    let address = address
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(address);
    let Ok(address) = Address::parse_host(address) else {
        return false;
    };
    let Ok(destination) = Destination::new(Network::Tcp, address, Port::new(port as u16)) else {
        return false;
    };
    crate::executor::block_on(async move {
        let ctx = xrustcore_transport::DialContext::new(
            destination,
            Arc::new(memory),
            xrustcore_core::CancellationToken::new(),
        );
        let result = tokio::time::timeout(Duration::from_secs(20), async {
            let client = xrustcore_transport::chimera::HttpClient::prepare(&ctx)
                .await
                .ok()?;
            Some(client.probe_route12(&ctx.cancel).await)
        })
        .await;
        matches!(result, Ok(Some(true)))
    })
    .unwrap_or(false)
}

const MAX_HOSTS_FILE_BYTES: u64 = 4 * 1024 * 1024;
const HOSTS_FILE_CANDIDATES: [&str; 2] = ["/etc/hosts", "/system/etc/hosts"];

struct DnsServerSpec {
    ip: IpAddr,
    port: u16,
    zone: Option<String>,
}

fn parse_dns_server(server: &str) -> Result<DnsServerSpec, String> {
    let (host, port_text) = split_host_port(server)
        .map_err(|reason| format!("invalid DNS server {server:?}: {reason}"))?;
    let (host_without_zone, zone) = match host.rsplit_once('%') {
        Some((host, zone)) => (host, Some(zone)),
        None => (host, None),
    };
    let ip = host_without_zone
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid DNS server IP {host_without_zone:?}"))?;
    let port = port_text
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| format!("invalid DNS server port {port_text:?}"))?;
    if let Some(zone) = zone {
        let valid_ipv6_zone =
            matches!(ip, IpAddr::V6(address) if address.to_ipv4_mapped().is_none());
        if !valid_ipv6_zone {
            return Err(format!(
                "invalid IPv6 zone {zone:?} for non-IPv6 DNS server"
            ));
        }
        if zone.is_empty() {
            return Err("empty IPv6 zone identifier in DNS server".to_owned());
        }
    }
    Ok(DnsServerSpec {
        ip,
        port,
        zone: zone.map(str::to_owned),
    })
}

#[cfg(test)]
fn validate_dns_server(server: &str) -> Result<(), String> {
    parse_dns_server(server).map(|_| ())
}

fn split_host_port(input: &str) -> Result<(&str, &str), &'static str> {
    if let Some(rest) = input.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err("missing ']' in address");
        };
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        return match tail.strip_prefix(':') {
            Some(port) => Ok((host, port)),
            None if tail.is_empty() => Err("missing port in address"),
            None => Err("missing port in address"),
        };
    }
    let Some((host, port)) = input.rsplit_once(':') else {
        return Err("missing port in address");
    };
    if host.contains(':') {
        return Err("too many colons in address");
    }
    Ok((host, port))
}

fn resolve_ipv6_zone(zone: &str) -> io::Result<u32> {
    if zone.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty IPv6 zone identifier",
        ));
    }
    if let Ok(scope_id) = zone.parse::<u32>() {
        return Ok(scope_id);
    }
    if zone.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot resolve IPv6 zone {zone:?}: interface index is out of range"),
        ));
    }
    if zone == "."
        || zone == ".."
        || zone
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'\\' | b' '))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid IPv6 zone identifier {zone:?}"),
        ));
    }
    interface_index_by_name(zone).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot resolve IPv6 zone {zone:?}: {error}"),
        )
    })
}

#[cfg(unix)]
fn interface_index_by_name(zone: &str) -> io::Result<u32> {
    nix::net::if_::if_nametoindex(zone).map_err(io::Error::from)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn interface_index_by_name(zone: &str) -> io::Result<u32> {
    use std::ffi::CString;
    use windows_sys::Win32::NetworkManagement::IpHelper::if_nametoindex;

    let zone = CString::new(zone)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    // SAFETY: `zone` is a NUL-terminated string that outlives the call;
    // `if_nametoindex` only reads it and does not retain the pointer.
    let index = unsafe { if_nametoindex(zone.as_ptr().cast()) };
    if index == 0 {
        let error = io::Error::last_os_error();
        return Err(if error.raw_os_error().unwrap_or(0) == 0 {
            io::Error::new(io::ErrorKind::NotFound, "interface not found")
        } else {
            error
        });
    }
    Ok(index)
}

#[cfg(not(any(unix, windows)))]
fn interface_index_by_name(_zone: &str) -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface name lookup is not supported on this platform",
    ))
}

fn default_hosts() -> HashMap<String, Vec<IpAddr>> {
    let mut hosts = HashMap::new();
    hosts.insert(
        "localhost".to_owned(),
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ],
    );
    hosts
}

fn normalize_host_name(name: &str) -> Option<String> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    if !normalized
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return None;
    }
    // Keep exactly the names accepted by DnsClient so registration cannot
    // fail because of a malformed hosts alias.
    xrustcore_dns::wire::Name::new(&normalized).ok()?;
    Some(normalized)
}

fn insert_host_address(hosts: &mut HashMap<String, Vec<IpAddr>>, name: String, ip: IpAddr) {
    let addresses = hosts.entry(name).or_default();
    if !addresses.contains(&ip) {
        addresses.push(ip);
    }
}

fn parse_hosts_text(text: &str, hosts: &mut HashMap<String, Vec<IpAddr>>) {
    for line in text.lines() {
        let line = line
            .split_once('#')
            .map_or(line, |(before, _)| before)
            .trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(ip_text) = fields.next() else {
            continue;
        };
        let Ok(ip) = ip_text.parse::<IpAddr>() else {
            continue;
        };
        for alias in fields {
            if let Some(name) = normalize_host_name(alias) {
                insert_host_address(hosts, name, ip);
            }
        }
    }
}

fn read_hosts_file(path: &Path, max_bytes: u64) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn load_hosts_from_paths<P: AsRef<Path>>(
    paths: &[P],
    max_bytes: u64,
) -> HashMap<String, Vec<IpAddr>> {
    let mut hosts = default_hosts();
    let mut seen = HashSet::new();
    for path in paths {
        let path = path.as_ref();
        if !seen.insert(path.to_path_buf()) {
            continue;
        }
        if let Some(text) = read_hosts_file(path, max_bytes) {
            parse_hosts_text(&text, &mut hosts);
        }
    }
    hosts
}

fn load_system_hosts() -> HashMap<String, Vec<IpAddr>> {
    load_hosts_from_paths(&HOSTS_FILE_CANDIDATES, MAX_HOSTS_FILE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

    use xrustcore_dns::wire::{Header, Message, Record, RecordClass, RecordData, RecordType};

    #[cfg(unix)]
    struct Provider(Arc<AtomicBool>);

    #[cfg(unix)]
    impl TunFdProvider for Provider {
        fn duplicate_tun_fd(&self, raw_fd: i32) -> Result<OwnedFd, String> {
            self.0.store(true, Ordering::SeqCst);
            if raw_fd < 0 {
                return Err("bad fd".into());
            }
            let file = std::fs::File::open("/dev/null").map_err(|error| error.to_string())?;
            Ok(file.into())
        }
    }

    #[test]
    fn stores_and_clears_registrations() {
        let _lock = crate::xray::test_lock();
        let called = Arc::new(AtomicBool::new(false));
        let flag = called.clone();
        register_dialer_controller(Some(Arc::new(move |fd| {
            flag.store(fd == 42, Ordering::SeqCst);
            true
        })));
        with_state(|state| {
            let callback = state.dialer_controller.as_ref().unwrap().clone();
            assert!(callback(42));
        });
        assert!(called.load(Ordering::SeqCst));
        register_dialer_controller(None);
        with_state(|state| assert!(state.dialer_controller.is_none()));
        register_listener_controller(None);
        register_process_finder(None, 0);
    }

    #[cfg(unix)]
    #[test]
    fn dialer_and_listener_controllers_are_wired_into_net() {
        let _lock = crate::xray::test_lock();
        register_dialer_controller(None);
        register_listener_controller(None);
        let dialer_calls = Arc::new(AtomicUsize::new(0));
        let dialer_sink = dialer_calls.clone();
        register_dialer_controller(Some(Arc::new(move |fd| {
            assert!(fd >= 0);
            dialer_sink.fetch_add(1, Ordering::SeqCst);
            false
        })));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target: Destination = format!("tcp:{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let error = crate::executor::block_on(
            xrustcore_net::DialOptions {
                connect_timeout: Duration::from_secs(2),
                ..xrustcore_net::DialOptions::default()
            }
            .dial_tcp(&target),
        )
        .unwrap()
        .unwrap_err();
        assert!(error.to_string().contains("socket protection failed"));
        assert_eq!(dialer_calls.load(Ordering::SeqCst), 1);

        let listener_calls = Arc::new(AtomicUsize::new(0));
        let listener_sink = listener_calls.clone();
        register_listener_controller(Some(Arc::new(move |fd| {
            assert!(fd >= 0);
            listener_sink.fetch_add(1, Ordering::SeqCst);
            false
        })));
        let bind: Destination = "tcp:127.0.0.1:0".parse().unwrap();
        let error = crate::executor::block_on(xrustcore_net::listen_tcp(&bind))
            .unwrap()
            .unwrap_err();
        assert!(error.to_string().contains("socket protection failed"));
        assert_eq!(listener_calls.load(Ordering::SeqCst), 1);

        register_dialer_controller(None);
        register_listener_controller(None);
    }

    #[cfg(unix)]
    #[test]
    fn repeated_registration_replaces_stored_and_network_hooks() {
        let _lock = crate::xray::test_lock();
        register_dialer_controller(None);
        register_process_finder(None, 0);
        reset_dns();

        let first_calls = Arc::new(AtomicUsize::new(0));
        let first_sink = first_calls.clone();
        register_dialer_controller(Some(Arc::new(move |_| {
            first_sink.fetch_add(1, Ordering::SeqCst);
            true
        })));
        let second_calls = Arc::new(AtomicUsize::new(0));
        let second_sink = second_calls.clone();
        register_dialer_controller(Some(Arc::new(move |_| {
            second_sink.fetch_add(1, Ordering::SeqCst);
            true
        })));
        with_state(|state| assert!(state.dialer_controller.is_some()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target: Destination = format!("tcp:{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let stream = crate::executor::block_on(
            xrustcore_net::DialOptions {
                connect_timeout: Duration::from_secs(2),
                ..xrustcore_net::DialOptions::default()
            }
            .dial_tcp(&target),
        )
        .unwrap()
        .unwrap();
        assert_eq!(first_calls.load(Ordering::SeqCst), 0);
        assert_eq!(second_calls.load(Ordering::SeqCst), 1);
        drop(stream);
        drop(listener);

        register_process_finder(Some(Arc::new(|_, _, _, _, _| 11)), 30);
        register_process_finder(Some(Arc::new(|_, _, _, _, _| 22)), 30);
        assert_eq!(
            xrustcore_net::find_process("tcp", "127.0.0.1", 1, "127.0.0.1", 2)
                .unwrap()
                .pid,
            22
        );
        register_process_finder(None, 0);
        assert!(xrustcore_net::find_process("tcp", "127.0.0.1", 1, "127.0.0.1", 2).is_err());
        register_dialer_controller(None);

        let controller: ProtectFd = Arc::new(|_| true);
        set_dns(controller.clone(), "127.0.0.1:53").unwrap();
        set_dns(controller, "127.0.0.1:53").unwrap();
        reset_dns();
        assert!(xrustcore_net::system_resolver().is_none());
    }

    #[test]
    fn process_finder_sdk_and_callback_are_saved() {
        let _lock = crate::xray::test_lock();
        let value = Arc::new(AtomicI32::new(0));
        let output = value.clone();
        register_process_finder(
            Some(Arc::new(move |_network, _src, _sport, _dst, _dport| {
                output.store(77, Ordering::SeqCst);
                77
            })),
            30,
        );
        with_state(|state| {
            assert_eq!(state.process_finder_sdk_version, 30);
            let callback = state.process_finder.as_ref().unwrap().clone();
            assert_eq!(callback("tcp", "1.2.3.4", 1, "5.6.7.8", 2), 77);
        });
        assert_eq!(value.load(Ordering::SeqCst), 77);
        let info = xrustcore_net::find_process("tcp", "127.0.0.1", 1234, "127.0.0.1", 80).unwrap();
        assert_eq!(info.pid, 77);
        assert_eq!(info.name, "77");
        register_process_finder(None, 0);
        assert!(xrustcore_net::find_process("tcp", "127.0.0.1", 1234, "127.0.0.1", 80).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn tun_provider_is_stored() {
        let _lock = crate::xray::test_lock();
        let called = Arc::new(AtomicBool::new(false));
        set_tun_fd_provider(Some(Arc::new(Provider(called.clone()))));
        let provider = with_state(|state| {
            state
                .tun_fd_provider
                .as_ref()
                .map(Arc::clone)
                .expect("provider")
        });
        assert!(provider.duplicate_tun_fd(-1).is_err());
        assert!(called.load(Ordering::SeqCst));
        set_tun_fd_provider(None);
    }

    #[test]
    fn dns_server_validation_matches_go_rules() {
        for ok in [
            "8.8.8.8:53",
            "[2001:4860:4860::8888]:53",
            "[fe80::1%eth0]:5353",
        ] {
            validate_dns_server(ok).unwrap_or_else(|err| panic!("{ok}: {err}"));
        }
        for bad in [
            "8.8.8.8",
            "dns.google:53",
            "8.8.8.8:0",
            "8.8.8.8:65536",
            "8.8.8.8:abc",
            "[2001:db8::1]:53:54",
            "2001:db8::1:53",
            "[fe80::1%]:53",
            "127.0.0.1%lo:53",
            "[::ffff:127.0.0.1%lo]:53",
            "8.8.8.8:",
        ] {
            assert!(validate_dns_server(bad).is_err(), "{bad}");
        }
        for (server, expected_zone) in [
            ("[fe80::1%lo]:5353", "lo"),
            ("[fe80::1%7]:5353", "7"),
            ("[fe80::1%4294967296]:5353", "4294967296"),
        ] {
            let spec = parse_dns_server(server).unwrap_or_else(|err| panic!("{server}: {err}"));
            assert_eq!(spec.zone.as_deref(), Some(expected_zone));
            assert_eq!(spec.port, 5353);
        }
    }

    #[test]
    fn dns_registration_is_validated_and_reset() {
        let _lock = crate::xray::test_lock();
        reset_dns();
        let controller: ProtectFd = Arc::new(|_| true);
        assert!(set_dns(controller.clone(), "not-an-ip:53").is_err());
        assert!(with_state(|state| state.previous_resolver.is_none()));
        set_dns(controller.clone(), "127.0.0.1:53").unwrap();
        assert!(with_state(|state| matches!(
            state.previous_resolver,
            Some(None)
        )));
        let installed = xrustcore_net::system_resolver().unwrap();
        assert!(set_dns(controller.clone(), "bad:53").is_err());
        assert!(Arc::ptr_eq(
            &installed,
            &xrustcore_net::system_resolver().unwrap()
        ));
        set_dns(controller, "[::1]:53").unwrap();
        assert!(!Arc::ptr_eq(
            &installed,
            &xrustcore_net::system_resolver().unwrap()
        ));
        reset_dns();
        assert!(with_state(|state| state.previous_resolver.is_none()));
        assert!(xrustcore_net::system_resolver().is_none());
    }

    #[test]
    fn set_dns_resolves_through_protected_socket_and_reset_restores_default() {
        let _lock = crate::xray::test_lock();
        reset_dns();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let server = socket.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut served = 0usize;
            let mut buffer = [0u8; 512];
            while served < 4 {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                    break;
                };
                let Ok(query) = Message::parse(&buffer[..length]) else {
                    continue;
                };
                let mut answers = Vec::new();
                for question in &query.questions {
                    let data = if question.qtype == RecordType::A {
                        RecordData::A(Ipv4Addr::new(203, 0, 113, 5))
                    } else if question.qtype == RecordType::AAAA {
                        RecordData::Aaaa("2001:db8::5".parse().unwrap())
                    } else {
                        continue;
                    };
                    answers.push(Record {
                        name: question.name.clone(),
                        class: RecordClass::IN,
                        ttl: 60,
                        data,
                    });
                }
                let response = Message {
                    header: Header {
                        id: query.header.id,
                        flags: Header::RESPONSE | Header::RECURSION_DESIRED,
                    },
                    questions: query.questions,
                    answers,
                    ..Message::default()
                };
                if let Ok(bytes) = response.to_bytes() {
                    let _ = socket.send_to(&bytes, peer);
                    served += 1;
                }
            }
        });

        let protected = Arc::new(AtomicUsize::new(0));
        let protected_sink = protected.clone();
        let controller: ProtectFd = Arc::new(move |fd| {
            assert!(fd >= 0);
            protected_sink.fetch_add(1, Ordering::SeqCst);
            true
        });
        set_dns(controller, &server.to_string()).unwrap();
        let addresses =
            crate::executor::block_on(xrustcore_net::system_lookup("resolved.example", 443))
                .unwrap()
                .unwrap();
        assert!(addresses.contains(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            443
        )));
        assert_eq!(protected.load(Ordering::SeqCst) > 0, cfg!(unix));

        #[cfg(unix)]
        {
            let refused = Arc::new(AtomicBool::new(false));
            let refused_sink = refused.clone();
            let deny: ProtectFd = Arc::new(move |_| {
                refused_sink.store(true, Ordering::SeqCst);
                false
            });
            set_dns(deny, &server.to_string()).unwrap();
            let error =
                crate::executor::block_on(xrustcore_net::system_lookup("refused.example", 443))
                    .unwrap()
                    .unwrap_err();
            assert!(error.to_string().contains("protect DNS connection failed"));
            assert!(refused.load(Ordering::SeqCst));
        }

        reset_dns();
        assert!(xrustcore_net::system_resolver().is_none());
        let local = crate::executor::block_on(xrustcore_net::system_lookup("127.0.0.1", 80))
            .unwrap()
            .unwrap();
        assert_eq!(local, vec![SocketAddr::from(([127, 0, 0, 1], 80))]);
        let _ = handle.join();
    }

    #[test]
    fn route12_rejects_invalid_arguments_and_missing_config() {
        let _lock = crate::xray::test_lock();
        assert!(!probe_hray_route12("", 443, "{}"));
        assert!(!probe_hray_route12("example.com", 0, "{}"));
        assert!(!probe_hray_route12("example.com", 443, "not json"));
        assert!(!probe_hray_route12("example.com", 443, "{}"));
    }

    #[test]
    fn hosts_parser_handles_comments_aliases_ipv6_dedup_and_malformed_lines() {
        let long_name = format!("{}.test", "a".repeat(64));
        let text = format!(
            "\
# full-line comment
127.0.0.1   localhost   LOOPBACK.TEST.   # trailing comment
10.0.0.1 LOCALHOST.TEST. loopback.test
2001:db8::1 v6host.test v6host.test
203.0.113.2 myhost.test MYHOST.TEST.
not-an-ip bad.test
203.0.113.3
203.0.113.4 bad..name good-name.test
203.0.113.5 invalid/name also-ok.test
203.0.113.6 {long_name}
"
        );
        let mut hosts = default_hosts();
        parse_hosts_text(&text, &mut hosts);

        assert_eq!(
            hosts.get("localhost").unwrap(),
            &vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert_eq!(
            hosts.get("loopback.test").unwrap(),
            &vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
            ]
        );
        assert_eq!(
            hosts.get("v6host.test").unwrap(),
            &vec![IpAddr::V6("2001:db8::1".parse().unwrap())]
        );
        assert_eq!(
            hosts.get("myhost.test").unwrap(),
            &vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))]
        );
        assert_eq!(
            hosts.get("good-name.test").unwrap(),
            &vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4))]
        );
        assert_eq!(
            hosts.get("also-ok.test").unwrap(),
            &vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))]
        );
        assert!(!hosts.contains_key("bad.test"));
        assert!(!hosts.contains_key("bad..name"));
        assert!(!hosts.contains_key("invalid/name"));
        assert!(!hosts.contains_key(&long_name));
    }

    #[test]
    fn hosts_loader_merges_candidates_dedups_and_falls_back_safely() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.hosts");
        let first = dir.path().join("first.hosts");
        std::fs::write(&first, "192.0.2.1 dual.test\n192.0.2.1 myhost.test\n").unwrap();
        let second = dir.path().join("second.hosts");
        std::fs::write(&second, "192.0.2.1 dual.test\n2001:db8::7 dual.test\n").unwrap();
        let oversized = dir.path().join("oversized.hosts");
        std::fs::write(
            &oversized,
            format!("192.0.2.99 too-big.test\n{}\n", "#".repeat(128)),
        )
        .unwrap();

        let fallback = load_hosts_from_paths(std::slice::from_ref(&missing), 1024);
        assert_eq!(fallback.len(), 1);
        assert_eq!(
            fallback.get("localhost").unwrap(),
            &vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );

        // A directory is unreadable as a hosts file and is skipped silently.
        let fallback = load_hosts_from_paths(&[dir.path().to_path_buf()], 1024);
        assert_eq!(fallback.len(), 1);
        assert!(fallback.contains_key("localhost"));

        let merged = load_hosts_from_paths(&[missing, first.clone(), first, second, oversized], 64);
        assert_eq!(
            merged.get("dual.test").unwrap(),
            &vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V6("2001:db8::7".parse().unwrap())
            ]
        );
        assert_eq!(
            merged.get("myhost.test").unwrap(),
            &vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
        );
        assert!(!merged.contains_key("too-big.test"));
    }

    #[test]
    fn resolver_uses_hosts_entry_without_network() {
        let called = Arc::new(AtomicBool::new(false));
        let called_sink = called.clone();
        let controller: ProtectFd = Arc::new(move |_| {
            called_sink.store(true, Ordering::SeqCst);
            true
        });
        let mut hosts = default_hosts();
        parse_hosts_text(
            "203.0.113.7 myhost.test\n2001:db8::7 myhost.test\n",
            &mut hosts,
        );
        let resolver = build_dns_resolver_with_hosts("127.0.0.1:53", controller, hosts).unwrap();
        let addresses = crate::executor::block_on(resolver.lookup("myhost.test".to_owned(), 443))
            .unwrap()
            .unwrap();
        assert_eq!(
            addresses,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 443),
                SocketAddr::new(IpAddr::V6("2001:db8::7".parse().unwrap()), 443),
            ]
        );
        assert!(!called.load(Ordering::SeqCst));
    }

    #[test]
    fn set_dns_uses_hosts_without_network_and_reset_restores_previous_resolver() {
        let _lock = crate::xray::test_lock();
        reset_dns();

        struct PreviousResolver;

        impl SystemResolver for PreviousResolver {
            fn lookup(
                &self,
                host: String,
                port: u16,
            ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
                Box::pin(async move {
                    if host == "previous.test" {
                        Ok(vec![SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
                            port,
                        )])
                    } else {
                        Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
                    }
                })
            }
        }

        xrustcore_net::set_system_resolver(Some(Arc::new(PreviousResolver)));

        let called = Arc::new(AtomicBool::new(false));
        let called_sink = called.clone();
        let controller: ProtectFd = Arc::new(move |_| {
            called_sink.store(true, Ordering::SeqCst);
            true
        });
        set_dns(controller, "127.0.0.1:53").unwrap();
        let localhost = crate::executor::block_on(xrustcore_net::system_lookup("localhost", 80))
            .unwrap()
            .unwrap();
        assert!(localhost.contains(&SocketAddr::from(([127, 0, 0, 1], 80))));
        assert!(localhost.contains(&SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 80)));
        assert!(!called.load(Ordering::SeqCst));

        reset_dns();
        let previous =
            crate::executor::block_on(xrustcore_net::system_lookup("previous.test", 443))
                .unwrap()
                .unwrap();
        assert_eq!(
            previous,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
                443
            )]
        );
        xrustcore_net::set_system_resolver(None);
    }

    #[test]
    fn ipv6_zone_resolution_handles_numeric_and_interface_zones() {
        assert_eq!(resolve_ipv6_zone("7").unwrap(), 7);
        assert_eq!(resolve_ipv6_zone("0").unwrap(), 0);
        assert_eq!(resolve_ipv6_zone("4294967295").unwrap(), u32::MAX);

        let overflow = resolve_ipv6_zone("4294967296").unwrap_err();
        assert_eq!(overflow.kind(), io::ErrorKind::InvalidInput);
        assert!(overflow.to_string().contains("out of range"), "{overflow}");

        #[cfg(unix)]
        {
            let (name, expected) = ["lo", "lo0"]
                .into_iter()
                .find_map(|name| {
                    nix::net::if_::if_nametoindex(name)
                        .ok()
                        .map(|index| (name, index))
                })
                .expect("loopback interface");
            assert_eq!(resolve_ipv6_zone(name).unwrap(), expected);
        }

        assert!(resolve_ipv6_zone("").is_err());
        assert!(resolve_ipv6_zone("../etc").is_err());
        assert!(resolve_ipv6_zone(".").is_err());
        assert!(resolve_ipv6_zone("..").is_err());
        assert!(resolve_ipv6_zone("bad name").is_err());
        let missing = resolve_ipv6_zone("xrustcore-missing-zone").unwrap_err();
        assert!(
            missing.to_string().contains("cannot resolve IPv6 zone"),
            "{missing}"
        );
    }

    #[test]
    fn dispatcher_peer_address_applies_scope_to_matching_ipv6_server() {
        let protect: ProtectFd = Arc::new(|_| true);
        let dispatcher = ProtectedDnsDispatcher {
            protect: protect.clone(),
            server_zone: Some(ServerZone {
                ip: "fe80::1".parse().unwrap(),
                port: 53,
                zone: "7".to_owned(),
            }),
        };
        let target: Destination = "udp:[fe80::1]:53".parse().unwrap();
        match dispatcher.destination_socket_addr(&target).unwrap() {
            SocketAddr::V6(peer) => {
                assert_eq!(peer.ip(), &"fe80::1".parse::<Ipv6Addr>().unwrap());
                assert_eq!(peer.port(), 53);
                assert_eq!(peer.scope_id(), 7);
            }
            other => panic!("expected IPv6 peer, got {other:?}"),
        }

        let target: Destination = "udp:127.0.0.1:53".parse().unwrap();
        assert_eq!(
            dispatcher.destination_socket_addr(&target).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)
        );

        let target: Destination = "udp:[2001:db8::1]:53".parse().unwrap();
        match dispatcher.destination_socket_addr(&target).unwrap() {
            SocketAddr::V6(peer) => assert_eq!(peer.scope_id(), 0),
            other => panic!("expected IPv6 peer, got {other:?}"),
        }

        #[cfg(unix)]
        if let Some((name, expected)) = ["lo", "lo0"].into_iter().find_map(|name| {
            nix::net::if_::if_nametoindex(name)
                .ok()
                .map(|index| (name, index))
        }) {
            let named = ProtectedDnsDispatcher {
                protect: protect.clone(),
                server_zone: Some(ServerZone {
                    ip: "fe80::1".parse().unwrap(),
                    port: 53,
                    zone: name.to_owned(),
                }),
            };
            let target: Destination = "udp:[fe80::1]:53".parse().unwrap();
            match named.destination_socket_addr(&target).unwrap() {
                SocketAddr::V6(peer) => assert_eq!(peer.scope_id(), expected),
                other => panic!("expected IPv6 peer, got {other:?}"),
            }
        }

        let broken = ProtectedDnsDispatcher {
            protect,
            server_zone: Some(ServerZone {
                ip: "fe80::1".parse().unwrap(),
                port: 53,
                zone: "xrustcore-missing-zone".to_owned(),
            }),
        };
        let target: Destination = "udp:[fe80::1]:53".parse().unwrap();
        let error = broken.destination_socket_addr(&target).unwrap_err();
        assert!(error.to_string().contains("cannot resolve IPv6 zone"));
    }

    #[test]
    fn set_dns_accepts_unresolvable_zone_and_fails_lookup_clearly() {
        let _lock = crate::xray::test_lock();
        reset_dns();
        let controller: ProtectFd = Arc::new(|_| true);
        for zone in ["xrustcore-missing-zone", "4294967296"] {
            set_dns(controller.clone(), &format!("[fe80::1%{zone}]:53")).unwrap();
            let error =
                crate::executor::block_on(xrustcore_net::system_lookup("zone-failure.test", 80))
                    .unwrap()
                    .unwrap_err();
            assert!(
                error.to_string().contains("cannot resolve IPv6 zone"),
                "{error}"
            );
        }
        reset_dns();
        xrustcore_net::set_system_resolver(None);
    }
}
