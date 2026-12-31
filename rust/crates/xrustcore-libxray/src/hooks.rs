//! Safe registration state and native runtime hooks.
//!
//! The public registration functions keep the Java/C callback objects alive
//! and translate them into the process-wide hooks used by `xrustcore-net`,
//! `xrustcore-dns` and the runtime TUN attachment path.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::OwnedFd,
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
pub trait TunFdProvider: Send + Sync {
    fn duplicate_tun_fd(&self, raw_fd: i32) -> Result<OwnedFd, String>;
}

/// Android `VpnService.protect` style callback.
pub type ProtectFd = Arc<dyn Fn(i32) -> bool + Send + Sync>;

/// Process lookup callback returning a UID (or `-1`).
pub type ProcessFindCallback = Arc<dyn Fn(&str, &str, u16, &str, u16) -> i64 + Send + Sync>;

#[derive(Default)]
#[allow(dead_code)]
struct DnsRegistration {
    controller: Option<ProtectFd>,
    server: String,
}

#[derive(Default)]
struct HookState {
    dialer_controller: Option<ProtectFd>,
    listener_controller: Option<ProtectFd>,
    process_finder: Option<ProcessFindCallback>,
    process_finder_sdk_version: i32,
    dns: Option<DnsRegistration>,
    previous_resolver: Option<Option<Arc<dyn SystemResolver>>>,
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

pub fn set_tun_fd_provider(provider: Option<Arc<dyn TunFdProvider>>) {
    with_state(|state| state.tun_fd_provider = provider);
}

pub(crate) fn tun_fd_provider() -> Option<Arc<dyn TunFdProvider>> {
    with_state(|state| state.tun_fd_provider.clone())
}

pub fn register_dialer_controller(controller: Option<ProtectFd>) {
    with_state(|state| state.dialer_controller = controller.clone());
    let socket_controller: Option<SocketController> = controller.map(|protect| {
        Arc::new(move |fd, _network: Network, _address: SocketAddr| protect(fd)) as SocketController
    });
    xrustcore_net::set_dialer_controller(socket_controller);
}

pub fn register_listener_controller(controller: Option<ProtectFd>) {
    with_state(|state| state.listener_controller = controller.clone());
    let socket_controller: Option<SocketController> = controller.map(|protect| {
        Arc::new(move |fd, _network: Network, _address: SocketAddr| protect(fd)) as SocketController
    });
    xrustcore_net::set_listener_controller(socket_controller);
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
    });
    let finder: Option<Arc<dyn CoreProcessFinder>> = finder
        .map(|callback| Arc::new(ProcessFinderAdapter(callback)) as Arc<dyn CoreProcessFinder>);
    xrustcore_net::set_process_finder(finder, sdk_version);
}

pub fn set_dns(controller: ProtectFd, server: &str) -> Result<(), String> {
    validate_dns_server(server)?;
    let resolver = build_dns_resolver(server, controller.clone())?;
    with_state(|state| {
        if state.dns.is_none() {
            state.previous_resolver = Some(xrustcore_net::system_resolver());
        }
        state.dns = Some(DnsRegistration {
            controller: Some(controller),
            server: server.to_owned(),
        });
    });
    xrustcore_net::set_system_resolver(Some(resolver));
    Ok(())
}

pub fn reset_dns() {
    let previous = with_state(|state| {
        if state.dns.take().is_some() {
            state.previous_resolver.take()
        } else {
            None
        }
    });
    if let Some(previous) = previous {
        xrustcore_net::set_system_resolver(previous);
    }
}

struct ProtectedDnsDispatcher {
    protect: ProtectFd,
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

fn destination_socket_addr(target: &Destination) -> io::Result<SocketAddr> {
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
    Ok(SocketAddr::new(ip, target.port.get()))
}

#[async_trait]
impl UpstreamDispatcher for ProtectedDnsDispatcher {
    async fn tcp(
        &self,
        _tag: &str,
        _protocol: &str,
        target: Destination,
    ) -> io::Result<Box<dyn DnsStream>> {
        let peer = destination_socket_addr(&target)?;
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
        let peer = destination_socket_addr(&target)?;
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
    let (host, port_text) = split_host_port(server)
        .map_err(|reason| format!("invalid DNS server {server:?}: {reason}"))?;
    let host_without_zone = host.rsplit_once('%').map_or(host, |(host, _)| host);
    let ip = host_without_zone
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid DNS server IP {host_without_zone:?}"))?;
    let port = port_text
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| format!("invalid DNS server port {port_text:?}"))?;
    let destination = Destination::new(Network::Udp, Address::from(ip), Port::new(port))
        .map_err(|error| format!("invalid DNS server {server:?}: {error}"))?;
    let mut nameserver = NameServer::new(destination);
    nameserver.timeout = Duration::from_secs(5);
    let mut hosts = HashMap::new();
    hosts.insert(
        "localhost".to_owned(),
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ],
    );
    let client = DnsClient::with_upstream_dispatcher(
        DnsClientConfig {
            name_servers: vec![nameserver],
            hosts,
            strategy: DomainStrategy::UseIP,
            ..DnsClientConfig::default()
        },
        Arc::new(ProtectedDnsDispatcher { protect }),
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

fn validate_dns_server(server: &str) -> Result<(), String> {
    let (host, port_text) = split_host_port(server)
        .map_err(|reason| format!("invalid DNS server {:?}: {reason}", server))?;
    let host_without_zone = match host.rfind('%') {
        Some(index) => &host[..index],
        None => host,
    };
    if host_without_zone.parse::<std::net::IpAddr>().is_err() {
        return Err(format!("invalid DNS server IP {:?}", host_without_zone));
    }
    let port = port_text.parse::<i64>().ok();
    if !matches!(port, Some(1..=65535)) {
        return Err(format!("invalid DNS server port {:?}", port_text));
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

    use xrustcore_dns::wire::{Header, Message, Record, RecordClass, RecordData, RecordType};

    struct Provider(Arc<AtomicBool>);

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
            "8.8.8.8:",
        ] {
            assert!(validate_dns_server(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn dns_registration_is_validated_and_reset() {
        let _lock = crate::xray::test_lock();
        reset_dns();
        let controller: ProtectFd = Arc::new(|_| true);
        assert!(set_dns(controller.clone(), "not-an-ip:53").is_err());
        assert!(with_state(|state| state.dns.is_none()));
        set_dns(controller, "127.0.0.1:53").unwrap();
        assert!(with_state(|state| state.dns.as_ref().is_some_and(|d| {
            d.server == "127.0.0.1:53" && d.controller.is_some()
        })));
        assert!(xrustcore_net::system_resolver().is_some());
        reset_dns();
        assert!(with_state(|state| state.dns.is_none()));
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
        assert!(protected.load(Ordering::SeqCst) > 0);

        let refused = Arc::new(AtomicBool::new(false));
        let refused_sink = refused.clone();
        let deny: ProtectFd = Arc::new(move |_| {
            refused_sink.store(true, Ordering::SeqCst);
            false
        });
        set_dns(deny, &server.to_string()).unwrap();
        let error = crate::executor::block_on(xrustcore_net::system_lookup("refused.example", 443))
            .unwrap()
            .unwrap_err();
        assert!(error.to_string().contains("protect DNS connection failed"));
        assert!(refused.load(Ordering::SeqCst));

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
}
