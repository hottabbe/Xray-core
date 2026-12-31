//! Safe registration state for the native runtime hooks.
//!
//! The runtime integration stage wires these callbacks into `xrustcore-net`,
//! DNS and TUN components.  Until then the registrations are validated and
//! stored so FFI callers observe the same object lifetimes and thread-safety.

use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, OnceLock};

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

pub fn register_dialer_controller(controller: Option<ProtectFd>) {
    with_state(|state| state.dialer_controller = controller);
}

pub fn register_listener_controller(controller: Option<ProtectFd>) {
    with_state(|state| state.listener_controller = controller);
}

pub fn register_process_finder(finder: Option<ProcessFindCallback>, sdk_version: i32) {
    with_state(|state| {
        state.process_finder = finder;
        state.process_finder_sdk_version = sdk_version;
    });
}

pub fn set_dns(controller: ProtectFd, server: &str) -> Result<(), String> {
    validate_dns_server(server)?;
    with_state(|state| {
        state.dns = Some(DnsRegistration {
            controller: Some(controller),
            server: server.to_owned(),
        });
    });
    Ok(())
}

pub fn reset_dns() {
    with_state(|state| state.dns = None);
}

/// Pure argument check for the Hray Route12 probe.  The actual dial/probe
/// requires the runtime integration and therefore returns `false` here.
pub fn probe_hray_route12(address: &str, port: i32, stream_json: &str) -> bool {
    if address.is_empty() || !(1..=65535).contains(&port) {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(stream_json) else {
        return false;
    };
    if !value.is_object() {
        return false;
    }
    false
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
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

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
    fn process_finder_sdk_and_callback_are_saved() {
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
        register_process_finder(None, 0);
    }

    #[test]
    fn tun_provider_is_stored() {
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
        let controller: ProtectFd = Arc::new(|_| true);
        assert!(set_dns(controller.clone(), "not-an-ip:53").is_err());
        assert!(with_state(|state| state.dns.is_none()));
        set_dns(controller, "127.0.0.1:53").unwrap();
        assert!(with_state(|state| state.dns.as_ref().is_some_and(|d| {
            d.server == "127.0.0.1:53" && d.controller.is_some()
        })));
        reset_dns();
        assert!(with_state(|state| state.dns.is_none()));
    }

    #[test]
    fn route12_stub_rejects_invalid_arguments() {
        assert!(!probe_hray_route12("", 443, "{}"));
        assert!(!probe_hray_route12("example.com", 0, "{}"));
        assert!(!probe_hray_route12("example.com", 443, "not json"));
        assert!(!probe_hray_route12("example.com", 443, "{}"));
    }
}
