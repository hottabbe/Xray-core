//! BSD tunnel setup. tokio-tun owns the transient fd (including cleanup on
//! setup failure); the network and resolver transactions are separate.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use super::{CommandRunner, NetworkControl};
use crate::IpPrefix;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use std::sync::Arc;

mod resolver;
mod routes;
pub(super) use resolver::Resolver;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(super) use routes::protected_routes;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Host {
    Darwin,
    FreeBsd,
}

#[cfg(target_os = "macos")]
pub(super) const HOST: Host = Host::Darwin;
#[cfg(target_os = "freebsd")]
pub(super) const HOST: Host = Host::FreeBsd;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

struct Gateway {
    address: Ipv4Addr,
    local: Ipv4Addr,
    bits: u8,
}

impl Gateway {
    fn select(configured: &[IpPrefix]) -> io::Result<Self> {
        let (address, bits) = if configured.is_empty() {
            (Ipv4Addr::new(169, 254, 10, 1), 30)
        } else {
            configured
                .iter()
                .find_map(|prefix| match prefix.address() {
                    IpAddr::V4(ip) => Some((ip, prefix.bits())),
                    IpAddr::V6(_) => None,
                })
                .ok_or_else(|| invalid("gateway requires at least one IPv4 prefix"))?
        };
        let prefix = IpPrefix::new(address.into(), bits).map_err(io::Error::other)?;
        let local = u32::from(address).checked_add(1).map(Ipv4Addr::from)
            .filter(|ip| prefix.contains((*ip).into()))
            .ok_or_else(|| invalid(format!("gateway {prefix} must contain a usable local IPv4 address after the gateway address")))?;
        Ok(Self {
            address,
            local,
            bits,
        })
    }

    fn link_local(&self) -> Ipv6Addr {
        Ipv6Addr::from((0xfe80_u128 << 112) | u128::from(u32::from(self.local)))
    }
}

/// Source and destination of a host DNS query on macOS and FreeBSD.
pub fn gateway_pair(configured: &[IpPrefix]) -> io::Result<(IpAddr, IpAddr)> {
    let gateway = Gateway::select(configured)?;
    Ok((gateway.local.into(), gateway.address.into()))
}

fn validate_name(host: Host, name: &str) -> io::Result<()> {
    if name.is_empty() {
        return Ok(());
    }
    let suffix = name.strip_prefix("utun").or_else(|| {
        if host == Host::FreeBsd {
            name.strip_prefix("tun")
        } else {
            None
        }
    });
    if suffix.is_some_and(|s| {
        (s == "0" || !s.starts_with('0'))
            && s.bytes().all(|b| b.is_ascii_digit())
            && s.parse::<u32>().is_ok_and(|n| n < u32::MAX)
    }) {
        return Ok(());
    }
    Err(invalid(match host {
        Host::Darwin => "macOS interface name must be utunN",
        Host::FreeBsd => "FreeBSD interface name must be tunN or utunN",
    }))
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(crate) fn create(
    requested: &str,
    mtu: usize,
    addresses: &[IpPrefix],
    up: bool,
) -> io::Result<(tokio_tun::Tun, crate::InterfaceRef)> {
    use nix::net::if_::if_nametoindex;

    validate_name(HOST, requested)?;
    let gateway = Gateway::select(addresses)?;
    if !(68..=65535).contains(&mtu) {
        return Err(invalid("TUN MTU must be between 68 and 65535"));
    }
    let name = if requested.is_empty() {
        (10..=1024)
            .map(|i| format!("utun{i}"))
            .find(|name| if_nametoindex(name.as_str()).is_err())
            .ok_or_else(|| io::Error::other("no available utun10-utun1024"))?
    } else {
        requested.to_owned()
    };
    if if_nametoindex(name.as_str()).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("interface {name} already exists"),
        ));
    }

    // On FreeBSD open a fresh transient tunN before renaming to utunN.
    let mut builder = tokio_tun::TunBuilder::new().mtu(mtu as i32);
    if HOST == Host::Darwin || name.starts_with("tun") {
        builder = builder.name(&name);
    }
    #[cfg(target_os = "macos")]
    {
        builder = builder
            .address(gateway.local.into(), gateway.bits)
            .destination(gateway.address.into())
            .address(gateway.link_local().into(), 64);
        if up {
            builder = builder.up();
        }
    }
    let tun = builder.build_one()?;
    let index = tun.index()?;
    #[cfg(target_os = "freebsd")]
    {
        set_broadcast(&tun)?;
        let runner = super::SystemCommandRunner;
        if tun.name() != name {
            runner.run("ifconfig", &[tun.name(), "name", &name])?;
            if if_nametoindex(name.as_str())? != index {
                return Err(io::Error::other("TUN identity changed during rename"));
            }
        }
        // tokio-tun's address builder always fills the point-to-point
        // destination. In broadcast mode that would make the gateway the
        // broadcast address, so let the kernel derive it from the mask.
        let local = format!("{}/{}", gateway.local, gateway.bits);
        runner.run(
            "ifconfig",
            &[&name, "inet", &local, if up { "up" } else { "down" }],
        )?;
        // The builder cannot scope IPv6 addresses. FreeBSD also supplies an
        // automatic link-local address on UP, so this alias is best effort.
        let alias = format!("{}%{name}/64", gateway.link_local());
        let _ = runner.run("ifconfig", &[&name, "inet6", &alias, "alias"]);
    }
    Ok((tun, crate::InterfaceRef { name, index }))
}

/// tun(4) accepts TUNSIFMODE only while the device is down. Neither
/// tokio-tun nor ifconfig exposes this device-specific mode switch.
#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
fn set_broadcast(tun: &tokio_tun::Tun) -> io::Result<()> {
    use nix::libc;
    use std::os::fd::AsRawFd;

    // FreeBSD <net/if_tun.h>: _IOW('t', 94, int).
    const TUNSIFMODE: libc::c_ulong = 0x8004_745e;
    let flags: libc::c_int = libc::IFF_BROADCAST | libc::IFF_MULTICAST;
    // SAFETY: tun owns a live tun(4) descriptor for this entire call. The
    // request copies in exactly one initialized C int and retains no pointer.
    if unsafe { libc::ioctl(tun.as_raw_fd(), TUNSIFMODE, &flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Native BSD control bound to this tunnel's configured peer.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub fn bsd_network_control(
    configured: &[IpPrefix],
    runner: Arc<dyn CommandRunner>,
) -> io::Result<Arc<dyn NetworkControl>> {
    Ok(Arc::new(routes::Control::new(
        HOST,
        Gateway::select(configured)?.address,
        runner,
    )))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::platform::{CommandRunner, SystemDns};

    pub(super) struct Mock(Mutex<VecDeque<(&'static str, &'static str)>>);

    impl Mock {
        pub(super) fn new(steps: &[(&'static str, &'static str)]) -> Arc<Self> {
            Arc::new(Self(Mutex::new(steps.to_vec().into())))
        }

        pub(super) fn finished(&self) {
            assert!(self.0.lock().unwrap().is_empty());
        }
    }

    impl CommandRunner for Mock {
        fn run(&self, program: &str, args: &[&str]) -> io::Result<()> {
            self.output(program, args, "").map(drop)
        }

        fn read_file(&self, path: &str) -> io::Result<String> {
            self.output("read", &[path], "")
        }

        fn output(&self, program: &str, args: &[&str], stdin: &str) -> io::Result<String> {
            let mut call = format!("{program} {}", args.join(" "));
            if !stdin.is_empty() {
                call.push_str(&format!(" < {stdin}"));
            }
            let step = self.0.lock().unwrap().pop_front();
            let (expected, reply) = step.unwrap_or_else(|| panic!("unexpected command {call}"));
            assert_eq!(call, expected);
            match reply {
                "error" => Err(io::Error::other("command failed")),
                "missing" => Err(io::ErrorKind::NotFound.into()),
                _ => Ok(reply.to_owned()),
            }
        }
    }

    #[test]
    fn freebsd_exclusive_dns_checks_subscribers_and_retries_failed_rollback() {
        let add = ("resolvconf -a tun7 -x < nameserver 10.0.0.1\n", "");
        let remove = "resolvconf -d tun7";
        let runner = Mock::new(&[
            (add.0, "error"),
            add,
            (
                "read /etc/resolv.conf",
                "nameserver 10.0.0.1\nnameserver 9.9.9.9\n",
            ),
            ("read /etc/resolvconf.conf", "missing"),
            (remove, "error"),
            (remove, ""),
            add,
            ("read /etc/resolv.conf", "nameserver 127.0.0.1\n"),
            (
                "read /etc/resolvconf.conf",
                "unbound_conf=\"/var/unbound/forward.conf\"",
            ),
            (
                "read /var/unbound/forward.conf",
                "  forward-addr: 10.0.0.1\n",
            ),
            (remove, ""),
            add,
            (
                "read /etc/resolv.conf",
                "nameserver ::1\nnameserver 10.0.0.1\nnameserver 9.9.9.9 ignored\n",
            ),
            (remove, ""),
        ]);
        let mut dns = SystemDns::new("tun7", runner.clone()).with_bsd(Host::FreeBsd);
        let addr = "10.0.0.1".parse().unwrap();
        assert!(dns.apply(addr).is_err());
        assert!(!dns.is_dirty());
        let err = dns.apply(addr).unwrap_err().to_string();
        assert!(err.contains("did not apply") && err.contains("resolvconf -d"));
        assert!(dns.is_dirty() && !dns.is_set());
        dns.apply(addr).unwrap();
        dns.apply(addr).unwrap();
        assert!(dns.is_set() && !dns.is_dirty());
        dns.unset().unwrap();
        dns.unset().unwrap();
        dns.apply(addr).unwrap();
        dns.unset().unwrap();
        runner.finished();
    }

    #[test]
    fn darwin_restores_manual_and_automatic_services_after_partial_failure() {
        for reply in ["error", "", "stale"] {
            let mut steps = vec![
                (
                    "networksetup -listallnetworkservices",
                    "An asterisk denotes disabled\nWi-Fi\n*Thunderbolt\nUSB LAN\n",
                ),
                (
                    "networksetup -getdnsservers Wi-Fi",
                    "There aren't any DNS Servers set on Wi-Fi.\n",
                ),
                ("networksetup -setdnsservers Wi-Fi 10.0.0.1", ""),
                (
                    "networksetup -getdnsservers USB LAN",
                    "9.9.9.9\n2001:4860:4860::8888\n",
                ),
                ("networksetup -setdnsservers USB LAN 10.0.0.1", reply),
            ];
            if reply != "error" {
                steps.push(("scutil --dns", if reply == "stale" {
                    "resolver #1\n nameserver[0] : 9.9.9.9\n"
                } else {
                    "resolver #1\n nameserver[0] : 10.0.0.1\nresolver #2\n nameserver[0] : 127.0.0.1"
                }));
            }
            steps.extend([
                (
                    "networksetup -setdnsservers USB LAN 9.9.9.9 2001:4860:4860::8888",
                    "",
                ),
                ("networksetup -setdnsservers Wi-Fi Empty", ""),
            ]);
            let runner = Mock::new(&steps);
            let mut dns = SystemDns::new("utun7", runner.clone()).with_bsd(Host::Darwin);
            assert_eq!(
                dns.apply("10.0.0.1".parse().unwrap()).is_ok(),
                reply.is_empty()
            );
            dns.unset().unwrap();
            dns.unset().unwrap();
            runner.finished();
        }
    }

    #[test]
    fn names_gateway_and_local_pair() {
        for bad in [
            "utun",
            "utun-1",
            "utun1junk",
            "utun01",
            "utun4294967295",
            "tap0",
        ] {
            assert!(validate_name(Host::Darwin, bad).is_err());
            assert!(validate_name(Host::FreeBsd, bad).is_err());
        }
        assert!(validate_name(Host::Darwin, "tun0").is_err());
        validate_name(Host::Darwin, "utun0").unwrap();
        validate_name(Host::FreeBsd, "tun8").unwrap();
        validate_name(Host::FreeBsd, "utun120").unwrap();
        let g = Gateway::select(&[]).unwrap();
        assert_eq!(g.bits, 30);
        assert_eq!(g.link_local().to_string(), "fe80::a9fe:a02");
        assert_eq!(
            gateway_pair(&[]).unwrap(),
            (
                "169.254.10.2".parse().unwrap(),
                "169.254.10.1".parse().unwrap()
            )
        );
        let prefix = |ip: &str, bits| IpPrefix::new(ip.parse().unwrap(), bits).unwrap();
        let v6 = prefix("fd00::1", 64);
        assert!(gateway_pair(&[v6]).is_err());
        assert_eq!(
            gateway_pair(&[v6, prefix("10.0.0.255", 16), prefix("192.0.2.1", 24)])
                .unwrap()
                .0
                .to_string(),
            "10.0.1.0"
        );
        for bad in [
            prefix("10.0.0.255", 30),
            prefix("10.0.0.1", 32),
            prefix("255.255.255.255", 24),
        ] {
            assert!(gateway_pair(&[bad]).is_err());
        }
    }
}
