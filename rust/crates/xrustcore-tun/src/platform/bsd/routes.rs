use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
};

use nix::{
    ifaddrs::getifaddrs,
    net::if_::{InterfaceFlags, if_indextoname, if_nametoindex},
};

use super::Host;
use crate::{
    IpPrefix,
    platform::{
        AddressFamily, CommandRunner, InterfaceInfo, NetworkControl, RouteInfo, SystemRoute,
    },
};

/// Keep the physical default and the zero /8 intact for interface discovery.
pub(crate) fn protected_routes(configured: &[IpPrefix]) -> Vec<IpPrefix> {
    let mut routes = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |prefix| {
        if seen.insert(prefix) {
            routes.push(prefix);
        }
    };
    for &prefix in configured {
        if prefix.bits() != 0 {
            push(SystemRoute::new(prefix, 0).masked_prefix());
            continue;
        }
        for i in 0..8 {
            let ip = if prefix.address().is_ipv4() {
                IpAddr::V4(Ipv4Addr::from(1u32 << (24 + i)))
            } else {
                IpAddr::V6(Ipv6Addr::from(1u128 << (120 + i)))
            };
            push(IpPrefix::new(ip, 8 - i).expect("prefix length <= 8"));
        }
    }
    routes
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Route {
    prefix: IpPrefix,
    interface: String,
    gateway: Option<String>,
}

impl Route {
    fn execute(&self, runner: &dyn CommandRunner, action: &str, escape: bool) -> io::Result<()> {
        let family = if self.prefix.address().is_ipv4() {
            "-inet"
        } else {
            "-inet6"
        };
        let dest = self.prefix.to_string();
        let mut args = vec!["-n", action, family, "-net", &dest];
        if let Some(gateway) = &self.gateway {
            args.push(gateway);
        } else {
            args.extend(["-interface", &self.interface]);
        }
        if escape {
            args.extend(["-fib", "1"]);
        }
        // Darwin route(8) can exit successfully after printing a write
        // failure. Its normal output ends in the gateway/interface.
        // FreeBSD can append " fib N" even for the process default table.
        let detail = match runner.output("route", &args, "") {
            Ok(text) => {
                let reply = text.trim();
                let reply = match reply.rsplit_once(" fib ") {
                    Some((route, fib)) if fib.parse::<u32>().is_ok() => route,
                    _ => reply,
                };
                if reply.is_empty()
                    || reply.ends_with(self.gateway.as_deref().unwrap_or(&self.interface))
                {
                    return Ok(());
                }
                text
            }
            Err(error) => error.to_string(),
        };
        if action == "delete"
            && (detail.contains("not in table") || detail.contains("No such process"))
        {
            return Ok(());
        }
        let kind = if detail.contains("File exists") || detail.contains("already in table") {
            io::ErrorKind::AlreadyExists
        } else {
            io::ErrorKind::Other
        };
        Err(io::Error::new(
            kind,
            format!("route {}: {}", args.join(" "), detail.trim()),
        ))
    }
}

struct Physical<'a> {
    name: &'a str,
    gateway: &'a str,
    ip: IpAddr,
}

// Account for both the current Netif column and older Refs/Use/Netif dumps.
fn defaults(table: &str, family: AddressFamily) -> Vec<Physical<'_>> {
    let mut netif = 3;
    let mut routes = Vec::new();
    for line in table.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.first() == Some(&"Destination") {
            netif = fields
                .iter()
                .position(|f| f.eq_ignore_ascii_case("netif"))
                .unwrap_or(3);
            continue;
        }
        let [dest, gateway, flags, ..] = fields.as_slice() else {
            continue;
        };
        if !matches!(*dest, "default" | "0.0.0.0/0" | "::/0")
            || !flags.contains('U')
            || !flags.contains('G')
        {
            continue;
        }
        let Some(&name) = fields.get(netif) else {
            continue;
        };
        let Ok(ip) = gateway.split('%').next().unwrap_or_default().parse() else {
            continue;
        };
        if AddressFamily::of(ip) == family {
            routes.push(Physical { name, gateway, ip });
        }
    }
    routes
}

fn connected_prefixes(name: &str) -> io::Result<Vec<IpPrefix>> {
    Ok(getifaddrs()?
        .filter(|entry| entry.interface_name == name)
        .filter_map(|entry| {
            let (addr, mask) = (entry.address?, entry.netmask?);
            let (ip, bits) = if let Some(addr) = addr.as_sockaddr_in() {
                (
                    IpAddr::V4(addr.ip()),
                    u32::from(mask.as_sockaddr_in()?.ip()).leading_ones(),
                )
            } else {
                let mut ip = addr.as_sockaddr_in6()?.ip();
                if ip.is_unicast_link_local() {
                    // FreeBSD can embed the interface index in the second
                    // word of a link-local address returned by the kernel.
                    // The gateway from netstat carries a separate %zone.
                    let mut segments = ip.segments();
                    segments[1] = 0;
                    ip = Ipv6Addr::from(segments);
                }
                (
                    IpAddr::V6(ip),
                    u128::from(mask.as_sockaddr_in6()?.ip()).leading_ones(),
                )
            };
            IpPrefix::new(ip, bits as u8).ok()
        })
        .collect())
}

#[derive(Default)]
struct Mirror {
    // Connected routes may already be supplied by net.add_addr_allfibs.
    // Never delete routes which were present before we started.
    entries: Vec<(Route, bool)>,
}

impl Mirror {
    fn clear(&mut self, runner: &dyn CommandRunner) -> io::Result<()> {
        let mut errors = Vec::new();
        self.entries.reverse();
        self.entries.retain(|(route, owned)| {
            if *owned && let Err(error) = route.execute(runner, "delete", true) {
                errors.push(error.to_string());
                return true;
            }
            false
        });
        self.entries.reverse();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")))
        }
    }

    fn replace(&mut self, runner: &dyn CommandRunner, desired: Vec<Route>) -> io::Result<()> {
        if self.entries.iter().map(|(r, _)| r).eq(&desired) {
            return Ok(());
        }
        self.clear(runner)?;
        for route in desired {
            let owned = match route.execute(runner, "add", true) {
                Ok(()) => true,
                Err(error)
                    if error.kind() == io::ErrorKind::AlreadyExists
                        && route.matches_existing(runner) =>
                {
                    false
                }
                Err(error) => {
                    if let Err(rollback) = self.clear(runner) {
                        return Err(io::Error::other(format!(
                            "{error}; escape rollback failed: {rollback}"
                        )));
                    }
                    return Err(error);
                }
            };
            self.entries.push((route, owned));
        }
        Ok(())
    }
}

impl Route {
    fn matches_existing(&self, runner: &dyn CommandRunner) -> bool {
        let family = if self.prefix.address().is_ipv4() {
            "-inet"
        } else {
            "-inet6"
        };
        let Ok(info) = runner.output(
            "route",
            &[
                "-n",
                "get",
                family,
                "-net",
                &self.prefix.to_string(),
                "-fib",
                "1",
            ],
            "",
        ) else {
            return false;
        };
        let field = |key| {
            info.lines()
                .find_map(|line| line.trim().strip_prefix(key).map(str::trim))
        };
        field("interface:") == Some(&self.interface)
            && self
                .gateway
                .as_deref()
                .is_none_or(|gw| field("gateway:") == Some(gw))
    }
}

pub(super) struct Control {
    host: Host,
    gateway: Ipv4Addr,
    runner: Arc<dyn CommandRunner>,
    mirror: Mutex<Mirror>,
}

impl Control {
    pub(super) fn new(host: Host, gateway: Ipv4Addr, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            host,
            gateway,
            runner,
            mirror: Mutex::default(),
        }
    }

    fn system_route(&self, route: &SystemRoute, action: &str) -> io::Result<()> {
        let interface = if_indextoname(route.ifindex)?
            .to_string_lossy()
            .into_owned();
        let gateway = (self.host == Host::Darwin && route.prefix.address().is_ipv4())
            .then(|| self.gateway.to_string());
        Route {
            prefix: route.masked_prefix(),
            interface,
            gateway,
        }
        .execute(self.runner.as_ref(), action, false)
    }

    fn table(&self, family: AddressFamily) -> io::Result<String> {
        let name = match family {
            AddressFamily::Ipv4 => "inet",
            AddressFamily::Ipv6 => "inet6",
        };
        self.runner.output("netstat", &["-rnW", "-f", name], "")
    }

    fn escape_routes(
        &self,
        fixed: Option<&str>,
        mut connected: impl FnMut(&str, IpAddr) -> Option<IpPrefix>,
    ) -> io::Result<Vec<Route>> {
        let mut routes = Vec::new();
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            let table = self.table(family)?;
            for physical in defaults(&table, family) {
                if fixed.is_some_and(|name| physical.name != name) {
                    continue;
                }
                let Some(prefix) = connected(physical.name, physical.ip) else {
                    continue;
                };
                for (prefix, gateway) in [
                    (prefix, None),
                    (
                        IpPrefix::new(physical.ip, 0).map_err(io::Error::other)?,
                        Some(physical.gateway.to_owned()),
                    ),
                ] {
                    routes.push(Route {
                        prefix: SystemRoute::new(prefix, 0).masked_prefix(),
                        interface: physical.name.to_owned(),
                        gateway,
                    });
                }
                break;
            }
        }
        if routes.is_empty() {
            return Err(io::Error::other(
                "no physical default route with a connected gateway",
            ));
        }
        Ok(routes)
    }
}

impl NetworkControl for Control {
    fn add_route(&self, route: &SystemRoute) -> io::Result<()> {
        self.system_route(route, "add")
    }

    fn delete_route(&self, route: &SystemRoute) -> io::Result<()> {
        self.system_route(route, "delete")
    }

    fn interface_by_name(&self, name: &str) -> io::Result<InterfaceInfo> {
        let index = if_nametoindex(name)?;
        let flags = getifaddrs()?
            .find(|entry| entry.interface_name == name)
            .ok_or_else(|| io::Error::other("interface disappeared"))?
            .flags;
        Ok(InterfaceInfo {
            index,
            name: name.to_owned(),
            up: flags.contains(InterfaceFlags::IFF_UP),
            loopback: flags.contains(InterfaceFlags::IFF_LOOPBACK),
        })
    }

    fn interface_by_index(&self, index: u32) -> io::Result<InterfaceInfo> {
        self.interface_by_name(&if_indextoname(index)?.to_string_lossy())
    }

    fn routes(&self, family: AddressFamily) -> io::Result<Vec<RouteInfo>> {
        let table = self.table(family)?;
        Ok(defaults(&table, family)
            .into_iter()
            .filter_map(|route| {
                let ifindex = if_nametoindex(route.name).ok()?;
                if self.host == Host::FreeBsd
                    && !connected_prefixes(route.name)
                        .ok()?
                        .iter()
                        .any(|p| p.contains(route.ip))
                {
                    return None;
                }
                Some(RouteInfo {
                    prefix_len: 0,
                    ifindex,
                    priority: 0,
                    has_destination: false,
                })
            })
            .collect())
    }

    fn prepare_outbound(&self) -> io::Result<()> {
        if self.host == Host::Darwin {
            return Ok(());
        }
        let sysctl = |key| -> io::Result<u32> {
            self.runner
                .output("sysctl", &["-n", key], "")?
                .trim()
                .parse()
                .map_err(|_| io::Error::other(format!("invalid sysctl {key}")))
        };
        if sysctl("net.fibs")? < 2 {
            return Err(io::Error::other(
                "automatic outbound interface on FreeBSD needs a second routing table: add net.fibs=2 to /boot/loader.conf and reboot",
            ));
        }
        if sysctl("net.my_fibnum")? == 1 {
            return Err(io::Error::other(
                "routing table 1 is reserved as the escape table; start in another FIB",
            ));
        }
        Ok(())
    }

    fn sync_outbound(
        &self,
        interface: Option<&InterfaceInfo>,
        auto_tun_index: Option<u32>,
    ) -> io::Result<()> {
        if self.host == Host::Darwin {
            return Ok(());
        }
        let mut mirror = self.mirror.lock().unwrap_or_else(|e| e.into_inner());
        let Some(interface) = interface else {
            return mirror.clear(self.runner.as_ref());
        };
        if !interface.up || interface.loopback {
            return Err(io::Error::other("default route interface is not usable"));
        }
        // Discover each family before replacing the mirror, so a transient
        // discovery failure retains the old FIB. Automatic mode can have
        // different physical uplinks for IPv4 and IPv6.
        let fixed = auto_tun_index.is_none().then_some(interface.name.as_str());
        let desired = self.escape_routes(fixed, |name, gateway| {
            let candidate = self.interface_by_name(name).ok()?;
            if !candidate.up || candidate.loopback || auto_tun_index == Some(candidate.index) {
                return None;
            }
            connected_prefixes(name)
                .ok()?
                .into_iter()
                .find(|p| p.contains(gateway))
        })?;
        mirror.replace(self.runner.as_ref(), desired)
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn watch_routes(
        &self,
        refresh: Box<dyn Fn(io::Result<()>) + Send>,
    ) -> io::Result<Option<Box<dyn Send + Sync>>> {
        Ok(Some(Box::new(super::super::monitor::Monitor::start(
            refresh,
        )?)))
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = self.sync_outbound(None, None);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::Mock;
    use super::*;

    fn prefix(ip: &str, bits: u8) -> IpPrefix {
        IpPrefix::new(ip.parse().unwrap(), bits).unwrap()
    }

    #[test]
    fn protected_defaults_mask_deduplicate_and_preserve_order() {
        let routes = protected_routes(&[
            prefix("0.0.0.0", 0),
            prefix("128.1.2.3", 1),
            prefix("::", 0),
            prefix("2001:db8::1", 64),
            prefix("2001:db8::2", 64),
        ]);
        assert_eq!(routes.len(), 17);
        assert_eq!(routes[0], prefix("1.0.0.0", 8));
        assert_eq!(routes[7], prefix("128.0.0.0", 1));
        assert_eq!(routes[8], prefix("100::", 8));
        assert_eq!(routes[15], prefix("8000::", 1));
        assert_eq!(routes[16], prefix("2001:db8::", 64));
        for ip in ["0.9.9.9", "::1"] {
            assert!(!routes.iter().any(|r| r.contains(ip.parse().unwrap())));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn route_commands_rollback_only_successful_adds_in_reverse() {
        use crate::platform::AppliedRoutes;

        // Resolve only the host's loopback index; all writes go to Mock.
        let index = if_nametoindex("lo").unwrap();
        let runner = Mock::new(&[
            ("route -n add -inet -net 10.1.0.0/16 10.0.0.1", ""),
            ("route -n add -inet6 -net 2001:db8::/64 -interface lo", ""),
            (
                "route -n add -inet -net 10.2.0.0/16 10.0.0.1",
                "add net 10.2.0.0: gateway 10.0.0.1: File exists",
            ),
            (
                "route -n delete -inet6 -net 2001:db8::/64 -interface lo",
                "not in table",
            ),
            ("route -n delete -inet -net 10.1.0.0/16 10.0.0.1", ""),
            (
                "route -n add -inet -net 10.1.0.0/16 -interface lo",
                "add net 10.1.0.0/16: gateway lo fib 0",
            ),
            ("route -n delete -inet -net 10.1.0.0/16 -interface lo", ""),
        ]);
        let network = |host| {
            Arc::new(Control::new(
                host,
                "10.0.0.1".parse().unwrap(),
                runner.clone(),
            ))
        };
        let routes = [
            prefix("10.1.1.1", 16),
            prefix("2001:db8::1", 64),
            prefix("10.2.0.0", 16),
        ];
        assert!(AppliedRoutes::apply(network(Host::Darwin), index, &routes).is_err());
        let mut applied =
            AppliedRoutes::apply(network(Host::FreeBsd), index, &routes[..1]).unwrap();
        applied.revert().unwrap();
        applied.revert().unwrap();
        runner.finished();
    }

    #[test]
    fn escape_preflight_dual_stack_refresh_and_cleanup() {
        let runner = Mock::new(&[
            ("sysctl -n net.fibs", "1"),
            ("sysctl -n net.fibs", "2"),
            ("sysctl -n net.my_fibnum", "1"),
            ("sysctl -n net.fibs", "2\n"),
            ("sysctl -n net.my_fibnum", "0\n"),
            (
                "netstat -rnW -f inet",
                "Destination Gateway Flags Nhop# Mtu Netif Metric Expire\ndefault 10.3.0.1 UG 2 1500 em1\ndefault 10.2.0.1 U 3 1500 em0\ndefault 10.2.0.2 UGS 4 1500 em0",
            ),
            (
                "netstat -rnW -f inet6",
                "Destination Gateway Flags Netif Expire\ndefault fe80::1%em0 UGS em0",
            ),
            (
                "route -n add -inet -net 10.2.0.0/24 -interface em0 -fib 1",
                "route already in table",
            ),
            (
                "route -n get -inet -net 10.2.0.0/24 -fib 1",
                " interface: em0",
            ),
            (
                "route -n add -inet -net 0.0.0.0/0 10.2.0.2 -fib 1",
                "add net 0.0.0.0/0: gateway 10.2.0.2 fib 1",
            ),
            (
                "route -n add -inet6 -net fe80::/64 -interface em0 -fib 1",
                "",
            ),
            ("route -n add -inet6 -net ::/0 fe80::1%em0 -fib 1", ""),
            ("netstat -rnW -f inet", "error"),
            ("route -n delete -inet6 -net ::/0 fe80::1%em0 -fib 1", ""),
            (
                "route -n delete -inet6 -net fe80::/64 -interface em0 -fib 1",
                "",
            ),
            ("route -n delete -inet -net 0.0.0.0/0 10.2.0.2 -fib 1", ""),
            (
                "route -n add -inet -net 10.2.0.0/24 -interface em0 -fib 1",
                "",
            ),
            ("route -n add -inet -net 0.0.0.0/0 10.2.0.2 -fib 1", "error"),
            (
                "route -n delete -inet -net 10.2.0.0/24 -interface em0 -fib 1",
                "",
            ),
        ]);
        let control = Control::new(Host::FreeBsd, Ipv4Addr::LOCALHOST, runner.clone());
        assert!(control.prepare_outbound().is_err());
        assert!(control.prepare_outbound().is_err());
        control.prepare_outbound().unwrap();
        let connected = [prefix("10.2.0.11", 24), prefix("fe80::a", 64)];
        let connected = |_: &str, gateway| connected.iter().copied().find(|p| p.contains(gateway));
        let desired = control.escape_routes(Some("em0"), connected).unwrap();
        let mut mirror = Mirror::default();
        mirror.replace(runner.as_ref(), desired.clone()).unwrap();
        mirror.replace(runner.as_ref(), desired.clone()).unwrap();
        assert!(control.escape_routes(Some("em0"), connected).is_err());
        assert_eq!(mirror.entries.len(), 4);
        assert!(
            mirror
                .replace(runner.as_ref(), desired[..2].to_vec())
                .is_err()
        );
        assert!(mirror.entries.is_empty());
        runner.finished();
    }

    #[test]
    fn escape_discovers_split_defaults_and_restricts_fixed_interface() {
        let ipv4 = (
            "netstat -rnW -f inet",
            "Destination Gateway Flags Netif\ndefault 10.1.0.1 UG utun10\ndefault 10.2.0.1 UG em0",
        );
        let ipv6 = (
            "netstat -rnW -f inet6",
            "Destination Gateway Flags Netif\ndefault fe80::1%em1 UGS em1",
        );
        let runner = Mock::new(&[ipv4, ipv6, ipv4, ipv6]);
        let control = Control::new(Host::FreeBsd, Ipv4Addr::LOCALHOST, runner.clone());
        let connected = |name: &str, _: IpAddr| match name {
            "em0" => Some(prefix("10.2.0.2", 24)),
            "em1" => Some(prefix("fe80::2", 64)),
            _ => None,
        };
        let automatic = control.escape_routes(None, connected).unwrap();
        assert_eq!(automatic.len(), 4);
        assert_eq!(automatic[1].interface, "em0");
        assert_eq!(automatic[3].interface, "em1");
        assert_eq!(automatic[3].gateway.as_deref(), Some("fe80::1%em1"));
        let fixed = control.escape_routes(Some("em1"), connected).unwrap();
        assert_eq!(fixed, automatic[2..]);
        runner.finished();
    }
}
