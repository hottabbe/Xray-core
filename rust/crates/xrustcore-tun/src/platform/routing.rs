//! System route installation, interface lookup and the outbound-interface
//! selector (Go `tun_linux.go` `findOutboundInterface`/`findDefaultInterface`).

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use crate::IpPrefix;

/// Priority used for every `autoSystemRoutingTable` route, as in Go
/// (`netlink.Route{Priority: 1}`).
pub const ROUTE_PRIORITY: u32 = 1;

/// Address family used for route dump requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    pub const fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

/// One route added to the system routing table for the TUN interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemRoute {
    pub prefix: IpPrefix,
    pub ifindex: u32,
    pub priority: u32,
}

impl SystemRoute {
    pub fn new(prefix: IpPrefix, ifindex: u32) -> Self {
        Self {
            prefix,
            ifindex,
            priority: ROUTE_PRIORITY,
        }
    }

    /// Destination prefix with host bits cleared, as it is written to the
    /// kernel (`netip.Prefix.Masked` in Go).
    pub fn masked_prefix(&self) -> IpPrefix {
        let address = match self.prefix.address() {
            IpAddr::V4(ip) => {
                let bits = u32::from(self.prefix.bits());
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
            }
            IpAddr::V6(ip) => {
                let bits = u32::from(self.prefix.bits());
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
            }
        };
        IpPrefix::new(address, self.prefix.bits()).unwrap_or(self.prefix)
    }
}

/// Route entry returned by an interface/route table query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteInfo {
    pub prefix_len: u8,
    pub ifindex: u32,
    pub priority: u32,
    pub has_destination: bool,
}

/// Operating-system interface information used by route/DNS setup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceInfo {
    pub index: u32,
    pub name: String,
    pub up: bool,
    pub loopback: bool,
}

/// Default route candidate from a route dump.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DefaultRoute {
    pub prefix_len: u8,
    pub ifindex: u32,
    pub priority: u32,
}

/// Network operations needed by the TUN platform layer.
/// Tests implement this trait to exercise route rollback and interface
/// selection without touching the host network.
pub trait NetworkControl: Send + Sync {
    fn add_route(&self, route: &SystemRoute) -> io::Result<()>;
    fn delete_route(&self, route: &SystemRoute) -> io::Result<()>;
    fn interface_by_name(&self, name: &str) -> io::Result<InterfaceInfo>;
    fn interface_by_index(&self, index: u32) -> io::Result<InterfaceInfo>;
    fn routes(&self, family: AddressFamily) -> io::Result<Vec<RouteInfo>>;

    /// Windows compares metrics across both families and prefers Wi-Fi.
    fn default_interface(&self, tun_index: u32) -> io::Result<InterfaceInfo> {
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            if let Ok(interface) = find_default_interface(self, family, tun_index) {
                return Ok(interface);
            }
        }
        Err(io::Error::other("no usable outbound interface found"))
    }

    /// Validate optional OS routing resources before installing a controller.
    fn prepare_outbound(&self) -> io::Result<()> {
        Ok(())
    }

    /// Refresh the FreeBSD escape table or Windows weak-host guard;
    /// `None` reverts the previous interface's state. In automatic mode
    /// `auto_tun_index` identifies the tunnel to exclude from route discovery.
    fn sync_outbound(
        &self,
        _interface: Option<&InterfaceInfo>,
        _auto_tun_index: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }

    /// Dropping the guard synchronously stops callbacks before route cleanup.
    fn watch_routes(
        &self,
        _refresh: Box<dyn Fn(io::Result<()>) + Send>,
    ) -> io::Result<Option<Box<dyn Send + Sync>>> {
        Ok(None)
    }
}

/// Creates the native backend with the platform's default gateway.
pub fn system_network_control() -> io::Result<Arc<dyn NetworkControl>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(super::netlink::LinuxNetlink::new()?))
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        super::bsd_network_control(&[], Arc::new(super::SystemCommandRunner))
    }
    #[cfg(windows)]
    {
        Ok(super::windows::network_control(&[]))
    }
    #[cfg(target_os = "android")]
    {
        Ok(Arc::new(AndroidInterfaces))
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd"
    )))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "system TUN routing is unavailable on this platform",
        ))
    }
}

#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
struct AndroidInterfaces;

#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
impl NetworkControl for AndroidInterfaces {
    fn add_route(&self, _: &SystemRoute) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn delete_route(&self, _: &SystemRoute) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn interface_by_name(&self, name: &str) -> io::Result<InterfaceInfo> {
        let index = nix::net::if_::if_nametoindex(name)?;
        // Android only supports fixed-name selection. Go checks the index,
        // not interface flags, and lets SO_BINDTODEVICE enforce availability.
        // Avoid getifaddrs, which is unavailable below Android API 24.
        Ok(InterfaceInfo {
            index,
            name: name.to_owned(),
            up: true,
            loopback: false,
        })
    }

    fn interface_by_index(&self, index: u32) -> io::Result<InterfaceInfo> {
        let name = nix::net::if_::if_indextoname(index)?;
        self.interface_by_name(name.to_str().map_err(io::Error::other)?)
    }

    fn routes(&self, _: AddressFamily) -> io::Result<Vec<RouteInfo>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn default_interface(&self, _: u32) -> io::Result<InterfaceInfo> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "automatic outbound interface selection is not supported on Android",
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn android_only_resolves_fixed_interfaces_and_rejects_the_tun_itself() {
    let control = AndroidInterfaces;
    let index = nix::net::if_::if_nametoindex("lo").unwrap();
    assert_eq!(
        select_outbound_interface(&control, Some(0), "lo")
            .unwrap()
            .index,
        index
    );
    assert!(select_outbound_interface(&control, Some(index), "lo").is_err());
    assert_eq!(
        select_outbound_interface(&control, Some(index), "")
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

/// Routes installed by one TUN instance, deleted in reverse order on revert
/// or drop. Mirrors Go `LinuxTun.setSystemRoutes`/`unsetSystemRoutes`.
pub struct AppliedRoutes {
    control: Arc<dyn NetworkControl>,
    routes: Vec<SystemRoute>,
}

impl AppliedRoutes {
    pub fn apply(
        control: Arc<dyn NetworkControl>,
        ifindex: u32,
        prefixes: &[IpPrefix],
    ) -> io::Result<Self> {
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let prefixes = &super::bsd::protected_routes(prefixes);
        let mut applied = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            let route = SystemRoute::new(*prefix, ifindex);
            if let Err(error) = control.add_route(&route) {
                let rollback = delete_routes(&control, &applied);
                let mut message = format!("failed to add system route {prefix}: {error}");
                if let Err(rollback_error) = rollback {
                    message.push_str(&format!("; rollback failed: {rollback_error}"));
                }
                return Err(io::Error::other(message));
            }
            applied.push(route);
        }
        Ok(Self {
            control,
            routes: applied,
        })
    }

    /// Deletes every applied route in reverse order and clears the list, even
    /// if a deletion fails (like Go `unsetSystemRoutes`).
    pub fn revert(&mut self) -> io::Result<()> {
        let routes = std::mem::take(&mut self.routes);
        delete_routes(&self.control, &routes)
    }

    pub fn routes(&self) -> &[SystemRoute] {
        &self.routes
    }
}

impl Drop for AppliedRoutes {
    fn drop(&mut self) {
        if !self.routes.is_empty() {
            let _ = self.revert();
        }
    }
}

fn delete_routes(control: &Arc<dyn NetworkControl>, routes: &[SystemRoute]) -> io::Result<()> {
    let mut errors = Vec::new();
    for route in routes.iter().rev() {
        if let Err(error) = control.delete_route(route) {
            errors.push(format!(
                "failed to delete system route {}: {error}",
                route.prefix
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("; ")))
    }
}

/// Mirrors Go `findOutboundInterface(tunIndex, fixedName)`.
///
/// `configured` is empty for automatic selection (Go passes `""` after
/// replacing `"auto"`), otherwise it is a fixed interface name. A `None`
/// `tun_index` means the TUN interface identity is unavailable; fixed names
/// are still resolved, automatic selection fails.
pub fn select_outbound_interface(
    control: &dyn NetworkControl,
    tun_index: Option<u32>,
    configured: &str,
) -> io::Result<InterfaceInfo> {
    if !configured.is_empty() {
        let interface = control.interface_by_name(configured)?;
        if tun_index == Some(interface.index) {
            return Err(io::Error::other(
                "outbound interface cannot be the TUN interface",
            ));
        }
        return Ok(interface);
    }

    let Some(tun_index) = tun_index else {
        return Err(io::Error::other(
            "TUN interface index is unavailable for automatic outbound interface selection",
        ));
    };

    control.default_interface(tun_index)
}

fn find_default_interface(
    control: &(impl NetworkControl + ?Sized),
    family: AddressFamily,
    tun_index: u32,
) -> io::Result<InterfaceInfo> {
    let routes = control.routes(family)?;
    let mut selected: Option<InterfaceInfo> = None;
    let mut selected_priority: Option<u32> = None;
    for route in routes {
        // Go skips routes whose destination mask has a non-zero prefix
        // length; routes without RTA_DST are the kernel default routes.
        if route.prefix_len != 0 {
            continue;
        }
        if route.ifindex == 0 || route.ifindex == tun_index {
            continue;
        }
        let Ok(interface) = control.interface_by_index(route.ifindex) else {
            continue;
        };
        if !interface.up || interface.loopback {
            continue;
        }
        let replace = match selected_priority {
            None => true,
            Some(priority) => route.priority < priority,
        };
        if replace {
            selected = Some(interface);
            selected_priority = Some(route.priority);
        }
    }
    selected.ok_or_else(|| io::Error::other("physical default route not found"))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Mock {
        events: Mutex<Vec<String>>,
        fail_add_at: Option<usize>,
        fail_delete: bool,
        interfaces: Vec<InterfaceInfo>,
        routes: Vec<(AddressFamily, RouteInfo)>,
    }

    impl NetworkControl for Mock {
        fn add_route(&self, route: &SystemRoute) -> io::Result<()> {
            let mut events = self.events.lock().unwrap();
            if self.fail_add_at == Some(events.len()) {
                events.push(format!("add-fail {}", route.prefix));
                return Err(io::Error::other("boom"));
            }
            events.push(format!(
                "add {} {} {}",
                route.prefix, route.ifindex, route.priority
            ));
            Ok(())
        }

        fn delete_route(&self, route: &SystemRoute) -> io::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(format!("del {}", route.prefix));
            if self.fail_delete {
                Err(io::Error::other("del boom"))
            } else {
                Ok(())
            }
        }

        fn interface_by_name(&self, name: &str) -> io::Result<InterfaceInfo> {
            self.interfaces
                .iter()
                .find(|interface| interface.name == name)
                .cloned()
                .ok_or_else(|| io::Error::other("not found"))
        }

        fn interface_by_index(&self, index: u32) -> io::Result<InterfaceInfo> {
            self.interfaces
                .iter()
                .find(|interface| interface.index == index)
                .cloned()
                .ok_or_else(|| io::Error::other("not found"))
        }

        fn routes(&self, family: AddressFamily) -> io::Result<Vec<RouteInfo>> {
            Ok(self
                .routes
                .iter()
                .filter(|(entry_family, _)| *entry_family == family)
                .map(|(_, route)| *route)
                .collect())
        }
    }

    fn prefix(value: &str) -> IpPrefix {
        value.parse().unwrap()
    }

    #[test]
    fn applies_and_reverts_routes_in_reverse_order() {
        let mock = Arc::new(Mock::default());
        let mut applied = AppliedRoutes::apply(
            mock.clone(),
            7,
            &[prefix("198.51.100.0/24"), prefix("2001:db8::/48")],
        )
        .unwrap();
        assert_eq!(
            mock.events.lock().unwrap().as_slice(),
            ["add 198.51.100.0/24 7 1", "add 2001:db8::/48 7 1"]
        );
        applied.revert().unwrap();
        assert_eq!(
            mock.events.lock().unwrap().as_slice(),
            [
                "add 198.51.100.0/24 7 1",
                "add 2001:db8::/48 7 1",
                "del 2001:db8::/48",
                "del 198.51.100.0/24"
            ]
        );
        applied.revert().unwrap();
        assert_eq!(mock.events.lock().unwrap().len(), 4);
    }

    #[test]
    fn failed_add_rolls_back_previous_routes_and_drop_is_cleanup() {
        let mock = Arc::new(Mock {
            fail_add_at: Some(1),
            ..Mock::default()
        });
        let error = AppliedRoutes::apply(
            mock.clone(),
            3,
            &[prefix("10.0.0.0/8"), prefix("10.1.0.0/16")],
        )
        .err()
        .unwrap();
        assert!(
            error
                .to_string()
                .contains("failed to add system route 10.1.0.0/16")
        );
        assert_eq!(
            mock.events.lock().unwrap().as_slice(),
            [
                "add 10.0.0.0/8 3 1",
                "add-fail 10.1.0.0/16",
                "del 10.0.0.0/8"
            ]
        );

        let mock = Arc::new(Mock::default());
        {
            let _applied =
                AppliedRoutes::apply(mock.clone(), 4, &[prefix("192.0.2.0/24")]).unwrap();
        }
        assert_eq!(
            mock.events.lock().unwrap().as_slice(),
            ["add 192.0.2.0/24 4 1", "del 192.0.2.0/24"]
        );
    }

    #[test]
    fn route_masks_host_bits() {
        let route = SystemRoute::new(prefix("192.168.1.7/24"), 1);
        assert_eq!(route.masked_prefix(), prefix("192.168.1.0/24"));
        let route = SystemRoute::new(prefix("2001:db8::1/64"), 1);
        assert_eq!(route.masked_prefix(), prefix("2001:db8::/64"));
        let route = SystemRoute::new(prefix("0.0.0.0/0"), 1);
        assert_eq!(route.masked_prefix(), prefix("0.0.0.0/0"));
    }

    fn interfaces() -> Vec<InterfaceInfo> {
        vec![
            InterfaceInfo {
                index: 1,
                name: "lo".into(),
                up: true,
                loopback: true,
            },
            InterfaceInfo {
                index: 2,
                name: "eth0".into(),
                up: true,
                loopback: false,
            },
            InterfaceInfo {
                index: 3,
                name: "eth1".into(),
                up: true,
                loopback: false,
            },
            InterfaceInfo {
                index: 4,
                name: "down0".into(),
                up: false,
                loopback: false,
            },
            InterfaceInfo {
                index: 9,
                name: "tun0".into(),
                up: true,
                loopback: false,
            },
        ]
    }

    #[test]
    fn selects_fixed_interface_and_rejects_tun_interface() {
        let mock = Mock {
            interfaces: interfaces(),
            ..Mock::default()
        };
        let selected = select_outbound_interface(&mock, Some(9), "eth1").unwrap();
        assert_eq!(selected.index, 3);
        let error = select_outbound_interface(&mock, Some(9), "tun0").unwrap_err();
        assert!(error.to_string().contains("cannot be the TUN interface"));
        let error = select_outbound_interface(&mock, Some(9), "missing0").unwrap_err();
        assert!(error.to_string().contains("not found"));
    }

    #[test]
    fn automatic_selection_prefers_ipv4_lowest_priority_and_skips_tun_loopback_down() {
        let mock = Mock {
            interfaces: interfaces(),
            routes: vec![
                (
                    AddressFamily::Ipv4,
                    RouteInfo {
                        prefix_len: 0,
                        ifindex: 2,
                        priority: 100,
                        has_destination: false,
                    },
                ),
                (
                    AddressFamily::Ipv4,
                    RouteInfo {
                        prefix_len: 0,
                        ifindex: 3,
                        priority: 50,
                        has_destination: false,
                    },
                ),
                (
                    AddressFamily::Ipv4,
                    RouteInfo {
                        prefix_len: 24,
                        ifindex: 2,
                        priority: 1,
                        has_destination: true,
                    },
                ),
                (
                    AddressFamily::Ipv4,
                    RouteInfo {
                        prefix_len: 0,
                        ifindex: 9,
                        priority: 0,
                        has_destination: false,
                    },
                ),
                (
                    AddressFamily::Ipv4,
                    RouteInfo {
                        prefix_len: 0,
                        ifindex: 1,
                        priority: 0,
                        has_destination: false,
                    },
                ),
                (
                    AddressFamily::Ipv4,
                    RouteInfo {
                        prefix_len: 0,
                        ifindex: 4,
                        priority: 0,
                        has_destination: false,
                    },
                ),
                (
                    AddressFamily::Ipv6,
                    RouteInfo {
                        prefix_len: 0,
                        ifindex: 2,
                        priority: 0,
                        has_destination: false,
                    },
                ),
            ],
            ..Mock::default()
        };
        let selected = select_outbound_interface(&mock, Some(9), "").unwrap();
        assert_eq!(selected.name, "eth1");

        let mock = Mock {
            interfaces: interfaces(),
            routes: vec![(
                AddressFamily::Ipv6,
                RouteInfo {
                    prefix_len: 0,
                    ifindex: 2,
                    priority: 10,
                    has_destination: false,
                },
            )],
            ..Mock::default()
        };
        let selected = select_outbound_interface(&mock, Some(9), "").unwrap();
        assert_eq!(selected.name, "eth0");

        let mock = Mock {
            interfaces: interfaces(),
            ..Mock::default()
        };
        let error = select_outbound_interface(&mock, Some(9), "").unwrap_err();
        assert!(error.to_string().contains("no usable outbound interface"));
        let error = select_outbound_interface(&mock, None, "").unwrap_err();
        assert!(error.to_string().contains("unavailable"));
    }
}
