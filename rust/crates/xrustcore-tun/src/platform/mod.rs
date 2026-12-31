//! Operating-system TUN platform helpers: system routes, system DNS and
//! outbound interface selection.
//!
//! The modules here are intentionally split into pure planning/rollback code
//! and platform backends so host networking can be tested without touching
//! the host. Linux uses a safe `nix`-backed rtnetlink client and
//! `resolvectl`; other platforms report explicit `Unsupported` errors when a
//! feature is requested.

pub mod dns;
pub mod routing;

#[cfg(target_os = "linux")]
mod netlink;

pub use dns::{CommandRunner, SystemCommandRunner, SystemDns, resolvectl_args, system_dns_addrs};
#[cfg(target_os = "linux")]
pub use netlink::BoundRoutes;
pub use routing::{
    AddressFamily, AppliedRoutes, DefaultRoute, InterfaceInfo, NetworkControl, ROUTE_PRIORITY,
    RouteInfo, SystemRoute, select_outbound_interface, system_network_control,
};
