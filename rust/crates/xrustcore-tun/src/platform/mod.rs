//! Operating-system TUN platform helpers: system routes, system DNS and
//! outbound interface selection.
//!
//! The modules here are intentionally split into pure planning/rollback code
//! and platform backends so host networking can be tested without touching
//! the host. Linux uses a safe `nix`-backed rtnetlink client and
//! `resolvectl`; macOS and FreeBSD use `route`, `netstat` and native
//! resolver tools.
//!
//! On macOS and FreeBSD, `gateway` is the remote address (default
//! `169.254.10.1/30`), not the host address. Both retain the physical default
//! route and monitor AF_ROUTE while outbound binding is enabled. FreeBSD
//! requires a dedicated FIB 1 for that option. DNS takeover uses resolvconf
//! on FreeBSD. On macOS it saves enabled services' manual DNS settings in
//! memory, applies the gateway via networksetup and checks the primary
//! resolver with scutil. Restore requires normal shutdown; no persistent
//! backup is written and supplemental domain resolvers are not replaced.

pub mod dns;
mod leaks;
pub mod routing;
pub use leaks::expand_leaks;
#[cfg(windows)]
pub mod windows;
#[cfg(any(windows, test))]
mod windows_plan;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    all(test, target_os = "linux")
))]
pub(crate) mod bsd;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use bsd::bsd_network_control;
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    all(test, target_os = "linux")
))]
pub use bsd::gateway_pair;

#[cfg(target_os = "linux")]
mod netlink;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
mod monitor;

pub use dns::{CommandRunner, SystemCommandRunner, SystemDns, resolvectl_args, system_dns_addrs};
#[cfg(target_os = "linux")]
pub use netlink::BoundRoutes;
pub use routing::{
    AddressFamily, AppliedRoutes, DefaultRoute, InterfaceInfo, NetworkControl, ROUTE_PRIORITY,
    RouteInfo, SystemRoute, select_outbound_interface, system_network_control,
};
