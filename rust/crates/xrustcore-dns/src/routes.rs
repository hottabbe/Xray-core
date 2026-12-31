//! Route availability probe for `queryStrategy: UseSystem`.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const PROBE_TTL: Duration = Duration::from_millis(100);

/// Checks whether IPv4 and IPv6 routes are available, mirroring Go
/// `common/utils.CheckRoutes`. The probe only connects a UDP socket; it never
/// sends a DNS query.
pub fn check_routes() -> (bool, bool) {
    if !is_gui_platform() {
        static ONCE: OnceLock<(bool, bool)> = OnceLock::new();
        return *ONCE.get_or_init(probe_routes);
    }

    static CACHE: Mutex<Option<(Instant, (bool, bool))>> = Mutex::new(None);
    let now = Instant::now();
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    if let Some((expires, routes)) = *cache
        && expires > now
    {
        return routes;
    }
    let routes = probe_routes();
    *cache = Some((now + PROBE_TTL, routes));
    routes
}

fn probe_routes() -> (bool, bool) {
    (
        probe(
            SocketAddr::from((Ipv4Addr::new(192, 33, 4, 12), 53)),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        ),
        probe(
            SocketAddr::from((
                Ipv6Addr::new(0x2001, 0x0500, 0x0002, 0, 0, 0, 0, 0x000c),
                53,
            )),
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        ),
    )
}

fn probe(remote: SocketAddr, local: SocketAddr) -> bool {
    UdpSocket::bind(local)
        .and_then(|socket| socket.connect(remote))
        .is_ok()
}

fn is_gui_platform() -> bool {
    if cfg!(any(
        target_os = "android",
        target_os = "ios",
        target_os = "windows",
        target_os = "macos"
    )) {
        return true;
    }
    if cfg!(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd"
    )) {
        if matches!(
            std::env::var("XDG_SESSION_TYPE").as_deref(),
            Ok("wayland" | "x11")
        ) {
            return true;
        }
        if std::env::var_os("DISPLAY").is_some_and(|value| !value.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|value| !value.is_empty())
        {
            return true;
        }
    }
    false
}

pub(crate) fn family_allowed(ip: IpAddr, routes: (bool, bool)) -> bool {
    match ip {
        IpAddr::V4(_) => routes.0,
        IpAddr::V6(_) => routes.1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_filtering_uses_injected_route_availability() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(family_allowed(v4, (true, false)));
        assert!(!family_allowed(v6, (true, false)));
        assert!(!family_allowed(v4, (false, true)));
        assert!(family_allowed(v6, (false, true)));
        assert!(!family_allowed(v4, (false, false)));
        assert!(!family_allowed(v6, (false, false)));
    }
}
