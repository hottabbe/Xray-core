//! Validated MASQUE server configuration and address pools.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use xrustcore_transport::connectip::{AddressPool, IpRoute, MIN_PACKET_SIZE};

use super::{MasqueError, MasqueUser, MasqueUsers};

/// Raw server settings from `proxy.masque.ServerConfig`.
#[derive(Clone, Debug)]
pub struct MasqueServerConfig {
    pub users: Vec<MasqueUser>,
    /// Server address prefixes (`10.13.0.1/24`, `fd13::1/64`).
    pub addresses: Vec<String>,
    pub mtu: u32,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub reject_udp_443: bool,
}

impl Default for MasqueServerConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            addresses: Vec::new(),
            mtu: 0,
            handshake_timeout: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(300),
            reject_udp_443: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PoolSpec {
    pub(crate) server: IpAddr,
    pub(crate) bits: u8,
}

/// Validated immutable server configuration shared by runtime and proxy.
#[derive(Clone, Debug)]
pub struct MasqueProxyConfig {
    pub(crate) users: MasqueUsers,
    pub(crate) pools: Vec<PoolSpec>,
    pub(crate) local_addrs: Vec<IpAddr>,
    pub(crate) mtu: usize,
    pub(crate) handshake_timeout: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) reject_udp_443: bool,
}

impl MasqueProxyConfig {
    pub fn new(config: &MasqueServerConfig) -> Result<Self, MasqueError> {
        let users = MasqueUsers::new(config.users.clone())?;
        if config.addresses.is_empty() {
            return Err(MasqueError::InvalidConfig(
                "MASQUE: \"address\" is not set".into(),
            ));
        }
        let mut pools = Vec::new();
        let mut local_addrs = Vec::new();
        let mut has_v4 = false;
        let mut has_v6 = false;
        for value in &config.addresses {
            let pool = AddressPool::parse(value).map_err(|error| {
                MasqueError::InvalidConfig(format!("MASQUE: invalid \"address\" {value}: {error}"))
            })?;
            let server = pool.server();
            let is_v4 = server.is_ipv4();
            if (is_v4 && has_v4) || (!is_v4 && has_v6) {
                return Err(MasqueError::InvalidConfig(
                    "MASQUE: \"address\" takes at most one IPv4 and one IPv6 prefix".into(),
                ));
            }
            has_v4 |= is_v4;
            has_v6 |= !is_v4;
            local_addrs.push(server);
            pools.push(PoolSpec {
                server,
                bits: pool.prefix().bits(),
            });
        }
        let mtu = match config.mtu {
            0 => MIN_PACKET_SIZE,
            mtu @ 1280..=65535 => mtu as usize,
            _ => {
                return Err(MasqueError::InvalidConfig(
                    "MASQUE: \"mtu\" must be between 1280 and 65535".into(),
                ));
            }
        };
        Ok(Self {
            users,
            pools,
            local_addrs,
            mtu,
            handshake_timeout: config.handshake_timeout,
            idle_timeout: config.idle_timeout,
            reject_udp_443: config.reject_udp_443,
        })
    }

    pub fn users(&self) -> &MasqueUsers {
        &self.users
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn local_addrs(&self) -> &[IpAddr] {
        &self.local_addrs
    }

    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn reject_udp_443(&self) -> bool {
        self.reject_udp_443
    }

    pub(crate) fn build_pools(&self) -> Result<Vec<AddressPool>, MasqueError> {
        self.pools
            .iter()
            .map(|pool| {
                AddressPool::new(pool.server, pool.bits).map_err(|error| {
                    MasqueError::InvalidConfig(format!(
                        "MASQUE: invalid \"address\" {}/{}: {error}",
                        pool.server, pool.bits
                    ))
                })
            })
            .collect()
    }
}

/// IPv4 and IPv6 default routes advertised by the server.
pub(crate) fn full_routes(addrs: &[IpAddr]) -> Vec<IpRoute> {
    let mut routes = Vec::new();
    if addrs.iter().any(IpAddr::is_ipv4) {
        routes.push(IpRoute::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            0,
        ));
    }
    if addrs.iter().any(IpAddr::is_ipv6) {
        routes.push(IpRoute::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::from([0xff; 16])),
            0,
        ));
    }
    routes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_addresses_users_and_mtu() {
        let user = MasqueUser::new("a@example.com".into(), "p".into(), 0).unwrap();
        let config = MasqueServerConfig {
            users: vec![user],
            addresses: vec!["10.0.0.1/24".into(), "fd00::1/64".into()],
            mtu: 1400,
            ..Default::default()
        };
        let proxy = MasqueProxyConfig::new(&config).unwrap();
        assert_eq!(proxy.mtu(), 1400);
        assert_eq!(proxy.local_addrs().len(), 2);
        assert_eq!(proxy.build_pools().unwrap().len(), 2);

        let mut bad = config.clone();
        bad.addresses = vec!["10.0.0.1/24".into(), "10.0.1.1/24".into()];
        assert!(MasqueProxyConfig::new(&bad).is_err());
        let mut bad = config.clone();
        bad.addresses.clear();
        assert!(MasqueProxyConfig::new(&bad).is_err());
        let mut bad = config.clone();
        bad.mtu = 1000;
        assert!(MasqueProxyConfig::new(&bad).is_err());
        let mut bad = config;
        bad.users
            .push(MasqueUser::new("A@example.com".into(), "q".into(), 0).unwrap());
        assert!(MasqueProxyConfig::new(&bad).is_err());
    }

    #[test]
    fn full_routes_cover_both_families() {
        let routes = full_routes(&["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()]);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].start, "0.0.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(
            routes[1].end,
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
                .parse::<IpAddr>()
                .unwrap()
        );
    }
}
