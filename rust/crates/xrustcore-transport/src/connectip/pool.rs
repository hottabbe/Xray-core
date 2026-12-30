//! Address pool for MASQUE servers (port of `proxy/masque/pool.go`).

use std::{collections::HashSet, net::IpAddr};

use super::{
    address::IpPrefix,
    iprange::{last_ip_in_prefix, next_ip, prev_ip},
};

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PoolError {
    #[error("invalid address {0}")]
    InvalidAddress(String),
    #[error("address {0} is not a host address")]
    NotHostAddress(String),
    #[error("address {0} leaves no addresses to assign")]
    NoAddresses(String),
}

#[derive(Debug)]
pub struct AddressPool {
    prefix: IpPrefix,
    server: IpAddr,
    first: IpAddr,
    last: IpAddr,
    next: IpAddr,
    used: HashSet<IpAddr>,
}

impl AddressPool {
    /// Parse a server address with prefix length (`10.0.0.1/29` or
    /// `fd00::1/126`) and build a pool. The host bits of the server address
    /// are significant; the pool itself operates on the masked prefix.
    pub fn parse(value: &str) -> Result<Self, PoolError> {
        let (addr, bits) = value
            .split_once('/')
            .ok_or_else(|| PoolError::InvalidAddress(value.to_owned()))?;
        let addr = addr
            .parse::<IpAddr>()
            .map_err(|_| PoolError::InvalidAddress(value.to_owned()))?;
        let bits = bits
            .parse::<u8>()
            .map_err(|_| PoolError::InvalidAddress(value.to_owned()))?;
        Self::new(addr, bits)
    }

    /// Create a pool from a server address and prefix length. The server
    /// address is reserved and not allocated. IPv4 excludes the broadcast
    /// address, matching Go's `newAddressPool`.
    pub fn new(server: IpAddr, bits: u8) -> Result<Self, PoolError> {
        let shown = format!("{server}/{bits}");
        if let IpAddr::V6(ip) = server
            && ip.to_ipv4_mapped().is_some()
        {
            return Err(PoolError::InvalidAddress(shown));
        }
        let prefix = IpPrefix::from_unmasked(server, bits)
            .ok_or_else(|| PoolError::InvalidAddress(shown.clone()))?;
        let mut last = last_ip_in_prefix(prefix);
        if server == prefix.addr() || (server.is_ipv4() && server == last) {
            return Err(PoolError::NotHostAddress(shown));
        }
        if server.is_ipv4() {
            last = prev_ip(last).ok_or_else(|| PoolError::InvalidAddress(shown.clone()))?;
        }
        let first = next_ip(prefix.addr()).ok_or_else(|| PoolError::NoAddresses(shown.clone()))?;
        if first == last {
            return Err(PoolError::NoAddresses(shown));
        }
        Ok(Self {
            prefix,
            server,
            first,
            last,
            next: first,
            used: HashSet::new(),
        })
    }

    pub fn prefix(&self) -> IpPrefix {
        self.prefix
    }

    pub fn server(&self) -> IpAddr {
        self.server
    }

    pub fn allocate(&mut self) -> Option<IpAddr> {
        let mut addr = self.next;
        loop {
            let mut next = next_ip(addr).unwrap_or(self.first);
            if addr == self.last {
                next = self.first;
            }
            if !self.used.contains(&addr) && addr != self.server {
                self.used.insert(addr);
                self.next = next;
                return Some(addr);
            }
            if next == self.next {
                return None;
            }
            addr = next;
        }
    }

    pub fn release(&mut self, addr: IpAddr) {
        self.used.remove(&addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_without_server_and_broadcast() {
        let mut p = AddressPool::parse("10.0.0.1/29").unwrap();
        let mut all = Vec::new();
        while let Some(addr) = p.allocate() {
            all.push(addr.to_string());
        }
        assert_eq!(
            all,
            ["10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"]
        );
        assert_eq!(p.allocate(), None);
        p.release("10.0.0.4".parse().unwrap());
        assert_eq!(p.allocate().unwrap().to_string(), "10.0.0.4");
        assert_eq!(p.allocate(), None);

        let mut p = AddressPool::parse("fd00::1/126").unwrap();
        let mut all = Vec::new();
        while let Some(addr) = p.allocate() {
            all.push(addr.to_string());
        }
        assert_eq!(all, ["fd00::2", "fd00::3"]);

        let mut p = AddressPool::parse("10.0.0.2/30").unwrap();
        assert_eq!(p.allocate().unwrap().to_string(), "10.0.0.1");
        assert_eq!(p.allocate(), None);
    }

    #[test]
    fn rejects_network_broadcast_and_tiny_pools() {
        for input in [
            "10.0.0.0/24",
            "10.0.0.255/24",
            "10.0.0.1/31",
            "10.0.0.1/32",
            "fd00::1/127",
            "fd00::1/128",
            "::ffff:10.0.0.1/120",
        ] {
            assert!(AddressPool::parse(input).is_err(), "{input}");
        }
    }
}
