use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use xrustcore_net::Address;
use xrustcore_proto::xray::transport::internet::DomainStrategy;
use xrustcore_session::Inbound;

#[derive(Default)]
pub(crate) struct Sender {
    pub(crate) via: Option<Via>,
    pub(crate) target_strategy: DomainStrategy,
    pub(crate) dialer_proxy: bool,
}

#[derive(Clone)]
pub(crate) struct Via {
    address: Address,
    prefix: Option<u8>,
}

impl Via {
    pub(crate) fn new(address: Address, cidr: &str) -> io::Result<Self> {
        let prefix = if cidr.is_empty() {
            None
        } else {
            let max = match address {
                Address::Ipv4(_) => 32,
                Address::Ipv6(_) => 128,
                _ => 0,
            };
            let prefix = cidr
                .parse::<u8>()
                .ok()
                .filter(|prefix| max != 0 && *prefix <= max)
                .filter(|_| cidr.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid sendThrough CIDR: {address}/{cidr}"),
                    )
                })?;
            Some(prefix)
        };
        Ok(Self { address, prefix })
    }

    pub(crate) fn gateway(&self, inbound: &Inbound) -> io::Result<Option<Address>> {
        if let Some(prefix) = self.prefix {
            return Ok(Some(random_ip(&self.address, prefix)?));
        }
        let endpoint = match &self.address {
            Address::Domain(domain) if domain == "origin" => &inbound.local,
            Address::Domain(domain) if domain == "srcip" => &inbound.source,
            _ => return Ok(Some(self.address.clone())),
        };
        Ok(endpoint
            .as_ref()
            .and_then(|endpoint| address_ip(&endpoint.address))
            .map(Address::from))
    }
}

pub(crate) fn address_ip(address: &Address) -> Option<IpAddr> {
    match address {
        Address::Ipv4(ip) => Some((*ip).into()),
        Address::Ipv6(ip) => Some((*ip).into()),
        _ => None,
    }
}

pub(crate) fn source_ip(gateway: Option<&Address>) -> io::Result<Option<IpAddr>> {
    gateway
        .map(|gateway| {
            // Go's system dialer calls IP() on the gateway, which panics for
            // a generic domain passed directly through SenderConfig.
            address_ip(gateway).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid sendThrough source address: {gateway}"),
                )
            })
        })
        .transpose()
}

fn random_ip(address: &Address, prefix: u8) -> io::Result<Address> {
    fn random_host<const N: usize>(network: [u8; N], prefix: u8) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        xrustcore_util::fill_random(&mut bytes[usize::from(prefix / 8)..])?;
        for (index, (byte, network)) in bytes.iter_mut().zip(network).enumerate() {
            let kept = usize::from(prefix).saturating_sub(index * 8).min(8);
            let mask = (0xff00u16 >> kept) as u8;
            *byte = (network & mask) | (*byte & !mask);
        }
        Ok(bytes)
    }

    Ok(match address {
        Address::Ipv4(ip) => Address::Ipv4(Ipv4Addr::from(random_host(ip.octets(), prefix)?)),
        Address::Ipv6(ip) => Address::from(IpAddr::V6(Ipv6Addr::from(random_host(
            ip.octets(),
            prefix,
        )?))),
        _ => return Err(io::Error::other("sendThrough CIDR requires an IP address")),
    })
}

pub(crate) fn dynamic_strategy(strategy: DomainStrategy, original: &Address) -> DomainStrategy {
    use DomainStrategy::*;
    match (strategy, original) {
        (UseIp, Address::Ipv4(_)) => UseIp46,
        (UseIp, Address::Ipv6(_)) => UseIp64,
        (ForceIp, Address::Ipv4(_)) => ForceIp46,
        (ForceIp, Address::Ipv6(_)) => ForceIp64,
        _ => strategy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_masks_the_base_and_randomizes_only_host_bits() {
        for (base, prefix, network) in [
            ("127.0.0.255", "25", "127.0.0.128"),
            ("2001:db8:0:1:ff7f::1234", "73", "2001:db8:0:1:ff00::"),
            ("192.0.2.9", "0", "0.0.0.0"),
            ("::1", "128", "::1"),
        ] {
            let via = Via::new(Address::parse_host(base).unwrap(), prefix).unwrap();
            let network: IpAddr = network.parse().unwrap();
            let shifted = |ip| match ip {
                IpAddr::V4(ip) => u128::from(u32::from(ip))
                    .checked_shr(32 - u32::from(via.prefix.unwrap()))
                    .unwrap_or(0),
                IpAddr::V6(ip) => u128::from(ip)
                    .checked_shr(128 - u32::from(via.prefix.unwrap()))
                    .unwrap_or(0),
            };
            for _ in 0..32 {
                let ip = address_ip(&via.gateway(&Inbound::default()).unwrap().unwrap()).unwrap();
                assert_eq!(shifted(ip), shifted(network), "{base}/{prefix} drew {ip}");
            }
        }
        for (base, prefix) in [
            ("127.0.0.1", "33"),
            ("::1", "129"),
            ("127.0.0.1", "+1"),
            ("::1", "-1"),
        ] {
            assert!(Via::new(Address::parse_host(base).unwrap(), prefix).is_err());
        }
    }
}
