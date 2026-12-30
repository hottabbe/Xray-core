use std::{collections::HashSet, net::IpAddr};

use xrustcore_net::{Address, Endpoint, Network};
use xrustcore_proto::xray::proxy::wireguard as proto;
use zeroize::Zeroizing;

use crate::{Error, Prefix, PresharedKey, PublicKey, Result, SecretKey, wire};

// IPv4's maximum UDP payload less the WireGuard transport header and tag.
// The socket-free device may also be used with carriers that fit larger frames.
const MAX_PROXY_MTU: usize = 65507 - 32;

#[derive(Debug, PartialEq, Eq)]
pub struct UserInfo {
    pub email: String,
    pub level: u32,
}

pub struct PeerConfig {
    pub public_key: PublicKey,
    /// An absent PSK is represented by 32 zero bytes, as in IKpsk2.
    pub pre_shared_key: PresharedKey,
    /// Domains are resolved by the caller, outside the device.
    pub endpoint: Option<Endpoint>,
    /// Persistent keepalive interval in seconds; zero disables it.
    pub keep_alive: u16,
    pub allowed_ips: Vec<Prefix>,
    pub user: Option<UserInfo>,
}

impl PeerConfig {
    pub fn new(public_key: PublicKey) -> Self {
        Self {
            public_key,
            pre_shared_key: PresharedKey::default(),
            endpoint: None,
            keep_alive: 0,
            allowed_ips: Vec::new(),
            user: None,
        }
    }

    fn validate_endpoint(&self) -> Result<()> {
        if let Some(ep) = &self.endpoint {
            let valid = match &ep.address {
                Address::Domain(name) => {
                    name.len() <= 254
                        && name
                            .strip_suffix('.')
                            .unwrap_or(name)
                            .split('.')
                            .all(|label| {
                                (1..=63).contains(&label.len())
                                    && !label.starts_with('-')
                                    && !label.ends_with('-')
                                    && label.bytes().all(|b| {
                                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
                                    })
                            })
                }
                Address::Ipv4(ip) => !ip.is_unspecified(),
                Address::Ipv6(ip) => !ip.is_unspecified(),
                Address::Unix(_) => false,
            };
            if ep.network != Network::Udp || ep.port.get() == 0 || !valid {
                return Err(Error::Endpoint);
            }
        }
        Ok(())
    }
}

impl TryFrom<proto::PeerConfig> for PeerConfig {
    type Error = Error;

    fn try_from(peer: proto::PeerConfig) -> Result<Self> {
        let psk = Zeroizing::new(peer.pre_shared_key);
        let mut cfg = Self::new(peer.public_key.parse()?);
        if !psk.is_empty() {
            cfg.pre_shared_key = psk.parse()?;
        }
        if !peer.endpoint.is_empty() {
            if peer.endpoint.starts_with("//") || peer.endpoint.contains(char::is_whitespace) {
                return Err(Error::Endpoint);
            }
            cfg.endpoint = Some(
                format!("udp:{}", peer.endpoint)
                    .parse()
                    .map_err(|_| Error::Endpoint)?,
            );
            cfg.validate_endpoint()?;
        }
        if !peer.keep_alive.is_empty() {
            cfg.keep_alive = peer
                .keep_alive
                .parse()
                .map_err(|_| Error::Config("invalid keepalive"))?;
        }
        cfg.allowed_ips = peer
            .allowed_ips
            .iter()
            .map(|ip| ip.parse())
            .collect::<Result<_>>()?;
        Ok(cfg)
    }
}

/// Validated again at device creation. Interface settings are provided to the
/// caller for setting up TUN and resolving DNS, not interpreted as peer routes.
pub struct DeviceConfig {
    pub secret_key: SecretKey,
    pub peers: Vec<PeerConfig>,
    pub local_addresses: Vec<IpAddr>,
    pub mtu: usize,
    pub reserved: [u8; 3],
    pub is_client: bool,
    pub no_kernel_tun: bool,
    pub dns: Vec<IpAddr>,
}

impl DeviceConfig {
    pub fn new(secret_key: SecretKey) -> Self {
        Self {
            secret_key,
            peers: Vec::new(),
            local_addresses: Vec::new(),
            mtu: 1420,
            reserved: [0; 3],
            is_client: false,
            no_kernel_tun: false,
            dns: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !(68..=wire::MAX_CONTENT).contains(&self.mtu) {
            return Err(Error::Config("invalid MTU"));
        }
        if self.peers.len() > (1 << 16) || (self.is_client && self.peers.is_empty()) {
            return Err(Error::Config("invalid peer count"));
        }
        let public = self.secret_key.public_key();
        let mut seen = HashSet::new();
        for peer in &self.peers {
            if peer.public_key == public || !seen.insert(peer.public_key) {
                return Err(Error::Config("duplicate or local peer key"));
            }
            if self.is_client && peer.endpoint.is_none() {
                return Err(Error::Endpoint);
            }
            peer.validate_endpoint()?;
        }
        Ok(())
    }
}

impl TryFrom<proto::DeviceConfig> for DeviceConfig {
    type Error = Error;

    fn try_from(value: proto::DeviceConfig) -> Result<Self> {
        let mut cfg = Self::new(Zeroizing::new(value.secret_key).parse()?);
        cfg.is_client = value.is_client;
        cfg.no_kernel_tun = value.no_kernel_tun;
        if value.mtu != 0 {
            cfg.mtu = value
                .mtu
                .try_into()
                .map_err(|_| Error::Config("invalid MTU"))?;
        }
        if cfg.mtu > MAX_PROXY_MTU {
            return Err(Error::Config("MTU exceeds WireGuard UDP payload limit"));
        }
        let mut local_addresses = HashSet::new();
        cfg.local_addresses = value
            .endpoint
            .iter()
            .map(|ip| {
                let address: IpAddr = if ip.contains('/') {
                    ip.parse::<Prefix>()?.address()
                } else {
                    ip.parse()
                        .map_err(|_| Error::Config("invalid local address"))?
                };
                if address.is_unspecified()
                    || address.is_loopback()
                    || address.is_multicast()
                    || !local_addresses.insert(address)
                {
                    return Err(Error::Config("invalid or duplicate local address"));
                }
                Ok(address)
            })
            .collect::<Result<_>>()?;
        if cfg.local_addresses.is_empty() {
            return Err(Error::Config("missing local addresses"));
        }
        cfg.dns = value
            .dns
            .iter()
            .map(|ip| ip.parse().map_err(|_| Error::Config("invalid DNS IP")))
            .collect::<Result<_>>()?;
        if !value.reserved.is_empty() {
            let reserved = value
                .reserved
                .try_into()
                .map_err(|_| Error::Config("invalid reserved bytes"))?;
            if value.is_client {
                cfg.reserved = reserved;
            }
        }
        if value.is_client {
            if !value.users.is_empty() {
                return Err(Error::Config("outbound must use peers"));
            }
            cfg.peers = value
                .peers
                .into_iter()
                .map(PeerConfig::try_from)
                .collect::<Result<_>>()?;
        } else {
            if !value.peers.is_empty() {
                return Err(Error::Config("inbound must use users"));
            }
            let mut emails = HashSet::new();
            for user in value.users {
                if !user.email.is_empty() && !emails.insert(user.email.clone()) {
                    return Err(Error::Config("duplicate WireGuard user email"));
                }
                let account = user
                    .account
                    .ok_or(Error::Config("missing peer account"))?
                    .unpack::<proto::PeerConfig>()
                    .map_err(|_| Error::Config("invalid peer account"))?;
                let mut peer = PeerConfig::try_from(account)?;
                // Xray's inbound learns the UDP endpoint from authenticated traffic.
                peer.endpoint = None;
                peer.user = Some(UserInfo {
                    email: user.email,
                    level: user.level,
                });
                cfg.peers.push(peer);
            }
        }
        let mut routes = HashSet::new();
        for peer in &cfg.peers {
            if peer.allowed_ips.is_empty() {
                return Err(Error::Config("empty allowed IPs"));
            }
            for prefix in &peer.allowed_ips {
                let (address, v4) = match prefix.address() {
                    IpAddr::V4(ip) => (u128::from(ip.to_bits()) << 96, true),
                    IpAddr::V6(ip) => (ip.to_bits(), false),
                };
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(prefix.bits()))
                    .unwrap_or(0);
                if !routes.insert((v4, address & mask, prefix.bits())) {
                    return Err(Error::Config("duplicate allowed IP prefix"));
                }
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }
}
