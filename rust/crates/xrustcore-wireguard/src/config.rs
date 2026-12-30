use std::{collections::HashSet, net::IpAddr};

use xrustcore_net::{Address, Endpoint, Network};
use xrustcore_proto::xray::proxy::wireguard as proto;
use zeroize::Zeroizing;

use crate::{Error, Prefix, PresharedKey, PublicKey, Result, SecretKey, wire};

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
        cfg.local_addresses = value
            .endpoint
            .iter()
            .map(|ip| {
                if ip.contains('/') {
                    Ok(ip.parse::<Prefix>()?.address())
                } else {
                    ip.parse()
                        .map_err(|_| Error::Config("invalid local address"))
                }
            })
            .collect::<Result<_>>()?;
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
            cfg.peers = value
                .peers
                .into_iter()
                .map(PeerConfig::try_from)
                .collect::<Result<_>>()?;
        } else {
            for user in value.users {
                let mut account = user
                    .account
                    .ok_or(Error::Config("missing peer account"))?
                    .unpack::<proto::PeerConfig>()
                    .map_err(|_| Error::Config("invalid peer account"))?;
                // Xray's inbound learns the UDP endpoint from authenticated traffic.
                account.endpoint.clear();
                let mut peer = PeerConfig::try_from(account)?;
                peer.user = Some(UserInfo {
                    email: user.email,
                    level: user.level,
                });
                cfg.peers.push(peer);
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }
}
