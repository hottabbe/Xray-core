//! Network address and destination types, wire codecs, and Tokio socket I/O.
//!
//! Socket operations require a Tokio runtime with I/O enabled, and dials
//! also require its time driver.

mod codec;
mod controller;
mod diagnostics;
mod dial;
mod keepalive;
mod listen;
mod process;
mod resolver;
mod socket;
mod sockopt;

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::TryFromIntError,
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

pub use codec::AddressCodec;
pub use controller::{SocketController, set_dialer_controller, set_listener_controller};
pub use diagnostics::{DialDiagnostics, DialEvent, note_socket_protect_failure};
pub use dial::{
    AddressFamilyPreference, DialOptions, DomainStrategy, OutboundInterfaceGuard, TcpRace,
    default_dial_timeout, default_dial_timeout_with_env, dial_tcp, dial_udp, hray_fast_dial,
    install_outbound_interface, outbound_interface,
};
pub use keepalive::{TcpKeepAliveConfig, TcpKeepAliveError, hray_tcp_keepalive};
pub use listen::{ListenOptions, listen_tcp, listen_udp};
pub use process::{
    ProcessFinder, ProcessInfo, ProcessLookupError, find_process, set_process_finder,
};
#[cfg(windows)]
pub use resolver::set_tun_resolver;
pub use resolver::{SystemResolver, set_system_resolver, system_lookup, system_resolver};
pub use socket::{AddressAttempt, AddressAttempts, SocketError};
#[cfg(unix)]
pub use socket::{dial_unix, listen_unix};
pub use sockopt::{
    CustomSockopt, SocketOptions, TproxyMode, bind_transparent_udp, is_local_ip,
    recv_udp_with_original, tcp_original_destination,
};

/// An invalid textual address or wire address field.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AddressError {
    /// The network prefix is unsupported.
    #[error("unsupported network")]
    Network,
    /// Missing separator or malformed bracketed host.
    #[error("invalid host:port syntax")]
    HostPort,
    /// The port is not a decimal number in the u16 range.
    #[error("invalid port")]
    Port,
    /// Invalid IP literal, domain, or Unix name.
    #[error("invalid address")]
    Address,
    /// The wire format cannot represent this address family.
    #[error("unsupported address family")]
    Family,
    /// The domain exceeds the one-byte length limit.
    #[error("domain exceeds 255 bytes")]
    DomainLength,
    /// Unknown wire address type byte.
    #[error("unknown address type {0:#04x}")]
    Type(u8),
    /// Incomplete wire address or port.
    #[error("truncated address field")]
    Truncated,
}

/// TCP or UDP port. Zero is representable, as in `common/net.PortFromInt`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Port(u16);

impl TryFrom<u32> for Port {
    type Error = TryFromIntError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        u16::try_from(value).map(Self)
    }
}

impl Port {
    /// Creates a port from its host-byte-order value.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Returns the port number in host byte order.
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl FromStr for Port {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AddressError::Port);
        }
        s.parse::<u16>().map(Self).map_err(|_| AddressError::Port)
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Transport network of a destination.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// TCP byte stream.
    Tcp,
    /// UDP datagrams.
    Udp,
    /// Unix-domain socket.
    Unix,
}

impl FromStr for Network {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "unix" => Ok(Self::Unix),
            _ => Err(AddressError::Network),
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Network {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Unix => "unix",
        }
    }
}

/// A socket host or a Unix-domain socket name, without a port.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Address {
    /// IPv4 literal.
    Ipv4(Ipv4Addr),
    /// IPv6 literal. Prefer `Address::from(IpAddr)` to normalize mapped IPv4.
    Ipv6(Ipv6Addr),
    /// DNS name, preserving spelling and case.
    Domain(String),
    /// Unix path or abstract socket name.
    Unix(String),
}

impl From<IpAddr> for Address {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::Ipv4(ip),
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(Self::Ipv6(ip), Self::Ipv4),
        }
    }
}

impl Address {
    /// Parses an IP literal or an ASCII domain; IPv6 brackets are optional.
    pub fn parse_host(s: &str) -> Result<Self, AddressError> {
        let s = s.trim();
        if let Some(ip) = parse_ip(s) {
            return Ok(ip);
        }
        if valid_domain(s) {
            return Ok(Self::Domain(s.to_owned()));
        }
        Err(AddressError::Address)
    }

    /// Creates a Unix-domain address, rejecting empty names and interior NULs.
    pub fn unix(name: &str) -> Result<Self, AddressError> {
        if name.is_empty() || name.contains('\0') {
            return Err(AddressError::Address);
        }
        Ok(Self::Unix(name.to_owned()))
    }
}

fn parse_ip(s: &str) -> Option<Address> {
    let ip = match s.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(ip) => IpAddr::V6(ip.parse::<Ipv6Addr>().ok()?),
        None => s.parse::<IpAddr>().ok()?,
    };
    Some(Address::from(ip))
}

fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

impl FromStr for Address {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.strip_prefix("unix:") {
            Some(name) => Self::unix(name),
            None => Self::parse_host(s),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip) => ip.fmt(f),
            Self::Ipv6(ip) => write!(f, "[{ip}]"),
            Self::Domain(name) => f.write_str(name),
            Self::Unix(name) => write!(f, "unix:{name}"),
        }
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// A complete transport destination. JSON uses `{network, address, port}`.
/// In text, a missing network prefix implies TCP.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "DestinationFields")]
pub struct Destination {
    /// Transport network.
    pub network: Network,
    /// Host or Unix-domain socket name.
    pub address: Address,
    /// Transport port, zero for Unix sockets.
    pub port: Port,
}

#[derive(Deserialize)]
struct DestinationFields {
    network: Network,
    address: Address,
    #[serde(default)]
    port: Port,
}

impl TryFrom<DestinationFields> for Destination {
    type Error = AddressError;

    fn try_from(fields: DestinationFields) -> Result<Self, Self::Error> {
        Self::new(fields.network, fields.address, fields.port)
    }
}

/// A listener or a remote endpoint, using the same representation as a destination.
pub type Endpoint = Destination;

/// Endpoints in input order.
pub type Endpoints = Vec<Endpoint>;

impl Destination {
    /// The IP endpoint, without resolving domain names.
    pub fn socket_addr(&self) -> Option<std::net::SocketAddr> {
        let ip = match self.address {
            Address::Ipv4(ip) => IpAddr::V4(ip),
            Address::Ipv6(ip) => IpAddr::V6(ip).to_canonical(),
            _ => return None,
        };
        Some(std::net::SocketAddr::new(ip, self.port.get()))
    }

    /// Pairs a transport with a matching address family and port.
    pub fn new(network: Network, address: Address, port: Port) -> Result<Self, AddressError> {
        match (&address, network) {
            (Address::Unix(_), Network::Unix) if port.get() == 0 => {}
            (Address::Unix(_), _) | (_, Network::Unix) => return Err(AddressError::Family),
            _ => {}
        }
        let address = match address {
            Address::Ipv6(ip) => Address::from(IpAddr::V6(ip)),
            other => other,
        };
        Ok(Self {
            network,
            address,
            port,
        })
    }
}

impl FromStr for Destination {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (network, endpoint) = match s.split_once(':') {
            Some((scheme @ ("tcp" | "udp" | "unix"), endpoint)) => (
                scheme.parse()?,
                endpoint.strip_prefix("//").unwrap_or(endpoint),
            ),
            Some((_, endpoint)) if endpoint.starts_with("//") => return Err(AddressError::Network),
            _ => (Network::Tcp, s),
        };
        if network == Network::Unix {
            return Self::new(network, Address::unix(endpoint)?, Port::default());
        }
        let (host, port) = endpoint.rsplit_once(':').ok_or(AddressError::HostPort)?;
        let address = if host.is_empty() {
            Address::Ipv4(Ipv4Addr::UNSPECIFIED)
        } else if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
            return Err(AddressError::HostPort);
        } else {
            Address::parse_host(host)?
        };
        let port = if port.is_empty() {
            Port::default()
        } else {
            port.parse()?
        };
        Self::new(network, address, port)
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.address, self.network) {
            (Address::Unix(name), Network::Unix) => write!(f, "unix:{name}"),
            _ => write!(f, "{}:{}:{}", self.network, self.address, self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Port;

    #[test]
    fn accepts_the_full_port_range_without_truncating() {
        assert_eq!(Port::try_from(0).map(Port::get), Ok(0));
        assert_eq!(Port::try_from(65535).map(Port::get), Ok(u16::MAX));
        assert!(Port::try_from(65536).is_err());
        assert!(Port::try_from(u32::MAX).is_err());
    }
}
