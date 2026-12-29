//! Hysteria v2 proxy on top of authenticated Hysteria transport streams.
//!
//! Apply [`HysteriaServerConfig::configure_listener`] before listening. For
//! each accepted stream, dispatch `hysteria_datagram().is_some()` to
//! [`handle_hysteria_udp`] and the other streams to [`handle_hysteria`].
//! The transport already handles HTTP/3 auth and the `0x401` frame type.

pub mod client;
pub mod config;
pub mod protocol;
pub mod server;
pub mod udp;

use xrustcore_net::{Address, Destination, Network, Port};

use crate::ProxyError;
pub use client::{connect_hysteria, connect_hysteria_udp, connect_hysteria_with_early_data};
pub use config::{HysteriaClientConfig, HysteriaConfigError, HysteriaServerConfig, HysteriaUser};
pub use protocol::HysteriaError;
pub use server::{handle_hysteria, handle_hysteria_udp};
pub use udp::HysteriaUdpSession;

const INVALID_TARGET: &str = "invalid Hysteria destination";

// The wire carries NetAddr(), never a network prefix or a URL. In particular
// a literal host named "tcp" must not be interpreted as a scheme.
fn parse_target(addr: &str, network: Network) -> Option<Destination> {
    let (host, port) = addr.rsplit_once(':')?;
    if host.trim() != host || (host.contains(':') && !host.starts_with('[')) {
        return None;
    }
    let address = Address::parse_host(host).ok()?;
    let port: Port = port.parse().ok()?;
    if port.get() == 0 {
        return None;
    }
    Destination::new(network, address, port).ok()
}

fn net_addr(target: &Destination, network: Network) -> Result<String, ProxyError> {
    if target.network != network {
        return Err(ProxyError::Unsupported("Hysteria destination network"));
    }
    if target.port.get() == 0 || matches!(&target.address, Address::Unix(_)) {
        return Err(ProxyError::InvalidMessage(INVALID_TARGET));
    }
    // Destination fields are public. Validate manually constructed domains
    // too, including the port in the wire length limit.
    if let Address::Domain(host) = &target.address
        && (host.len() > protocol::MAX_ADDRESS_LENGTH
            || host.trim() != host
            || host.contains(':')
            || Address::parse_host(host).is_err())
    {
        return Err(ProxyError::InvalidMessage(INVALID_TARGET));
    }
    let addr = format!("{}:{}", target.address, target.port);
    if addr.len() > protocol::MAX_ADDRESS_LENGTH {
        return Err(ProxyError::InvalidMessage(INVALID_TARGET));
    }
    Ok(addr)
}
