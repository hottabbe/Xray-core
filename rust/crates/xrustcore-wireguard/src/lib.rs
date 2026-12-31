//! WireGuard v1 device without sockets, background tasks or a TCP/IP stack.
//!
//! Give one event loop ownership of [`WireGuardDevice`]. Feed it local IP
//! packets via [`WireGuardDevice::encapsulate_ip`] and received UDP datagrams
//! via [`WireGuardDevice::handle_udp_packet`]. Send returned datagrams as-is;
//! drop invalid packets silently. Drain [`WireGuardDevice::poll_timeout`] until
//! it returns `None`, then sleep until [`WireGuardDevice::next_deadline`] or
//! new input. Pass the same monotonic time base to all calls.

mod config;
mod cookie;
mod device;
mod ip;
mod keys;
mod noise;
mod session;
mod timers;
pub mod wire;

#[cfg(test)]
mod vectors;

pub use config::{DeviceConfig, PeerConfig, UserInfo};
pub use device::{Datagram, Event, WireGuardDevice};
pub use ip::{AllowedIps, Prefix, packet_addresses};
pub use keys::{PresharedKey, PublicKey, SecretKey};
pub use timers::Time;

/// Errors are local diagnostics only. Never return error text to a peer.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("duplicate WireGuard peer key or AllowedIPs prefix")]
    DuplicatePeer,
    #[error("invalid WireGuard configuration: {0}")]
    Config(&'static str),
    #[error("invalid WireGuard key")]
    Key,
    #[error("WireGuard entropy unavailable")]
    Random,
    #[error("invalid WireGuard message")]
    Message,
    #[error("invalid inner IP packet")]
    Ip,
    #[error("WireGuard authentication failed")]
    Authentication,
    #[error("unknown WireGuard peer or receiver index")]
    UnknownPeer,
    #[error("missing or unresolved WireGuard endpoint")]
    Endpoint,
    #[error("no matching allowed IP")]
    NotAllowed,
    #[error("replayed or stale WireGuard message")]
    Replay,
    #[error("WireGuard session expired")]
    Expired,
    #[error("WireGuard handshake rate limit")]
    RateLimited,
    #[error("WireGuard staging queue full")]
    QueueFull,
    #[error("invalid WireGuard clock")]
    Clock,
}

pub type Result<T> = std::result::Result<T, Error>;
