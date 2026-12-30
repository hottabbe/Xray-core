//! CONNECT-IP (RFC 9484) and the Cloudflare WARP variant.
//!
//! This module is transport-independent: capsules and IP packets travel over
//! a byte stream (`TunnelRead`/`TunnelWrite`) and optionally an HTTP/3 QUIC
//! datagram transport (`DatagramTransport`).

mod address;
mod capsule;
mod checksum;
mod conn;
mod icmp;
mod ip;
mod iprange;
mod pool;
pub mod varint;

pub use address::{IpPrefix, assigned_local_addrs};
pub use capsule::{
    AddressAssignCapsule, AddressRequestCapsule, AssignedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN,
    CAPSULE_TYPE_ADDRESS_REQUEST, CAPSULE_TYPE_DATAGRAM, CAPSULE_TYPE_ROUTE_ADVERTISEMENT, Capsule,
    CapsuleError, IpRoute, RouteAdvertisementCapsule, parse_address_assign, parse_address_request,
    parse_capsule, parse_capsule_body, parse_route_advertisement,
};
pub use checksum::{calculate_ipv4_checksum, ipv4_checksum_valid};
pub use conn::{
    AddressRequest, ConnectIpConn, ConnectIpError, DatagramError, DatagramTransport,
    MAX_CAPSULE_PACKET_SIZE, MAX_QUEUED_CAPSULES, MAX_QUEUED_DATAGRAMS, TunnelRead, TunnelWrite,
    WriteResult,
};
pub(crate) use conn::{HTTP3_EXCESSIVE_LOAD, HTTP3_NO_ERROR, HTTP3_REQUEST_CANCELLED};
pub use icmp::{IPV4_MIN_MTU, IPV6_MIN_MTU, IcmpError, compose_icmp_too_large_packet, min_mtu};
pub use ip::{
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPV4_HEADER_LEN, IPV6_HEADER_LEN, IpError, IpHeader, IpVersion,
    inspect_incoming_packet, prepare_outgoing_packet,
};
pub use iprange::{last_ip_in_prefix, range_to_prefixes};
pub use pool::{AddressPool, PoolError};

/// Default MASQUE server MTU / minimum tunnel packet size (Go `MinPacketSize`).
pub const MIN_PACKET_SIZE: usize = 1280;

/// Default MASQUE request path (Go `masque.DefaultPath`).
pub const DEFAULT_PATH: &str = "/.well-known/masque/ip/*/*/";

/// Cloudflare WARP defaults (Go `masque.WarpHost` / `WarpPath`).
pub const WARP_HOST: &str = "cloudflareaccess.com";
pub const WARP_PATH: &str = "/";
