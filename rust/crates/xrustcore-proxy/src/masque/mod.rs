//! MASQUE CONNECT-IP proxy layer (port of Go `proxy/masque`).
//!
//! The HTTP/2 and HTTP/3 CONNECT-IP transport lives in
//! `xrustcore-transport::masque`; this module adds the proxy protocol logic:
//! Basic-auth validation, server address pools and tunnel fan-out over a
//! shared `xrustcore-tun` stack, plus the client-side tunnel that opens TCP and
//! UDP flows through its own userspace stack and resolves names with the
//! configured in-tunnel `remoteDNS` servers.

mod auth;
mod client;
mod config;
mod device;
mod pool;
mod server;

pub use auth::{
    MasqueAuthenticator, MasqueUser, MasqueUsers, StaticMasqueAuth, auth_request_filter,
    parse_basic_authorization, unauthorized_reject,
};
pub use client::MasqueClientTunnel;
pub use config::{MasqueProxyConfig, MasqueServerConfig};
pub use pool::{MasqueXmuxPool, XmuxLease, XmuxPool, XmuxSelection, XmuxTunnel};
pub use server::{
    MasqueProxyServer, MasqueServerHandler, MasqueTunnelRegistration, MasqueTunnelRegistry,
};

use xrustcore_transport::{TransportError, connectip::ConnectIpError};

/// Failure in the MASQUE proxy layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MasqueError {
    #[error("{0}")]
    InvalidConfig(String),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    ConnectIp(#[from] ConnectIpError),
    #[error(transparent)]
    Tun(#[from] xrustcore_tun::Error),
    #[error(transparent)]
    Dns(#[from] xrustcore_dns::DnsError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("MASQUE: {0}")]
    Protocol(String),
}
