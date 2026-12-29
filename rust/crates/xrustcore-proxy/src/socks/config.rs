//! SOCKS5 outbound client configuration and protobuf conversion.
//!
//! Mirrors the Xray `xray.proxy.socks.ClientConfig` protobuf: the server
//! endpoint carries the proxy address and an optional
//! `xray.proxy.socks.Account` with RFC 1929 credentials. The async helper
//! [`super::connect_socks5`] operates on an already opened stream; the parsed
//! [`Socks5ClientConfig::server`] is used by callers to dial the proxy.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessageError,
    xray::{
        common::{
            net::{IpOrDomain, ip_or_domain},
            protocol::User as ProtoUser,
        },
        proxy::socks as proto,
    },
};

use super::{SocksAuth, SocksError, encode_auth};
use crate::DEFAULT_HANDSHAKE_TIMEOUT;

/// Configuration for [`super::connect_socks5`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Socks5ClientConfig {
    /// Optional RFC 1929 username/password credentials.
    ///
    /// When `Some`, the client offers only the username/password method and
    /// performs the RFC 1929 exchange; when `None`, it offers only no-auth.
    /// Offering exactly one method matches Go's `ClientHandshake`.
    pub auth: Option<SocksAuth>,
    /// Budget for the complete SOCKS5 handshake (greeting, optional auth,
    /// CONNECT request and reply). [`super::connect_socks5_with_timeout`] can
    /// override it per call.
    pub timeout: Duration,
    /// Optional SOCKS5 server endpoint parsed from protobuf `ClientConfig`.
    ///
    /// [`super::connect_socks5`] works on an already connected stream and does
    /// not use this field; runtime outbound integration can use it for dialing
    /// the proxy before calling the helper.
    pub server: Option<Destination>,
}

impl Default for Socks5ClientConfig {
    fn default() -> Self {
        Self {
            auth: None,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            server: None,
        }
    }
}

impl Socks5ClientConfig {
    /// Creates a no-auth client configuration with the default timeout.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets RFC 1929 username/password credentials.
    pub fn with_auth(mut self, auth: SocksAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Sets RFC 1929 credentials from a username and password.
    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.auth = Some(SocksAuth {
            username: username.into(),
            password: password.into(),
        });
        self
    }

    /// Sets the handshake timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the optional proxy server dial endpoint.
    pub fn with_server(mut self, server: Destination) -> Self {
        self.server = Some(server);
        self
    }
}

/// Errors returned when converting protobuf SOCKS5 client configuration.
#[derive(Debug, thiserror::Error)]
pub enum SocksClientConfigError {
    /// The client configuration has no `server` endpoint.
    #[error("SOCKS5 client config is missing a server endpoint")]
    MissingServer,
    /// The server endpoint has no address.
    #[error("SOCKS5 server endpoint is missing an address")]
    MissingAddress,
    /// An IP address payload had a length other than 4 or 16 bytes.
    #[error("invalid SOCKS5 server endpoint IP address length {0}")]
    InvalidIpLength(usize),
    /// The endpoint port was zero or outside the `u16` range.
    #[error("invalid SOCKS5 server endpoint port {0}")]
    InvalidPort(u32),
    /// A server endpoint user was present without an account payload.
    #[error("SOCKS5 user is missing an account")]
    MissingAccount,
    /// The account payload failed type checking or protobuf decoding.
    #[error("invalid SOCKS5 user account: {0}")]
    Account(#[from] TypedMessageError),
    /// The account has an empty username.
    #[error("SOCKS5 account username must not be empty")]
    EmptyUsername,
    /// The account cannot be encoded for SOCKS5 authentication.
    #[error("invalid SOCKS5 credentials: {0}")]
    Credentials(#[from] SocksError),
    /// The endpoint address was malformed.
    #[error("invalid SOCKS5 server endpoint address: {0}")]
    Address(#[from] AddressError),
}

impl TryFrom<&proto::ClientConfig> for Socks5ClientConfig {
    type Error = SocksClientConfigError;

    fn try_from(config: &proto::ClientConfig) -> Result<Self, Self::Error> {
        let server = config
            .server
            .as_ref()
            .ok_or(SocksClientConfigError::MissingServer)?;
        let address = server
            .address
            .as_ref()
            .ok_or(SocksClientConfigError::MissingAddress)?;
        let address = parse_proto_address(address)?;
        let port = u16::try_from(server.port)
            .map_err(|_| SocksClientConfigError::InvalidPort(server.port))?;
        if port == 0 {
            return Err(SocksClientConfigError::InvalidPort(0));
        }
        let destination = Destination::new(Network::Tcp, address, Port::new(port))?;
        let auth = match server.user.as_ref() {
            Some(user) => Some(parse_proto_user(user)?),
            None => None,
        };
        Ok(Self {
            auth,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            server: Some(destination),
        })
    }
}

impl TryFrom<proto::ClientConfig> for Socks5ClientConfig {
    type Error = SocksClientConfigError;

    fn try_from(config: proto::ClientConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

fn parse_proto_user(user: &ProtoUser) -> Result<SocksAuth, SocksClientConfigError> {
    let account = user
        .account
        .as_ref()
        .ok_or(SocksClientConfigError::MissingAccount)?;
    let account: proto::Account = account.unpack()?;
    if account.username.is_empty() {
        return Err(SocksClientConfigError::EmptyUsername);
    }
    let auth = SocksAuth {
        username: account.username,
        password: account.password,
    };
    encode_auth(&auth, &mut Vec::new())?;
    Ok(auth)
}

fn parse_proto_address(address: &IpOrDomain) -> Result<Address, SocksClientConfigError> {
    match address.address.as_ref() {
        Some(ip_or_domain::Address::Ip(bytes)) => parse_ip_bytes(bytes),
        Some(ip_or_domain::Address::Domain(domain)) => {
            Address::parse_host(domain).map_err(SocksClientConfigError::from)
        }
        None => Err(SocksClientConfigError::MissingAddress),
    }
}

fn parse_ip_bytes(bytes: &[u8]) -> Result<Address, SocksClientConfigError> {
    match bytes {
        [a, b, c, d] => Ok(Address::from(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)))),
        _ => {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| SocksClientConfigError::InvalidIpLength(bytes.len()))?;
            Ok(Address::from(IpAddr::V6(Ipv6Addr::from(octets))))
        }
    }
}
