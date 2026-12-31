//! Legacy Shadowsocks AEAD user, client and server configuration types.
//!
//! Go stores the cipher method and password per user in
//! `xray.proxy.shadowsocks.Account` (`password`, `cipher_type`), so a
//! single-port multi-user inbound may mix methods across users. The Rust
//! configuration mirrors that: every [`ShadowsocksUser`] carries its own
//! [`LegacyMethod`] and derived master key. Passwords and master keys are
//! redacted from `Debug` output.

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
        proxy::shadowsocks as proto,
    },
};

use super::{LegacyMethod, ShadowsocksError, derive_key_for_method};
use crate::{DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT};

/// A configured legacy Shadowsocks AEAD user.
#[derive(Clone, Eq)]
pub struct ShadowsocksUser {
    /// Cipher method for this user.
    pub method: LegacyMethod,
    master_key: Vec<u8>,
    /// Optional account email label.
    pub email: Option<String>,
    /// User policy level.
    pub level: u32,
    /// Runtime lifecycle shared with authentication snapshots of this account.
    pub lifecycle: crate::account::AccountLifecycle,
}

impl PartialEq for ShadowsocksUser {
    fn eq(&self, other: &Self) -> bool {
        self.method == other.method
            && self.master_key == other.master_key
            && self.email == other.email
            && self.level == other.level
    }
}

impl std::hash::Hash for ShadowsocksUser {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.method.hash(state);
        self.master_key.hash(state);
        self.email.hash(state);
        self.level.hash(state);
    }
}

impl ShadowsocksUser {
    /// Creates a user from a method and plaintext password, deriving the
    /// master key with OpenSSL EVP_BytesToKey-style iterative MD5.
    pub fn new(method: LegacyMethod, password: impl AsRef<[u8]>) -> Self {
        Self {
            method,
            master_key: derive_key_for_method(password.as_ref(), method),
            email: None,
            level: 0,
            lifecycle: Default::default(),
        }
    }

    /// Creates a user from an already derived master key.
    pub fn from_master_key(
        method: LegacyMethod,
        master_key: Vec<u8>,
    ) -> Result<Self, ShadowsocksError> {
        if master_key.len() != method.key_len() {
            return Err(ShadowsocksError::InvalidKeyLength {
                expected: method.key_len(),
                actual: master_key.len(),
            });
        }
        Ok(Self {
            method,
            master_key,
            email: None,
            level: 0,
            lifecycle: Default::default(),
        })
    }

    /// Sets the account email label.
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Sets the user policy level.
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    pub(super) fn master_key(&self) -> &[u8] {
        &self.master_key
    }
}

impl std::fmt::Debug for ShadowsocksUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksUser")
            .field("method", &self.method)
            .field("email", &self.email)
            .field("level", &self.level)
            .field("master_key", &"<redacted>")
            .finish()
    }
}

/// Configuration for [`super::handle_shadowsocks`].
#[derive(Clone, Debug)]
pub struct ShadowsocksServerConfig {
    /// Accepted users. Each user may use a different AEAD method; users are
    /// tried in order and the first successfully authenticated user wins,
    /// matching Go `Validator.Get`.
    pub users: Vec<ShadowsocksUser>,
    /// Budget for reading the request header and for dialing the target; each
    /// stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Maximum total relay time, including after a half-close.
    pub relay_timeout: Duration,
}

impl Default for ShadowsocksServerConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
        }
    }
}

impl ShadowsocksServerConfig {
    /// Creates a server configuration with the given users and default
    /// timeouts.
    pub fn new(users: impl IntoIterator<Item = ShadowsocksUser>) -> Self {
        Self {
            users: users.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Sets the handshake stage budget.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets the total relay budget.
    pub fn with_relay_timeout(mut self, timeout: Duration) -> Self {
        self.relay_timeout = timeout;
        self
    }
}

/// Configuration for [`super::connect_shadowsocks`] and
/// [`super::connect_shadowsocks_with_config`].
#[derive(Clone)]
pub struct ShadowsocksClientConfig {
    /// Cipher method used for the connection.
    pub method: LegacyMethod,
    master_key: Vec<u8>,
    /// Optional dial endpoint parsed from a protobuf `ClientConfig.server`.
    ///
    /// The connect helpers operate on an already connected stream and do not
    /// use this field; runtime outbound integration can use it for dialing.
    pub server: Option<Destination>,
    /// Budget for writing the request header (and early data, when used).
    pub handshake_timeout: Duration,
}

impl Default for ShadowsocksClientConfig {
    fn default() -> Self {
        Self {
            method: LegacyMethod::Aes128Gcm,
            master_key: derive_key_for_method(b"", LegacyMethod::Aes128Gcm),
            server: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

impl ShadowsocksClientConfig {
    /// Creates a client configuration from a method and plaintext password.
    pub fn from_password(method: LegacyMethod, password: impl AsRef<[u8]>) -> Self {
        Self {
            method,
            master_key: derive_key_for_method(password.as_ref(), method),
            server: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Creates a client configuration from an already derived master key.
    pub fn from_master_key(
        method: LegacyMethod,
        master_key: Vec<u8>,
    ) -> Result<Self, ShadowsocksError> {
        if master_key.len() != method.key_len() {
            return Err(ShadowsocksError::InvalidKeyLength {
                expected: method.key_len(),
                actual: master_key.len(),
            });
        }
        Ok(Self {
            method,
            master_key,
            server: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        })
    }

    /// Sets the optional server dial endpoint.
    pub fn with_server(mut self, server: Destination) -> Self {
        self.server = Some(server);
        self
    }

    /// Sets the request write budget.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Returns the configured cipher method.
    pub fn method(&self) -> LegacyMethod {
        self.method
    }

    pub(super) fn master_key(&self) -> &[u8] {
        &self.master_key
    }
}

impl std::fmt::Debug for ShadowsocksClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksClientConfig")
            .field("method", &self.method)
            .field("master_key", &"<redacted>")
            .field("server", &self.server)
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

/// Errors returned when converting protobuf Shadowsocks configuration.
#[derive(Debug, thiserror::Error)]
pub enum ShadowsocksConfigError {
    /// A user's `account` field was absent.
    #[error("Shadowsocks user is missing an account")]
    MissingAccount,
    /// The account payload failed type checking or protobuf decoding.
    #[error("invalid Shadowsocks user account: {0}")]
    Account(#[from] TypedMessageError),
    /// The protobuf cipher type is unknown or not an AEAD method.
    #[error("unsupported Shadowsocks cipher type {0}")]
    UnsupportedCipherType(i32),
    /// An account password is empty.
    #[error("Shadowsocks password is not specified")]
    EmptyPassword,
    /// The client configuration has no `server` endpoint.
    #[error("Shadowsocks client config is missing a server endpoint")]
    MissingServer,
    /// The client server endpoint has no `user`.
    #[error("Shadowsocks server endpoint is missing a user")]
    MissingUser,
    /// The client server endpoint has no address.
    #[error("Shadowsocks server endpoint is missing an address")]
    MissingAddress,
    /// An IP address payload had a length other than 4 or 16 bytes.
    #[error("invalid Shadowsocks server endpoint IP address length {0}")]
    InvalidIpLength(usize),
    /// The endpoint address was malformed.
    #[error("invalid Shadowsocks server endpoint address: {0}")]
    Address(#[from] AddressError),
    /// The endpoint port was zero or outside the `u16` range.
    #[error("invalid Shadowsocks server endpoint port {0}")]
    InvalidPort(u32),
    /// A codec/configuration key error occurred.
    #[error(transparent)]
    Protocol(#[from] ShadowsocksError),
}

fn method_from_cipher_type(cipher_type: i32) -> Result<LegacyMethod, ShadowsocksConfigError> {
    match proto::CipherType::try_from(cipher_type) {
        Ok(proto::CipherType::Aes128Gcm) => Ok(LegacyMethod::Aes128Gcm),
        Ok(proto::CipherType::Aes256Gcm) => Ok(LegacyMethod::Aes256Gcm),
        Ok(proto::CipherType::Chacha20Poly1305) => Ok(LegacyMethod::ChaCha20Poly1305),
        Ok(proto::CipherType::Xchacha20Poly1305) => Ok(LegacyMethod::XChaCha20Poly1305),
        Ok(proto::CipherType::Unknown) | Err(_) => {
            Err(ShadowsocksConfigError::UnsupportedCipherType(cipher_type))
        }
    }
}

fn user_from_proto(user: &ProtoUser) -> Result<ShadowsocksUser, ShadowsocksConfigError> {
    let account = user
        .account
        .as_ref()
        .ok_or(ShadowsocksConfigError::MissingAccount)?;
    let account: proto::Account = account.unpack()?;
    if account.password.is_empty() {
        return Err(ShadowsocksConfigError::EmptyPassword);
    }
    let method = method_from_cipher_type(account.cipher_type)?;
    let mut parsed = ShadowsocksUser::new(method, account.password.as_bytes());
    parsed.level = user.level;
    if !user.email.is_empty() {
        parsed.email = Some(user.email.clone());
    }
    Ok(parsed)
}

impl TryFrom<&proto::ServerConfig> for ShadowsocksServerConfig {
    type Error = ShadowsocksConfigError;

    fn try_from(config: &proto::ServerConfig) -> Result<Self, Self::Error> {
        let users = config
            .users
            .iter()
            .map(user_from_proto)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            users,
            ..Self::default()
        })
    }
}

impl TryFrom<proto::ServerConfig> for ShadowsocksServerConfig {
    type Error = ShadowsocksConfigError;

    fn try_from(config: proto::ServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

impl TryFrom<&proto::ClientConfig> for ShadowsocksClientConfig {
    type Error = ShadowsocksConfigError;

    fn try_from(config: &proto::ClientConfig) -> Result<Self, Self::Error> {
        let server = config
            .server
            .as_ref()
            .ok_or(ShadowsocksConfigError::MissingServer)?;
        let user = server
            .user
            .as_ref()
            .ok_or(ShadowsocksConfigError::MissingUser)?;
        let account = user
            .account
            .as_ref()
            .ok_or(ShadowsocksConfigError::MissingAccount)?;
        let account: proto::Account = account.unpack()?;
        if account.password.is_empty() {
            return Err(ShadowsocksConfigError::EmptyPassword);
        }
        let method = method_from_cipher_type(account.cipher_type)?;
        let address = server
            .address
            .as_ref()
            .ok_or(ShadowsocksConfigError::MissingAddress)?;
        let address = parse_proto_address(address)?;
        let port = u16::try_from(server.port)
            .map_err(|_| ShadowsocksConfigError::InvalidPort(server.port))?;
        if port == 0 {
            return Err(ShadowsocksConfigError::InvalidPort(0));
        }
        let destination = Destination::new(Network::Tcp, address, Port::new(port))?;
        Ok(Self::from_password(method, account.password.as_bytes()).with_server(destination))
    }
}

impl TryFrom<proto::ClientConfig> for ShadowsocksClientConfig {
    type Error = ShadowsocksConfigError;

    fn try_from(config: proto::ClientConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

fn parse_proto_address(address: &IpOrDomain) -> Result<Address, ShadowsocksConfigError> {
    match address.address.as_ref() {
        Some(ip_or_domain::Address::Ip(bytes)) => parse_ip_bytes(bytes),
        Some(ip_or_domain::Address::Domain(domain)) => {
            Address::parse_host(domain).map_err(ShadowsocksConfigError::from)
        }
        None => Err(ShadowsocksConfigError::MissingAddress),
    }
}

fn parse_ip_bytes(bytes: &[u8]) -> Result<Address, ShadowsocksConfigError> {
    match bytes {
        [a, b, c, d] => Ok(Address::from(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)))),
        _ => {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| ShadowsocksConfigError::InvalidIpLength(bytes.len()))?;
            Ok(Address::from(IpAddr::V6(Ipv6Addr::from(octets))))
        }
    }
}
