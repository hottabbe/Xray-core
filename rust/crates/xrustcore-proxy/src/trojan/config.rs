//! Trojan user, client and server configuration types.
//!
//! Trojan stores only the SHA-224 password hash on the wire: both server and
//! client configurations keep the 56-byte lowercase hexadecimal hash computed
//! from the password. Conversions from the generated
//! `xray.proxy.trojan.{ServerConfig,ClientConfig}` protobuf messages unpack the
//! generic `xray.common.protocol.User.account` payload and validate fallback
//! entries with the shared fallback table implementation.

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
        proxy::trojan as proto,
    },
};

use super::{PASSWORD_HASH_LEN, TrojanError, hash_password, parse_password_hash};
use crate::vless::fallback::{FallbackConfig, FallbackError, FallbackTable};
use crate::{DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT};

/// A configured Trojan user.
///
/// Go's `MemoryAccount` stores both the plaintext password and its key; the
/// wire protocol and validator only ever use the 56-byte lowercase hex
/// SHA-224 hash, which is all this type retains.
#[derive(Clone, Debug, Eq)]
pub struct TrojanUser {
    /// Lowercase hexadecimal SHA-224 password hash (`[u8; 56]`).
    pub hash: [u8; PASSWORD_HASH_LEN],
    /// Optional account email label.
    pub email: Option<String>,
    /// User policy level.
    pub level: u32,
    /// Runtime lifecycle shared with authentication snapshots of this account.
    pub lifecycle: crate::account::AccountLifecycle,
}

impl PartialEq for TrojanUser {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.email == other.email && self.level == other.level
    }
}

impl TrojanUser {
    /// Creates a user from a plaintext password, hashing it like Go
    /// `hexSha224`.
    pub fn new(password: impl AsRef<str>) -> Self {
        Self {
            hash: hash_password(password.as_ref()),
            email: None,
            level: 0,
            lifecycle: Default::default(),
        }
    }

    /// Alias for [`TrojanUser::new`] emphasizing that a plaintext password is
    /// hashed.
    pub fn from_password(password: impl AsRef<str>) -> Self {
        Self::new(password)
    }

    /// Creates a user from an already computed 56-byte hash.
    ///
    /// The hash must be 56 lowercase hexadecimal ASCII bytes; otherwise the
    /// same validation as [`parse_password_hash`] is applied.
    pub fn from_hash(hash: [u8; PASSWORD_HASH_LEN]) -> Result<Self, TrojanError> {
        parse_password_hash(&hash)?;
        Ok(Self {
            hash,
            email: None,
            level: 0,
            lifecycle: Default::default(),
        })
    }

    /// Creates a user from a textual 56-character lowercase hex hash.
    pub fn from_hash_hex(hash: &str) -> Result<Self, TrojanError> {
        let hash = parse_password_hash(hash.as_bytes())?;
        Ok(Self {
            hash,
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

    /// Returns the configured hash as a lowercase hexadecimal string.
    pub fn hash_hex(&self) -> String {
        String::from_utf8_lossy(&self.hash).into_owned()
    }

    /// Compares a wire hash against this user's hash in constant time.
    pub fn matches_hash(&self, candidate: &[u8; PASSWORD_HASH_LEN]) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(self.hash[..].ct_eq(&candidate[..]))
    }
}

/// Configuration for [`super::handle_trojan`].
#[derive(Clone, Debug)]
pub struct TrojanServerConfig {
    /// Accepted users. Duplicate hashes resolve to the last entry, matching
    /// Go's map-backed validator.
    pub users: Vec<TrojanUser>,
    /// Optional fallback table used for non-Trojan or unknown-hash streams.
    pub fallbacks: FallbackTable,
    /// Budget for reading the request header and for dialing the target; each
    /// stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Maximum total relay time, including after a half-close.
    pub relay_timeout: Duration,
}

impl Default for TrojanServerConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            fallbacks: FallbackTable::default(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
        }
    }
}

impl TrojanServerConfig {
    /// Creates a configuration with the given users and default timeouts.
    pub fn new(users: impl IntoIterator<Item = TrojanUser>) -> Self {
        Self {
            users: users.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Sets the fallback table.
    pub fn with_fallbacks(mut self, fallbacks: FallbackTable) -> Self {
        self.fallbacks = fallbacks;
        self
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

/// Configuration for [`super::connect_trojan`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrojanClientConfig {
    /// Client credentials (hash, optional email and level).
    pub user: TrojanUser,
    /// Optional dial endpoint parsed from a protobuf `ClientConfig.server`.
    ///
    /// [`super::connect_trojan`] operates on an already connected stream and
    /// does not use this field; runtime outbound integration can use it for
    /// dialing the server before wrapping the stream in TLS.
    pub server: Option<Destination>,
    /// Budget for writing the request header (and early data, when used).
    pub handshake_timeout: Duration,
}

impl Default for TrojanClientConfig {
    fn default() -> Self {
        Self {
            user: TrojanUser::new(""),
            server: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

impl TrojanClientConfig {
    /// Creates a client configuration for an explicit user.
    pub fn new(user: TrojanUser) -> Self {
        Self {
            user,
            ..Self::default()
        }
    }

    /// Creates a client configuration from a plaintext password.
    pub fn from_password(password: impl AsRef<str>) -> Self {
        Self::new(TrojanUser::new(password))
    }

    /// Creates a client configuration from an already hashed password.
    pub fn from_hash(hash: [u8; PASSWORD_HASH_LEN]) -> Result<Self, TrojanError> {
        Ok(Self::new(TrojanUser::from_hash(hash)?))
    }

    /// Creates a client configuration from a 56-character lowercase hex hash.
    pub fn from_hash_hex(hash: &str) -> Result<Self, TrojanError> {
        Ok(Self::new(TrojanUser::from_hash_hex(hash)?))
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

    /// Returns the configured 56-byte password hash.
    pub fn hash(&self) -> &[u8; PASSWORD_HASH_LEN] {
        &self.user.hash
    }
}

/// Errors returned when converting protobuf Trojan configuration.
#[derive(Debug, thiserror::Error)]
pub enum TrojanConfigError {
    /// A user's `account` field was absent.
    #[error("Trojan user is missing an account")]
    MissingAccount,
    /// The account payload failed type checking or protobuf decoding.
    #[error("invalid Trojan user account: {0}")]
    Account(#[from] TypedMessageError),
    /// The client configuration has no `server` endpoint.
    #[error("Trojan client config is missing a server endpoint")]
    MissingServer,
    /// The client server endpoint has no `user`.
    #[error("Trojan server endpoint is missing a user")]
    MissingUser,
    /// The client server endpoint has no address.
    #[error("Trojan server endpoint is missing an address")]
    MissingAddress,
    /// An IP address payload had a length other than 4 or 16 bytes.
    #[error("invalid Trojan server endpoint IP address length {0}")]
    InvalidIpLength(usize),
    /// The endpoint address was malformed.
    #[error("invalid Trojan server endpoint address: {0}")]
    Address(#[from] AddressError),
    /// The endpoint port was zero or outside the `u16` range.
    #[error("invalid Trojan server endpoint port {0}")]
    InvalidPort(u32),
    /// A fallback entry was invalid.
    #[error(transparent)]
    Fallback(#[from] FallbackError),
}

impl TryFrom<&proto::ServerConfig> for TrojanServerConfig {
    type Error = TrojanConfigError;

    fn try_from(config: &proto::ServerConfig) -> Result<Self, Self::Error> {
        let users = config
            .users
            .iter()
            .map(trojan_user_from_proto)
            .collect::<Result<Vec<_>, _>>()?;
        let fallbacks = config
            .fallbacks
            .iter()
            .map(trojan_fallback_from_proto)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            users,
            fallbacks: FallbackTable::new(fallbacks),
            ..Self::default()
        })
    }
}

impl TryFrom<proto::ServerConfig> for TrojanServerConfig {
    type Error = TrojanConfigError;

    fn try_from(config: proto::ServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

impl TryFrom<&proto::ClientConfig> for TrojanClientConfig {
    type Error = TrojanConfigError;

    fn try_from(config: &proto::ClientConfig) -> Result<Self, Self::Error> {
        let server = config
            .server
            .as_ref()
            .ok_or(TrojanConfigError::MissingServer)?;
        let user = server.user.as_ref().ok_or(TrojanConfigError::MissingUser)?;
        let user = trojan_user_from_proto(user)?;
        let address = server
            .address
            .as_ref()
            .ok_or(TrojanConfigError::MissingAddress)?;
        let address = parse_proto_address(address)?;
        let port =
            u16::try_from(server.port).map_err(|_| TrojanConfigError::InvalidPort(server.port))?;
        if port == 0 {
            return Err(TrojanConfigError::InvalidPort(0));
        }
        let destination = Destination::new(Network::Tcp, address, Port::new(port))?;
        Ok(Self {
            user,
            server: Some(destination),
            ..Self::default()
        })
    }
}

impl TryFrom<proto::ClientConfig> for TrojanClientConfig {
    type Error = TrojanConfigError;

    fn try_from(config: proto::ClientConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

fn trojan_user_from_proto(user: &ProtoUser) -> Result<TrojanUser, TrojanConfigError> {
    let account = user
        .account
        .as_ref()
        .ok_or(TrojanConfigError::MissingAccount)?;
    let account: proto::Account = account.unpack()?;
    let mut parsed = TrojanUser::new(account.password);
    parsed.level = user.level;
    if !user.email.is_empty() {
        parsed.email = Some(user.email.clone());
    }
    Ok(parsed)
}

fn trojan_fallback_from_proto(
    fallback: &proto::Fallback,
) -> Result<FallbackConfig, TrojanConfigError> {
    Ok(FallbackConfig::parse(
        &fallback.name,
        &fallback.alpn,
        &fallback.path,
        &fallback.r#type,
        &fallback.dest,
        fallback.xver,
    )?)
}

fn parse_proto_address(address: &IpOrDomain) -> Result<Address, TrojanConfigError> {
    match address.address.as_ref() {
        Some(ip_or_domain::Address::Ip(bytes)) => parse_ip_bytes(bytes),
        Some(ip_or_domain::Address::Domain(domain)) => {
            Address::parse_host(domain).map_err(TrojanConfigError::from)
        }
        None => Err(TrojanConfigError::MissingAddress),
    }
}

fn parse_ip_bytes(bytes: &[u8]) -> Result<Address, TrojanConfigError> {
    match bytes {
        [a, b, c, d] => Ok(Address::from(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)))),
        _ => {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| TrojanConfigError::InvalidIpLength(bytes.len()))?;
            Ok(Address::from(IpAddr::V6(Ipv6Addr::from(octets))))
        }
    }
}
