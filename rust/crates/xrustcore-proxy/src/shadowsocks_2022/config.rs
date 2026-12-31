//! Shadowsocks 2022 server/client configuration and protobuf conversions.
//!
//! Supports single-user (`ServerConfig`), multi-user (`MultiUserServerConfig`,
//! AES methods only, master identity PSK plus per-user PSKs), relay inbound
//! (`RelayServerConfig`, AES methods only, relay identity PSK plus per-hop
//! destination keys) and client configurations with colon-separated multi-key
//! PSK lists (last key is the final destination/user PSK). Converting a
//! `RelayServerConfig` into a single/multi-user server config remains rejected
//! with [`Shadowsocks2022ConfigError::RelayUnsupported`].

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::Duration,
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessageError,
    xray::{
        common::{
            net::{IpOrDomain, ip_or_domain},
            protocol::User as ProtoUser,
        },
        proxy::shadowsocks_2022 as proto,
    },
};

use super::{
    AES_BLOCK_SIZE, CipherMethod, SALT_REPLAY_INTERVAL_SECONDS, SaltReplayFilter,
    Shadowsocks2022Error, derive_user_psk_hash, parse_key, parse_psk_list,
};
use crate::{DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT};

/// A configured Shadowsocks 2022 multi-user entry.
#[derive(Clone)]
pub struct Shadowsocks2022User {
    psk: Vec<u8>,
    psk_hash: [u8; AES_BLOCK_SIZE],
    /// Optional account email label.
    pub email: Option<String>,
    /// User policy level.
    pub level: u32,
    /// Runtime lifecycle shared with authentication snapshots of this account.
    pub lifecycle: crate::account::AccountLifecycle,
}

impl Shadowsocks2022User {
    /// Creates a user from a base64 or raw PSK string.
    pub fn from_key(method: CipherMethod, key: &str) -> Result<Self, Shadowsocks2022Error> {
        let psk = parse_key(key, method.key_salt_length())?;
        Self::from_psk(method, psk)
    }

    /// Creates a user from raw PSK bytes.
    pub fn from_psk(method: CipherMethod, psk: Vec<u8>) -> Result<Self, Shadowsocks2022Error> {
        if psk.len() != method.key_salt_length() {
            return Err(Shadowsocks2022Error::InvalidKeyLength {
                expected: method.key_salt_length(),
                actual: psk.len(),
            });
        }
        let psk_hash = derive_user_psk_hash(&psk);
        Ok(Self {
            psk,
            psk_hash,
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

    /// Returns the 16-byte user PSK hash used for EIH lookup.
    pub fn psk_hash(&self) -> &[u8; AES_BLOCK_SIZE] {
        &self.psk_hash
    }

    pub(super) fn psk(&self) -> &[u8] {
        &self.psk
    }
}

impl std::fmt::Debug for Shadowsocks2022User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks2022User")
            .field("email", &self.email)
            .field("level", &self.level)
            .field("psk", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
enum ServerMode {
    Single {
        psk: Vec<u8>,
        email: Option<String>,
        level: u32,
    },
    MultiUser {
        master_psk: Vec<u8>,
        users: Vec<Shadowsocks2022User>,
    },
}

/// Configuration for [`super::handle_shadowsocks_2022`].
#[derive(Clone)]
pub struct Shadowsocks2022ServerConfig {
    method: CipherMethod,
    mode: ServerMode,
    /// Budget for reading the request header and for dialing the target; each
    /// stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Maximum total relay time, including after a half-close.
    pub relay_timeout: Duration,
    replay: Arc<Mutex<SaltReplayFilter>>,
}

impl Shadowsocks2022ServerConfig {
    /// Append to a multi-user snapshot without resetting the shared replay filter.
    pub fn add_user(&mut self, user: &ProtoUser) -> Result<(), Shadowsocks2022ConfigError> {
        let ServerMode::MultiUser { users, .. } = &mut self.mode else {
            return Err(Shadowsocks2022ConfigError::MissingAccount);
        };
        users.push(shadowsocks_2022_user_from_proto(self.method, user)?);
        Ok(())
    }

    /// Assign a management name to a configured multi-user account.
    pub fn set_user_email(&mut self, index: usize, email: String) {
        if let ServerMode::MultiUser { users, .. } = &mut self.mode
            && let Some(user) = users.get_mut(index)
        {
            user.email = Some(email);
        }
    }

    pub fn remove_user(&mut self, index: usize) {
        if let ServerMode::MultiUser { users, .. } = &mut self.mode
            && index < users.len()
        {
            let removed = users.remove(index);
            for user in users
                .iter()
                .filter(|user| user.psk_hash == removed.psk_hash)
            {
                user.lifecycle.disable_authentication();
            }
            removed.lifecycle.revoke();
        }
    }

    fn with_mode(method: CipherMethod, mode: ServerMode) -> Self {
        Self {
            method,
            mode,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
            replay: Arc::new(Mutex::new(SaltReplayFilter::new(
                SALT_REPLAY_INTERVAL_SECONDS,
            ))),
        }
    }

    /// Creates a single-user server configuration from a method and a base64
    /// or raw PSK string.
    pub fn new(method: CipherMethod, key: &str) -> Result<Self, Shadowsocks2022ConfigError> {
        let psk = parse_key(key, method.key_salt_length())?;
        Self::from_psk(method, psk)
    }

    /// Creates a single-user server configuration from raw PSK bytes.
    pub fn from_psk(
        method: CipherMethod,
        psk: Vec<u8>,
    ) -> Result<Self, Shadowsocks2022ConfigError> {
        if psk.len() != method.key_salt_length() {
            return Err(Shadowsocks2022Error::InvalidKeyLength {
                expected: method.key_salt_length(),
                actual: psk.len(),
            }
            .into());
        }
        Ok(Self::with_mode(
            method,
            ServerMode::Single {
                psk,
                email: None,
                level: 0,
            },
        ))
    }

    /// Creates a multi-user server configuration with a master identity PSK
    /// and per-user PSKs. Only AES methods are allowed, matching Go
    /// `NewMultiServer`.
    pub fn new_multi_user(
        method: CipherMethod,
        master_key: &str,
        users: impl IntoIterator<Item = Shadowsocks2022User>,
    ) -> Result<Self, Shadowsocks2022ConfigError> {
        if method.is_chacha() {
            return Err(Shadowsocks2022ConfigError::MultiUserChaCha);
        }
        let master_psk = parse_key(master_key, method.key_salt_length())?;
        Self::from_multi_user_psk(method, master_psk, users)
    }

    /// Creates a multi-user server configuration from a raw master identity
    /// PSK and per-user entries.
    pub fn from_multi_user_psk(
        method: CipherMethod,
        master_psk: Vec<u8>,
        users: impl IntoIterator<Item = Shadowsocks2022User>,
    ) -> Result<Self, Shadowsocks2022ConfigError> {
        if method.is_chacha() {
            return Err(Shadowsocks2022ConfigError::MultiUserChaCha);
        }
        if master_psk.len() != method.key_salt_length() {
            return Err(Shadowsocks2022Error::InvalidKeyLength {
                expected: method.key_salt_length(),
                actual: master_psk.len(),
            }
            .into());
        }
        let users = users.into_iter().collect::<Vec<_>>();
        for user in &users {
            if user.psk.len() != method.key_salt_length() {
                return Err(Shadowsocks2022Error::InvalidKeyLength {
                    expected: method.key_salt_length(),
                    actual: user.psk.len(),
                }
                .into());
            }
        }
        Ok(Self::with_mode(
            method,
            ServerMode::MultiUser { master_psk, users },
        ))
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

    /// Returns the configured cipher method.
    pub fn method(&self) -> CipherMethod {
        self.method
    }

    /// Returns whether this is a multi-user configuration.
    pub fn is_multi_user(&self) -> bool {
        matches!(self.mode, ServerMode::MultiUser { .. })
    }

    /// Number of configured users (1 for single-user).
    pub fn user_count(&self) -> usize {
        match &self.mode {
            ServerMode::Single { .. } => 1,
            ServerMode::MultiUser { users, .. } => users.len(),
        }
    }

    /// Single-user account email, if configured.
    pub fn email(&self) -> Option<&str> {
        match &self.mode {
            ServerMode::Single { email, .. } => email.as_deref(),
            ServerMode::MultiUser { .. } => None,
        }
    }

    /// Single-user account policy level.
    pub fn level(&self) -> u32 {
        match &self.mode {
            ServerMode::Single { level, .. } => *level,
            ServerMode::MultiUser { .. } => 0,
        }
    }

    pub(super) fn single_psk(&self) -> Option<&[u8]> {
        match &self.mode {
            ServerMode::Single { psk, .. } => Some(psk),
            ServerMode::MultiUser { .. } => None,
        }
    }

    pub(super) fn master_psk(&self) -> Option<&[u8]> {
        match &self.mode {
            ServerMode::Single { .. } => None,
            ServerMode::MultiUser { master_psk, .. } => Some(master_psk),
        }
    }

    pub(super) fn find_user(&self, hash: &[u8; AES_BLOCK_SIZE]) -> Option<&Shadowsocks2022User> {
        let ServerMode::MultiUser { users, .. } = &self.mode else {
            return None;
        };
        let mut found = Choice::from(0u8);
        let mut matched_index = 0u32;
        for (index, user) in users.iter().enumerate() {
            let matches = user.psk_hash[..].ct_eq(&hash[..])
                & Choice::from(u8::from(user.lifecycle.accepts_authentication()));
            let candidate = u32::try_from(index).unwrap_or(u32::MAX);
            matched_index = u32::conditional_select(&matched_index, &candidate, matches);
            found |= matches;
        }
        if bool::from(found) {
            usize::try_from(matched_index)
                .ok()
                .and_then(|index| users.get(index))
        } else {
            None
        }
    }

    pub(super) fn check_and_record_salt(&self, salt: &[u8], now: i64) -> bool {
        let mut filter = match self.replay.lock() {
            Ok(filter) => filter,
            Err(poisoned) => poisoned.into_inner(),
        };
        filter.check(salt, now)
    }
}

impl std::fmt::Debug for Shadowsocks2022ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks2022ServerConfig")
            .field("method", &self.method.name())
            .field("multi_user", &self.is_multi_user())
            .field("user_count", &self.user_count())
            .field("handshake_timeout", &self.handshake_timeout)
            .field("relay_timeout", &self.relay_timeout)
            .finish()
    }
}

/// Configuration for [`super::connect_shadowsocks_2022`].
#[derive(Clone)]
pub struct Shadowsocks2022ClientConfig {
    method: CipherMethod,
    psk_list: Vec<Vec<u8>>,
    /// Optional dial endpoint parsed from a protobuf `ClientConfig`.
    ///
    /// The connect helpers operate on an already connected stream and do not
    /// use this field; runtime outbound integration can use it for dialing.
    pub server: Option<Destination>,
    /// Budget for writing the request header (and early data, when used).
    pub handshake_timeout: Duration,
}

impl Shadowsocks2022ClientConfig {
    /// Creates a client configuration from a method and colon-separated PSK
    /// list (base64 or raw keys; the last key is the destination/user PSK).
    pub fn from_key(method: CipherMethod, key: &str) -> Result<Self, Shadowsocks2022Error> {
        let psk_list = parse_psk_list(key, method.key_salt_length())?;
        Self::from_psk_list(method, psk_list)
    }

    /// Creates a single-key client configuration from raw PSK bytes.
    pub fn from_psk(method: CipherMethod, psk: Vec<u8>) -> Result<Self, Shadowsocks2022Error> {
        Self::from_psk_list(method, vec![psk])
    }

    /// Creates a client configuration from a parsed PSK list.
    ///
    /// Multi-key lists are supported for AES methods only (ChaCha rejects
    /// them with [`Shadowsocks2022Error::MultiKeyChaCha`]).
    pub fn from_psk_list(
        method: CipherMethod,
        psk_list: Vec<Vec<u8>>,
    ) -> Result<Self, Shadowsocks2022Error> {
        if psk_list.is_empty() {
            return Err(Shadowsocks2022Error::EmptyPskList);
        }
        if method.is_chacha() && psk_list.len() > 1 {
            return Err(Shadowsocks2022Error::MultiKeyChaCha);
        }
        for psk in &psk_list {
            if psk.len() != method.key_salt_length() {
                return Err(Shadowsocks2022Error::InvalidKeyLength {
                    expected: method.key_salt_length(),
                    actual: psk.len(),
                });
            }
        }
        Ok(Self {
            method,
            psk_list,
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
    pub fn method(&self) -> CipherMethod {
        self.method
    }

    /// Number of PSKs in the client key list.
    pub fn psk_count(&self) -> usize {
        self.psk_list.len()
    }

    /// Returns the final destination/user PSK.
    pub fn final_psk(&self) -> Option<&[u8]> {
        self.psk_list.last().map(Vec::as_slice)
    }

    pub(super) fn psk_list(&self) -> &[Vec<u8>] {
        &self.psk_list
    }
}

impl std::fmt::Debug for Shadowsocks2022ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks2022ClientConfig")
            .field("method", &self.method.name())
            .field("psk_count", &self.psk_list.len())
            .field("server", &self.server)
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

/// One next-hop destination of a Shadowsocks 2022 relay inbound.
///
/// The destination key is the next hop's identity PSK (for a multi-user next
/// hop, its master PSK; for another relay, that relay's relay PSK; for the
/// final server, its PSK). Matching is performed over the 16-byte BLAKE3 PSK
/// hash decrypted from the client EIH, mirroring Go `RelayInbound`.
#[derive(Clone)]
pub struct Shadowsocks2022RelayDestination {
    psk: Vec<u8>,
    psk_hash: [u8; AES_BLOCK_SIZE],
    destination: Destination,
    /// Optional destination email label (Go defaults to a generated name).
    pub email: Option<String>,
    /// Destination policy level.
    pub level: u32,
}

impl Shadowsocks2022RelayDestination {
    /// Creates a relay destination from a base64 or raw next-hop key.
    pub fn from_key(
        method: CipherMethod,
        key: &str,
        destination: Destination,
    ) -> Result<Self, Shadowsocks2022Error> {
        let psk = parse_key(key, method.key_salt_length())?;
        Self::from_psk(method, psk, destination)
    }

    /// Creates a relay destination from raw next-hop key bytes.
    pub fn from_psk(
        method: CipherMethod,
        psk: Vec<u8>,
        destination: Destination,
    ) -> Result<Self, Shadowsocks2022Error> {
        if psk.len() != method.key_salt_length() {
            return Err(Shadowsocks2022Error::InvalidKeyLength {
                expected: method.key_salt_length(),
                actual: psk.len(),
            });
        }
        let psk_hash = derive_user_psk_hash(&psk);
        Ok(Self {
            psk,
            psk_hash,
            destination,
            email: None,
            level: 0,
        })
    }

    /// Sets the destination email label.
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Sets the destination policy level.
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    /// Next-hop address/port (the handler uses the TCP or UDP network as
    /// appropriate for the incoming transport).
    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// Returns the 16-byte PSK hash used for relay EIH lookup.
    pub fn psk_hash(&self) -> &[u8; AES_BLOCK_SIZE] {
        &self.psk_hash
    }

    pub(super) fn psk(&self) -> &[u8] {
        &self.psk
    }
}

impl std::fmt::Debug for Shadowsocks2022RelayDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks2022RelayDestination")
            .field("destination", &self.destination)
            .field("email", &self.email)
            .field("level", &self.level)
            .field("psk", &"<redacted>")
            .finish()
    }
}

/// Configuration for [`super::relay::handle_shadowsocks_2022_relay`] and
/// [`super::relay::serve_shadowsocks_2022_relay`].
///
/// Mirrors Go `RelayInbound`: only AES methods are supported because the relay
/// validates/rewrites TCP/UDP EIH blocks with the method's AES block cipher.
/// Every destination maps a next-hop PSK hash to its address/port; duplicate
/// keys resolve to the last configured destination (matching Go map
/// overwrite).
#[derive(Clone)]
pub struct Shadowsocks2022RelayConfig {
    method: CipherMethod,
    relay_psk: Vec<u8>,
    destinations: Vec<Shadowsocks2022RelayDestination>,
    /// Budget for reading the relay handshake/EIH and dialing the next hop;
    /// each stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Maximum total relay time, including after a half-close (TCP), and idle
    /// session/flow timeout (UDP).
    pub relay_timeout: Duration,
}

impl Shadowsocks2022RelayConfig {
    /// Creates a relay configuration from a method, relay identity key
    /// (base64 or raw), and next-hop destinations.
    pub fn new(
        method: CipherMethod,
        relay_key: &str,
        destinations: impl IntoIterator<Item = Shadowsocks2022RelayDestination>,
    ) -> Result<Self, Shadowsocks2022ConfigError> {
        if method.is_chacha() {
            return Err(Shadowsocks2022ConfigError::RelayChaCha);
        }
        let relay_psk = parse_key(relay_key, method.key_salt_length())?;
        Self::from_psk(method, relay_psk, destinations)
    }

    /// Creates a relay configuration from raw relay identity key bytes.
    pub fn from_psk(
        method: CipherMethod,
        relay_psk: Vec<u8>,
        destinations: impl IntoIterator<Item = Shadowsocks2022RelayDestination>,
    ) -> Result<Self, Shadowsocks2022ConfigError> {
        if method.is_chacha() {
            return Err(Shadowsocks2022ConfigError::RelayChaCha);
        }
        if relay_psk.len() != method.key_salt_length() {
            return Err(Shadowsocks2022Error::InvalidKeyLength {
                expected: method.key_salt_length(),
                actual: relay_psk.len(),
            }
            .into());
        }
        let destinations = destinations.into_iter().collect::<Vec<_>>();
        for destination in &destinations {
            if destination.psk.len() != method.key_salt_length() {
                return Err(Shadowsocks2022Error::InvalidKeyLength {
                    expected: method.key_salt_length(),
                    actual: destination.psk.len(),
                }
                .into());
            }
        }
        Ok(Self {
            method,
            relay_psk,
            destinations,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
        })
    }

    /// Sets the handshake/dial stage budget.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets the total relay/idle budget.
    pub fn with_relay_timeout(mut self, timeout: Duration) -> Self {
        self.relay_timeout = timeout;
        self
    }

    /// Returns the configured cipher method.
    pub fn method(&self) -> CipherMethod {
        self.method
    }

    /// Number of configured next-hop destinations.
    pub fn destination_count(&self) -> usize {
        self.destinations.len()
    }

    /// Configured destinations in declaration order.
    pub fn destinations(&self) -> &[Shadowsocks2022RelayDestination] {
        &self.destinations
    }

    pub(super) fn relay_psk(&self) -> &[u8] {
        &self.relay_psk
    }

    pub(super) fn find_destination(
        &self,
        hash: &[u8; AES_BLOCK_SIZE],
    ) -> Option<&Shadowsocks2022RelayDestination> {
        let mut found = Choice::from(0u8);
        let mut matched_index = 0u32;
        for (index, destination) in self.destinations.iter().enumerate() {
            let matches = destination.psk_hash[..].ct_eq(&hash[..]);
            let candidate = u32::try_from(index).unwrap_or(u32::MAX);
            matched_index = u32::conditional_select(&matched_index, &candidate, matches);
            found |= matches;
        }
        if bool::from(found) {
            usize::try_from(matched_index)
                .ok()
                .and_then(|index| self.destinations.get(index))
        } else {
            None
        }
    }
}

impl std::fmt::Debug for Shadowsocks2022RelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks2022RelayConfig")
            .field("method", &self.method.name())
            .field("destination_count", &self.destinations.len())
            .field("handshake_timeout", &self.handshake_timeout)
            .field("relay_timeout", &self.relay_timeout)
            .finish()
    }
}

/// Errors returned when constructing or converting Shadowsocks 2022 config.
#[derive(Debug, thiserror::Error)]
pub enum Shadowsocks2022ConfigError {
    /// Codec/configuration method or key error.
    #[error(transparent)]
    Protocol(#[from] Shadowsocks2022Error),
    /// Multi-user inbound supports AES methods only.
    #[error("Shadowsocks 2022 multi-user requires an AES method")]
    MultiUserChaCha,
    /// Relay inbound supports AES methods only.
    #[error("Shadowsocks 2022 relay requires an AES method")]
    RelayChaCha,
    /// A protobuf user has no `account`.
    #[error("Shadowsocks 2022 user is missing an account")]
    MissingAccount,
    /// The account payload failed type checking or protobuf decoding.
    #[error("invalid Shadowsocks 2022 user account: {0}")]
    Account(#[from] TypedMessageError),
    /// The client config is missing a `server` endpoint.
    #[error("Shadowsocks 2022 client config is missing a server endpoint")]
    MissingServer,
    /// The server endpoint is missing an address.
    #[error("Shadowsocks 2022 server endpoint is missing an address")]
    MissingAddress,
    /// An IP address payload had a length other than 4 or 16 bytes.
    #[error("invalid Shadowsocks 2022 server endpoint IP address length {0}")]
    InvalidIpLength(usize),
    /// The endpoint address was malformed.
    #[error("invalid Shadowsocks 2022 server endpoint address: {0}")]
    Address(#[from] AddressError),
    /// The endpoint port was zero or outside the `u16` range.
    #[error("invalid Shadowsocks 2022 server endpoint port {0}")]
    InvalidPort(u32),
    /// A relay configuration cannot be used as a single/multi-user server.
    #[error("Shadowsocks 2022 relay config is not a single/multi-user server")]
    RelayUnsupported,
}

impl TryFrom<&proto::ServerConfig> for Shadowsocks2022ServerConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: &proto::ServerConfig) -> Result<Self, Self::Error> {
        let method = CipherMethod::parse(&config.method)?;
        let psk = parse_key(&config.key, method.key_salt_length())?;
        let email = if config.email.is_empty() {
            None
        } else {
            Some(config.email.clone())
        };
        Ok(Self::with_mode(
            method,
            ServerMode::Single {
                psk,
                email,
                level: config.level.max(0) as u32,
            },
        ))
    }
}

impl TryFrom<proto::ServerConfig> for Shadowsocks2022ServerConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: proto::ServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

impl TryFrom<&proto::MultiUserServerConfig> for Shadowsocks2022ServerConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: &proto::MultiUserServerConfig) -> Result<Self, Self::Error> {
        let method = CipherMethod::parse(&config.method)?;
        if method.is_chacha() {
            return Err(Shadowsocks2022ConfigError::MultiUserChaCha);
        }
        let master_psk = parse_key(&config.key, method.key_salt_length())?;
        let mut users = Vec::with_capacity(config.users.len());
        for proto_user in &config.users {
            users.push(shadowsocks_2022_user_from_proto(method, proto_user)?);
        }
        Ok(Self::with_mode(
            method,
            ServerMode::MultiUser { master_psk, users },
        ))
    }
}

impl TryFrom<proto::MultiUserServerConfig> for Shadowsocks2022ServerConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: proto::MultiUserServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

impl TryFrom<&proto::RelayServerConfig> for Shadowsocks2022ServerConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(_config: &proto::RelayServerConfig) -> Result<Self, Self::Error> {
        Err(Shadowsocks2022ConfigError::RelayUnsupported)
    }
}

impl TryFrom<proto::RelayServerConfig> for Shadowsocks2022ServerConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: proto::RelayServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

impl TryFrom<&proto::RelayServerConfig> for Shadowsocks2022RelayConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: &proto::RelayServerConfig) -> Result<Self, Self::Error> {
        let method = CipherMethod::parse(&config.method)?;
        if method.is_chacha() {
            return Err(Shadowsocks2022ConfigError::RelayChaCha);
        }
        let relay_psk = parse_key(&config.key, method.key_salt_length())?;
        let mut destinations = Vec::with_capacity(config.destinations.len());
        for destination in &config.destinations {
            let address = destination
                .address
                .as_ref()
                .ok_or(Shadowsocks2022ConfigError::MissingAddress)?;
            let address = parse_proto_address(address)?;
            let port = u16::try_from(destination.port)
                .map_err(|_| Shadowsocks2022ConfigError::InvalidPort(destination.port))?;
            if port == 0 {
                return Err(Shadowsocks2022ConfigError::InvalidPort(0));
            }
            let destination_addr = Destination::new(Network::Tcp, address, Port::new(port))?;
            let mut parsed = Shadowsocks2022RelayDestination::from_key(
                method,
                &destination.key,
                destination_addr,
            )?;
            parsed.level = destination.level.max(0) as u32;
            if !destination.email.is_empty() {
                parsed.email = Some(destination.email.clone());
            }
            destinations.push(parsed);
        }
        Ok(Self {
            method,
            relay_psk,
            destinations,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
        })
    }
}

impl TryFrom<proto::RelayServerConfig> for Shadowsocks2022RelayConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: proto::RelayServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

impl TryFrom<&proto::ClientConfig> for Shadowsocks2022ClientConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: &proto::ClientConfig) -> Result<Self, Self::Error> {
        let method = CipherMethod::parse(&config.method)?;
        let mut parsed = Self::from_key(method, &config.key)?;
        let address = config
            .address
            .as_ref()
            .ok_or(Shadowsocks2022ConfigError::MissingAddress)?;
        let address = parse_proto_address(address)?;
        let port = u16::try_from(config.port)
            .map_err(|_| Shadowsocks2022ConfigError::InvalidPort(config.port))?;
        if port == 0 {
            return Err(Shadowsocks2022ConfigError::InvalidPort(0));
        }
        let destination = Destination::new(Network::Tcp, address, Port::new(port))?;
        parsed.server = Some(destination);
        Ok(parsed)
    }
}

impl TryFrom<proto::ClientConfig> for Shadowsocks2022ClientConfig {
    type Error = Shadowsocks2022ConfigError;

    fn try_from(config: proto::ClientConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

fn shadowsocks_2022_user_from_proto(
    method: CipherMethod,
    user: &ProtoUser,
) -> Result<Shadowsocks2022User, Shadowsocks2022ConfigError> {
    let account = user
        .account
        .as_ref()
        .ok_or(Shadowsocks2022ConfigError::MissingAccount)?;
    let account: proto::Account = account.unpack()?;
    let psk = parse_key(&account.key, method.key_salt_length())?;
    let mut parsed = Shadowsocks2022User::from_psk(method, psk)?;
    parsed.level = user.level;
    if !user.email.is_empty() {
        parsed.email = Some(user.email.clone());
    }
    Ok(parsed)
}

fn parse_proto_address(address: &IpOrDomain) -> Result<Address, Shadowsocks2022ConfigError> {
    match address.address.as_ref() {
        Some(ip_or_domain::Address::Ip(bytes)) => parse_ip_bytes(bytes),
        Some(ip_or_domain::Address::Domain(domain)) => {
            Address::parse_host(domain).map_err(Shadowsocks2022ConfigError::from)
        }
        None => Err(Shadowsocks2022ConfigError::MissingAddress),
    }
}

fn parse_ip_bytes(bytes: &[u8]) -> Result<Address, Shadowsocks2022ConfigError> {
    match bytes {
        [a, b, c, d] => Ok(Address::from(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)))),
        _ => {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| Shadowsocks2022ConfigError::InvalidIpLength(bytes.len()))?;
            Ok(Address::from(IpAddr::V6(Ipv6Addr::from(octets))))
        }
    }
}
