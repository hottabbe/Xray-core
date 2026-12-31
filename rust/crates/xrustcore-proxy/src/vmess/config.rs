//! VMess user, client and server configuration types.
//!
//! Conversions from `xray.proxy.vmess.{inbound,outbound}.Config` unpack the
//! generic `xray.common.protocol.User.account` payload as
//! `xray.proxy.vmess.Account`, parse UUIDs with Go `uuid.ParseString`
//! semantics (`xrustcore_util::Uuid::parse_xray`) and map client security and
//! experiment flags (`AuthenticatedLength`, `NoTerminationSignal`).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use xrustcore_mux::{MuxOptions, UdpConnector as MuxUdpConnector, XudpManager};
use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessageError,
    xray::{
        common::{
            net::{IpOrDomain, ip_or_domain},
            protocol::{SecurityType as ProtoSecurityType, User as ProtoUser},
        },
        proxy::vmess::{self as vmess_proto, inbound as proto_inbound, outbound as proto_outbound},
    },
};

use super::replay::{
    AUTH_ID_REPLAY_TTL_SECS, DEFAULT_REPLAY_CAPACITY, ReplayCache, SESSION_HISTORY_TTL_SECS,
    VmessSessionId,
};
use super::{RequestOption, SecurityType, VmessError, cmd_key_from_bytes, server_behavior_seed};
use crate::{DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT, vless::policy::PolicyTimeouts};

/// A configured VMess user.
///
/// VMess identifies users by a 16-byte UUID; `alterId` belongs to the removed
/// legacy MD5 authentication and is intentionally absent.
#[derive(Clone, Eq)]
pub struct VmessUser {
    /// Raw 16-byte user UUID.
    pub id: [u8; 16],
    /// Optional account email label.
    pub email: Option<String>,
    /// User policy level.
    pub level: u32,
    /// Runtime lifecycle shared with authentication snapshots of this account.
    pub lifecycle: crate::account::AccountLifecycle,
}

impl PartialEq for VmessUser {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.email == other.email && self.level == other.level
    }
}

impl std::fmt::Debug for VmessUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessUser")
            .field("id", &"<redacted>")
            .field("email", &self.email)
            .field("level", &self.level)
            .finish()
    }
}

impl VmessUser {
    /// Creates a user from raw UUID bytes or a parsed [`super::Uuid`].
    pub fn new(id: impl Into<[u8; 16]>) -> Self {
        Self {
            id: id.into(),
            email: None,
            level: 0,
            lifecycle: Default::default(),
        }
    }

    /// Creates a user from a parsed UUID.
    pub fn from_uuid(uuid: super::Uuid) -> Self {
        Self::new(uuid.into_bytes())
    }

    /// Parses a user identifier with Go `uuid.ParseString` semantics.
    pub fn parse(text: &str) -> Result<Self, VmessConfigError> {
        Ok(Self::new(parse_vmess_id(text)?))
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

    /// Derives the 16-byte VMess command key (`MD5(uuid || salt)`).
    pub fn cmd_key(&self) -> [u8; 16] {
        cmd_key_from_bytes(&self.id)
    }
}

#[derive(Debug)]
struct ServerReplayState {
    auth_ids: ReplayCache<[u8; 16]>,
    sessions: ReplayCache<VmessSessionId>,
}

impl ServerReplayState {
    fn new(capacity: usize) -> Self {
        Self {
            auth_ids: ReplayCache::new(capacity),
            sessions: ReplayCache::new(capacity),
        }
    }
}

/// Shared AuthID and session replay state for a [`VmessServerConfig`].
///
/// Clones share the same replay maps, so a configuration cloned into
/// per-connection tasks protects all accepted connections of one inbound.
#[derive(Clone, Debug)]
pub struct VmessReplay {
    state: Arc<Mutex<ServerReplayState>>,
    capacity: usize,
}

impl Default for VmessReplay {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CAPACITY)
    }
}

impl VmessReplay {
    /// Creates fresh replay caches with `capacity` entries per map.
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(ServerReplayState::new(capacity))),
            capacity,
        }
    }

    /// Configured maximum number of entries per replay map.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    fn state(&self) -> MutexGuard<'_, ServerReplayState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn accept_auth_id(&self, auth_id: [u8; 16], timestamp: i64, now: i64) -> bool {
        self.state().auth_ids.insert_until(
            auth_id,
            now,
            timestamp.saturating_add(AUTH_ID_REPLAY_TTL_SECS),
        )
    }

    fn accept_session(&self, session: VmessSessionId, now: i64) -> bool {
        self.state()
            .sessions
            .check_and_insert(session, now, SESSION_HISTORY_TTL_SECS)
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    #[test]
    fn auth_id_is_retained_through_latest_accepted_timestamp() {
        let replay = VmessReplay::new(1);
        let auth_id = [1; 16];
        let future_timestamp = 1120;
        // First received at the earliest valid second.
        assert!(super::super::validate_auth_id_time(future_timestamp, 1000).is_ok());
        assert!(replay.accept_auth_id(auth_id, future_timestamp, 1000));
        for now in [1000, 1121, 1240] {
            assert!(super::super::validate_auth_id_time(future_timestamp, now).is_ok());
            assert!(
                !replay
                    .clone()
                    .accept_auth_id(auth_id, future_timestamp, now)
            );
            assert!(!replay.accept_auth_id([2; 16], now, now));
        }
        assert!(super::super::validate_auth_id_time(future_timestamp, 1241).is_err());
        assert!(replay.accept_auth_id([2; 16], 1241, 1241));
        assert!(!replay.accept_auth_id(auth_id, future_timestamp, 1240));
    }

    #[test]
    fn saturation_does_not_evict_session_triples() {
        let replay = VmessReplay::new(1);
        let first = VmessSessionId {
            user: [1; 16],
            key: [2; 16],
            nonce: [3; 16],
        };
        let next = VmessSessionId {
            nonce: [4; 16],
            ..first
        };
        assert!(replay.accept_session(first, 1000));
        assert!(!replay.accept_session(next, 1180));
        assert!(!replay.clone().accept_session(first, 1180));
        assert!(replay.accept_session(next, 1181));
    }

    #[test]
    fn full_auth_id_cache_keeps_active_entries_and_recovers() {
        let replay = VmessReplay::new(2);
        let a = [1; 16];
        let b = [2; 16];
        let c = [3; 16];
        assert!(replay.accept_auth_id(a, 1000, 1000));
        assert!(replay.accept_auth_id(b, 1100, 1100));
        // Both entries are active; a new claim and a replay are both rejected.
        assert!(!replay.accept_auth_id(c, 1120, 1120));
        assert!(!replay.accept_auth_id(a, 1000, 1120));
        // `a` expires at 1120 inclusive and frees one slot at 1121.
        assert!(replay.accept_auth_id(c, 1121, 1121));
        // `a` was dropped after expiry, so a stale sample cannot reopen it.
        assert!(!replay.accept_auth_id(a, 1000, 1120));
        // The still-active `b` has not been evicted.
        assert!(!replay.accept_auth_id(b, 1100, 1220));
        assert!(!replay.accept_auth_id([4; 16], 1220, 1220));
        assert!(replay.accept_auth_id([4; 16], 1221, 1221));
        assert!(!replay.accept_auth_id([4; 16], 1221, 1221));
        assert!(!replay.accept_auth_id(c, 1121, 1241));
        assert!(!replay.accept_auth_id([5; 16], 1241, 1241));
        assert!(replay.accept_auth_id([5; 16], 1242, 1242));
    }
}

/// Configuration for [`super::handle_vmess`].
///
/// Cloning the configuration shares its AuthID and session replay caches, like
/// a runtime inbound shared between accepted connections.
#[derive(Clone)]
pub struct VmessServerConfig {
    /// Accepted users. Duplicate command keys resolve to the last entry,
    /// matching Go's map-backed `AuthIDDecoderHolder`.
    pub users: Vec<VmessUser>,
    /// Budget for reading the request header, dialing the target and writing
    /// the response header; each stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Inactivity limit while both relay directions are open
    /// (`policy.timeouts.connectionIdle`).
    pub relay_timeout: Duration,
    /// Inactivity limit for the remaining uplink after the peer finishes its
    /// downlink (`policy.timeouts.uplinkOnly`, Go default 1 s).
    pub uplink_only_timeout: Duration,
    /// Inactivity limit for the remaining downlink after the peer finishes its
    /// uplink (`policy.timeouts.downlinkOnly`, Go default 1 s).
    pub downlink_only_timeout: Duration,
    /// Shared AuthID and session replay filters.
    pub replay: VmessReplay,
    /// Options for mux.cool carriers accepted with the Mux command (`0x03`).
    ///
    /// Defaults to [`MuxOptions::server_default`] (`idle_timeout` 60 s, no
    /// keepalive). Supports stream limits, queue budgets, keepalive,
    /// cancellation and UDP/XUDP policies (`hray_no_udp_mux`,
    /// `xudp_proxy_udp_443`).
    pub mux: MuxOptions,
    /// Optional connector for standalone VMess UDP and Mux UDP/XUDP.
    ///
    /// When `None`, UDP `New` frames inside a Mux carrier are rejected with
    /// `End(Error)` while TCP mux streams continue, and standalone VMess
    /// UDP (`0x02`) opens a direct UDP socket to the request destination.
    pub udp_connector: Option<Arc<dyn MuxUdpConnector>>,
    /// Optional shared server-side XUDP association table.
    ///
    /// When `None`, XUDP GlobalID associations are scoped to one mux carrier.
    /// Set the same table on VLESS/VMess handlers to reproduce Go's shared
    /// `XUDPManager` across physical carriers and protocols.
    pub xudp: Option<Arc<XudpManager>>,
    /// Attempt Go's behavior-seed drainer on raw request-header failures.
    ///
    /// Go drains TCP/Unix connections only; runtime handlers clear this flag
    /// for TLS/transport-wrapped streams.
    pub drain_headers: bool,
}

impl std::fmt::Debug for VmessServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessServerConfig")
            .field("users", &self.users)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("relay_timeout", &self.relay_timeout)
            .field("uplink_only_timeout", &self.uplink_only_timeout)
            .field("downlink_only_timeout", &self.downlink_only_timeout)
            .field("replay", &self.replay)
            .field("mux", &self.mux)
            .field("udp_connector", &self.udp_connector.is_some())
            .field("xudp", &self.xudp.is_some())
            .field("drain_headers", &self.drain_headers)
            .finish()
    }
}

impl Default for VmessServerConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
            uplink_only_timeout: Duration::from_secs(1),
            downlink_only_timeout: Duration::from_secs(1),
            replay: VmessReplay::default(),
            mux: MuxOptions::server_default(),
            udp_connector: None,
            xudp: None,
            drain_headers: true,
        }
    }
}

impl VmessServerConfig {
    /// Creates a configuration with the given users and default timeouts.
    pub fn new(users: impl IntoIterator<Item = VmessUser>) -> Self {
        Self {
            users: users.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Sets the handshake/dial/response stage budget.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets the connection-idle relay budget.
    pub fn with_relay_timeout(mut self, timeout: Duration) -> Self {
        self.relay_timeout = timeout;
        self
    }

    /// Replaces the sliding relay policy timeouts.
    pub fn with_policy_timeouts(mut self, timeouts: PolicyTimeouts) -> Self {
        self.relay_timeout = timeouts.connection_idle;
        self.uplink_only_timeout = timeouts.uplink_only;
        self.downlink_only_timeout = timeouts.downlink_only;
        self
    }

    pub(crate) fn policy_timeouts(&self) -> PolicyTimeouts {
        PolicyTimeouts::new(
            self.relay_timeout,
            self.uplink_only_timeout,
            self.downlink_only_timeout,
        )
    }

    /// Sets the mux.cool server options used by the Mux command (`0x03`).
    pub fn with_mux_options(mut self, mux: MuxOptions) -> Self {
        self.mux = mux;
        self
    }

    /// Configures the connector for standalone UDP and Mux UDP/XUDP sessions.
    pub fn with_udp_connector(mut self, connector: Arc<dyn MuxUdpConnector>) -> Self {
        self.udp_connector = Some(connector);
        self
    }

    /// Configures a shared server-side XUDP association table.
    pub fn with_xudp_manager(mut self, xudp: Arc<XudpManager>) -> Self {
        self.xudp = Some(xudp);
        self
    }

    /// Enables or disables the deterministic request-header drainer.
    pub fn with_drain_headers(mut self, enabled: bool) -> Self {
        self.drain_headers = enabled;
        self
    }

    /// Replaces the replay caches with fresh caches of `capacity` entries per
    /// map (AuthID and session). Zero capacity rejects every authenticated
    /// connection (fail closed).
    pub fn with_replay_capacity(mut self, capacity: usize) -> Self {
        self.replay = VmessReplay::new(capacity);
        self
    }

    /// Configured capacity of each replay cache.
    pub const fn replay_capacity(&self) -> usize {
        self.replay.capacity()
    }

    /// Records an AuthID and returns `true` if it was new within the window.
    pub(crate) fn accept_auth_id(&self, auth_id: [u8; 16], timestamp: i64, now: i64) -> bool {
        self.replay.accept_auth_id(auth_id, timestamp, now)
    }

    /// Records a `(user, key, iv)` session and returns `true` if it was new.
    pub(crate) fn accept_session(&self, session: VmessSessionId, now: i64) -> bool {
        self.replay.accept_session(session, now)
    }

    /// Deterministic Go `TimedUserValidator.GetBehaviorSeed` value for the
    /// configured users. Falls back to a stable process-wide non-zero random
    /// seed in Go's rare zero-seed case.
    pub fn behavior_seed(&self) -> u64 {
        let seed = server_behavior_seed(self.users.iter());
        if seed != 0 {
            return seed;
        }
        static FALLBACK: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *FALLBACK.get_or_init(|| fastrand::u64(..) | 1)
    }
}

/// Default client option bits matching Go VMess outbound for AES/ChaCha:
/// `ChunkStream | ChunkMasking | GlobalPadding` (`0x0d`).
pub const fn default_client_option() -> RequestOption {
    RequestOption::from_bits(
        RequestOption::CHUNK_STREAM.bits()
            | RequestOption::CHUNK_MASKING.bits()
            | RequestOption::GLOBAL_PADDING.bits(),
    )
}

/// Configuration for [`super::connect_vmess`].
#[derive(Clone, Debug)]
pub struct VmessClientConfig {
    /// Client user identity (only `id` is used on the wire).
    pub user: VmessUser,
    /// Body security type; [`SecurityType::Auto`] resolves like Go.
    pub security: SecurityType,
    /// Request option bits. Defaults to `ChunkStream | ChunkMasking |
    /// GlobalPadding` like Go outbound for AES/ChaCha.
    pub option: RequestOption,
    /// Optional server dial endpoint parsed from the protobuf receiver.
    pub server: Option<Destination>,
    /// Budget for writing the request/early data and reading the response
    /// header; each stage receives this budget separately.
    pub handshake_timeout: Duration,
    /// Omits the final empty body chunk on graceful shutdown (Go
    /// `NoTerminationSignal` experiment).
    pub no_termination_signal: bool,
}

impl Default for VmessClientConfig {
    fn default() -> Self {
        Self {
            user: VmessUser::new([0; 16]),
            security: SecurityType::Auto,
            option: default_client_option(),
            server: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            no_termination_signal: false,
        }
    }
}

impl VmessClientConfig {
    /// Creates a client configuration for raw UUID bytes or a parsed
    /// [`super::Uuid`] with Go-compatible defaults.
    pub fn new(id: impl Into<[u8; 16]>) -> Self {
        Self {
            user: VmessUser::new(id),
            ..Self::default()
        }
    }

    /// Creates a client configuration from a parsed UUID.
    pub fn from_uuid(uuid: super::Uuid) -> Self {
        Self::new(uuid.into_bytes())
    }

    /// Sets the body security type.
    pub fn with_security(mut self, security: SecurityType) -> Self {
        self.security = security;
        self
    }

    /// Sets the full request option bitmask.
    pub fn with_option(mut self, option: RequestOption) -> Self {
        self.option = option;
        self
    }

    /// Enables or disables SHAKE128 chunk-size masking (`ChunkMasking`).
    pub fn with_chunk_masking(mut self, enabled: bool) -> Self {
        if enabled {
            self.option.insert(RequestOption::CHUNK_MASKING);
        } else {
            self.option.remove(RequestOption::CHUNK_MASKING);
        }
        self
    }

    /// Enables or disables `GlobalPadding` (requires chunk masking).
    pub fn with_global_padding(mut self, enabled: bool) -> Self {
        if enabled {
            self.option.insert(RequestOption::GLOBAL_PADDING);
        } else {
            self.option.remove(RequestOption::GLOBAL_PADDING);
        }
        self
    }

    /// Enables or disables the `AuthenticatedLength` option bit.
    pub fn with_authenticated_length(mut self, enabled: bool) -> Self {
        if enabled {
            self.option.insert(RequestOption::AUTHENTICATED_LENGTH);
        } else {
            self.option.remove(RequestOption::AUTHENTICATED_LENGTH);
        }
        self
    }

    /// Sets the optional server dial endpoint.
    pub fn with_server(mut self, server: Destination) -> Self {
        self.server = Some(server);
        self
    }

    /// Sets the handshake stage budget.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Enables or disables Go's `NoTerminationSignal` behavior.
    pub fn with_no_termination_signal(mut self, enabled: bool) -> Self {
        self.no_termination_signal = enabled;
        self
    }

    /// Returns the raw user UUID bytes.
    pub const fn id(&self) -> &[u8; 16] {
        &self.user.id
    }

    /// Resolves `AUTO`/validates the requested security type.
    pub fn resolved_security(&self) -> Result<SecurityType, VmessError> {
        self.security.resolve()
    }
}

/// Errors returned when converting protobuf VMess configuration.
#[derive(thiserror::Error)]
pub enum VmessConfigError {
    /// A user's `account` field was absent.
    #[error("VMess user is missing an account")]
    MissingAccount,
    /// The account payload failed type checking or protobuf decoding.
    #[error("invalid VMess user account: {0}")]
    Account(#[from] TypedMessageError),
    /// The client configuration has no `receiver` endpoint.
    #[error("VMess client config is missing a server endpoint")]
    MissingServer,
    /// The client receiver has no `user`.
    #[error("VMess server endpoint is missing a user")]
    MissingUser,
    /// The client receiver has no address.
    #[error("VMess server endpoint is missing an address")]
    MissingAddress,
    /// An IP address payload had a length other than 4 or 16 bytes.
    #[error("invalid VMess server endpoint IP address length {0}")]
    InvalidIpLength(usize),
    /// The endpoint address was malformed.
    #[error("invalid VMess server endpoint address: {0}")]
    Address(#[from] AddressError),
    /// The endpoint port was zero or outside the `u16` range.
    #[error("invalid VMess server endpoint port {0}")]
    InvalidPort(u32),
    /// The account ID/UUID text was invalid.
    #[error("invalid VMess user ID: <redacted>")]
    InvalidId(String),
    /// The protobuf security enum value is not defined.
    #[error("unsupported VMess security type {0}")]
    UnsupportedSecurity(i32),
}

impl std::fmt::Debug for VmessConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("VmessConfigError")
            .field(&format_args!("{self}"))
            .finish()
    }
}

impl TryFrom<&proto_inbound::Config> for VmessServerConfig {
    type Error = VmessConfigError;

    fn try_from(config: &proto_inbound::Config) -> Result<Self, Self::Error> {
        let users = config
            .user
            .iter()
            .map(vmess_user_from_proto)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(users))
    }
}

impl TryFrom<proto_inbound::Config> for VmessServerConfig {
    type Error = VmessConfigError;

    fn try_from(config: proto_inbound::Config) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

impl TryFrom<&proto_outbound::Config> for VmessClientConfig {
    type Error = VmessConfigError;

    fn try_from(config: &proto_outbound::Config) -> Result<Self, Self::Error> {
        let receiver = config
            .receiver
            .as_ref()
            .ok_or(VmessConfigError::MissingServer)?;
        let proto_user = receiver
            .user
            .as_ref()
            .ok_or(VmessConfigError::MissingUser)?;
        let account_message = proto_user
            .account
            .as_ref()
            .ok_or(VmessConfigError::MissingAccount)?;
        let account: vmess_proto::Account = account_message.unpack()?;
        let id = parse_vmess_id(&account.id)?;

        let security = match account.security_settings.as_ref() {
            None => SecurityType::Auto,
            Some(settings) => match ProtoSecurityType::try_from(settings.r#type) {
                Ok(ProtoSecurityType::Unknown) => SecurityType::Unknown,
                Ok(ProtoSecurityType::Auto) => SecurityType::Auto,
                Ok(ProtoSecurityType::Aes128Gcm) => SecurityType::Aes128Gcm,
                Ok(ProtoSecurityType::Chacha20Poly1305) => SecurityType::ChaCha20Poly1305,
                Err(_) => return Err(VmessConfigError::UnsupportedSecurity(settings.r#type)),
            },
        };

        let address = receiver
            .address
            .as_ref()
            .ok_or(VmessConfigError::MissingAddress)?;
        let address = parse_proto_address(address)?;
        let port = u16::try_from(receiver.port)
            .map_err(|_| VmessConfigError::InvalidPort(receiver.port))?;
        if port == 0 {
            return Err(VmessConfigError::InvalidPort(0));
        }
        let server = Destination::new(Network::Tcp, address, Port::new(port))?;

        let mut user = VmessUser::new(id);
        user.level = proto_user.level;
        if !proto_user.email.is_empty() {
            user.email = Some(proto_user.email.clone());
        }

        let mut option = default_client_option();
        if account.tests_enabled.contains("AuthenticatedLength") {
            option.insert(RequestOption::AUTHENTICATED_LENGTH);
        }
        let no_termination_signal = account.tests_enabled.contains("NoTerminationSignal");

        Ok(Self {
            user,
            security,
            option,
            server: Some(server),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            no_termination_signal,
        })
    }
}

impl TryFrom<proto_outbound::Config> for VmessClientConfig {
    type Error = VmessConfigError;

    fn try_from(config: proto_outbound::Config) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

fn parse_vmess_id(text: &str) -> Result<[u8; 16], VmessConfigError> {
    xrustcore_util::Uuid::parse_xray(text)
        .map(|uuid| *uuid.as_bytes())
        .map_err(|_| VmessConfigError::InvalidId(text.to_owned()))
}

fn vmess_user_from_proto(user: &ProtoUser) -> Result<VmessUser, VmessConfigError> {
    let account = user
        .account
        .as_ref()
        .ok_or(VmessConfigError::MissingAccount)?;
    let account: vmess_proto::Account = account.unpack()?;
    let id = parse_vmess_id(&account.id)?;
    let mut parsed = VmessUser::new(id);
    parsed.level = user.level;
    if !user.email.is_empty() {
        parsed.email = Some(user.email.clone());
    }
    Ok(parsed)
}

fn parse_proto_address(address: &IpOrDomain) -> Result<Address, VmessConfigError> {
    match address.address.as_ref() {
        Some(ip_or_domain::Address::Ip(bytes)) => parse_ip_bytes(bytes),
        Some(ip_or_domain::Address::Domain(domain)) => {
            Address::parse_host(domain).map_err(VmessConfigError::from)
        }
        None => Err(VmessConfigError::MissingAddress),
    }
}

fn parse_ip_bytes(bytes: &[u8]) -> Result<Address, VmessConfigError> {
    match bytes {
        [a, b, c, d] => Ok(Address::from(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)))),
        _ => {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| VmessConfigError::InvalidIpLength(bytes.len()))?;
            Ok(Address::from(IpAddr::V6(Ipv6Addr::from(octets))))
        }
    }
}
