//! Proxy protobufs select a server endpoint or a list of accounts. The
//! outbound token and the inbound fallback token belong to the transport.

use std::{fmt, net::Ipv6Addr, sync::Arc, time::Duration};

use subtle::ConstantTimeEq;
use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessageError,
    xray::{
        common::{net::ip_or_domain, protocol::User},
        proxy::hysteria::{self as proto, account::Account},
    },
};
use xrustcore_transport::{HysteriaIdentity, ListenContext};
use xrustcore_util::Uuid;

use crate::{DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT};

#[derive(Debug, thiserror::Error)]
pub enum HysteriaConfigError {
    #[error("Hysteria client is missing a server")]
    MissingServer,
    #[error("Hysteria server address is missing")]
    MissingAddress,
    #[error("invalid Hysteria server address: {0}")]
    Address(#[from] AddressError),
    #[error("invalid Hysteria server IP length {0}")]
    InvalidIpLength(usize),
    #[error("invalid Hysteria server port {0}")]
    InvalidPort(u32),
    #[error("Hysteria user is missing an account")]
    MissingAccount,
    #[error("invalid Hysteria account: {0}")]
    Account(#[from] TypedMessageError),
    #[error("invalid Hysteria auth token")]
    InvalidAuth,
}

#[derive(Clone, Debug)]
pub struct HysteriaClientConfig {
    /// Logical TCP endpoint, converted to UDP by the QUIC dialer. Optional
    /// only when working with an already open stream.
    pub server: Option<Destination>,
    pub handshake_timeout: Duration,
}

impl Default for HysteriaClientConfig {
    fn default() -> Self {
        Self {
            server: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

impl TryFrom<&proto::ClientConfig> for HysteriaClientConfig {
    type Error = HysteriaConfigError;

    fn try_from(config: &proto::ClientConfig) -> Result<Self, Self::Error> {
        let server = config.server.as_ref().ok_or(Self::Error::MissingServer)?;
        let address = match server.address.as_ref().and_then(|a| a.address.as_ref()) {
            Some(ip_or_domain::Address::Domain(name)) => Address::parse_host(name)?,
            Some(ip_or_domain::Address::Ip(bytes)) => match bytes.as_slice() {
                [a, b, c, d] => Address::Ipv4([*a, *b, *c, *d].into()),
                bytes => {
                    let octets: [u8; 16] = bytes
                        .try_into()
                        .map_err(|_| Self::Error::InvalidIpLength(bytes.len()))?;
                    Address::Ipv6(Ipv6Addr::from(octets))
                }
            },
            None => return Err(Self::Error::MissingAddress),
        };
        let port =
            Port::try_from(server.port).map_err(|_| Self::Error::InvalidPort(server.port))?;
        if port.get() == 0 {
            return Err(Self::Error::InvalidPort(0));
        }
        Ok(Self {
            server: Some(Destination::new(Network::Tcp, address, port)?),
            ..Self::default()
        })
    }
}

impl TryFrom<proto::ClientConfig> for HysteriaClientConfig {
    type Error = HysteriaConfigError;

    fn try_from(config: proto::ClientConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}

#[derive(Clone)]
pub struct HysteriaUser {
    auth: String,
    id: Option<[u8; 16]>,
    pub email: Option<String>,
    pub level: u32,
}

impl fmt::Debug for HysteriaUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HysteriaUser")
            .field("email", &self.email)
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

// google/uuid.Parse, not Xray's mapping of short strings to UUIDv5.
fn account_id(token: &str) -> Option<([u8; 16], u16)> {
    let text = match token.len() {
        45 if token.get(..9)?.eq_ignore_ascii_case("urn:uuid:") => token.get(9..)?,
        38 => token.strip_prefix('{')?.strip_suffix('}')?,
        _ => token,
    };
    let mut id = *text.parse::<Uuid>().ok()?.as_bytes();
    let route = u16::from_be_bytes([id[6], id[7]]);
    id[6..8].fill(0);
    Some((id, route))
}

impl HysteriaUser {
    pub fn new(auth: impl Into<String>) -> Result<Self, HysteriaConfigError> {
        let auth = auth.into();
        // Match the transport's nonempty HTTP HeaderValue and size limits.
        if auth.is_empty()
            || auth.len() > 8192
            || auth.trim() != auth
            || auth.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(HysteriaConfigError::InvalidAuth);
        }
        Ok(Self {
            id: account_id(&auth).map(|(id, _)| id),
            auth,
            email: None,
            level: 0,
        })
    }
}

impl TryFrom<Account> for HysteriaUser {
    type Error = HysteriaConfigError;

    fn try_from(account: Account) -> Result<Self, Self::Error> {
        Self::new(account.auth)
    }
}

impl TryFrom<&User> for HysteriaUser {
    type Error = HysteriaConfigError;

    fn try_from(user: &User) -> Result<Self, Self::Error> {
        let account = user.account.as_ref().ok_or(Self::Error::MissingAccount)?;
        let mut parsed = Self::try_from(account.unpack::<Account>()?)?;
        parsed.level = user.level;
        parsed.email = (!user.email.is_empty()).then(|| user.email.clone());
        Ok(parsed)
    }
}

#[derive(Clone, Debug)]
pub struct HysteriaServerConfig {
    pub users: Vec<HysteriaUser>,
    pub handshake_timeout: Duration,
    pub relay_timeout: Duration,
    /// Go acknowledges before dispatch. Opt in to waiting for the dial to
    /// report dial failures to the client. Payload inspection still needs
    /// an early acknowledgment to avoid deadlocking client-first protocols.
    pub confirm_after_dial: bool,
}

impl Default for HysteriaServerConfig {
    fn default() -> Self {
        Self {
            users: Vec::new(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
            confirm_after_dial: false,
        }
    }
}

impl HysteriaServerConfig {
    pub fn user_by_token(&self, candidate: &HysteriaUser) -> Option<usize> {
        self.users
            .iter()
            .position(|user| user.auth == candidate.auth)
    }

    pub fn validate_shared(&self, shared: &str, auth: &str) -> Option<HysteriaIdentity> {
        (!shared.is_empty() && bool::from(shared.as_bytes().ct_eq(auth.as_bytes()))).then_some(
            HysteriaIdentity {
                email: None,
                level: 0,
                vless_route: 0,
            },
        )
    }

    pub fn new(users: impl IntoIterator<Item = HysteriaUser>) -> Self {
        Self {
            users: users.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Equivalent to Go's `ListenerContext`: even an empty validator enables
    /// DATAGRAM and falls back to the transport's configured auth token.
    pub fn configure_listener(&self, ctx: &mut ListenContext) {
        ctx.hysteria_users = self.users.is_empty().then(Vec::new);
        ctx.hysteria_validator = if self.users.is_empty() {
            None
        } else {
            let config = self.clone();
            Some(Arc::new(move |auth| {
                let (user, vless_route) = config.validate(auth)?;
                Some(HysteriaIdentity {
                    email: user.email.clone(),
                    level: user.level,
                    vless_route,
                })
            }))
        };
    }

    /// Static Go account lookup and VlessRoute from the presented UUID.
    pub fn validate(&self, auth: &str) -> Option<(&HysteriaUser, u16)> {
        let candidate = account_id(auth);
        self.users.iter().rev().find_map(|user| {
            let (matches, route) = match (candidate, user.id) {
                (Some((id, route)), Some(key)) => (id.ct_eq(&key), route),
                (None, None) => (auth.as_bytes().ct_eq(user.auth.as_bytes()), 0),
                _ => return None,
            };
            bool::from(matches).then_some((user, route))
        })
    }
}

impl TryFrom<&proto::ServerConfig> for HysteriaServerConfig {
    type Error = HysteriaConfigError;

    fn try_from(config: &proto::ServerConfig) -> Result<Self, Self::Error> {
        let users = config
            .users
            .iter()
            .map(HysteriaUser::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(users))
    }
}

impl TryFrom<proto::ServerConfig> for HysteriaServerConfig {
    type Error = HysteriaConfigError;

    fn try_from(config: proto::ServerConfig) -> Result<Self, Self::Error> {
        Self::try_from(&config)
    }
}
