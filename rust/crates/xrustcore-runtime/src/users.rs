use std::sync::{Arc, RwLock};

use xrustcore_api::tonic::Status;
use xrustcore_proto::{
    TypedMessage,
    xray::{
        common::protocol::User,
        proxy::{hysteria, masque, shadowsocks, shadowsocks_2022, trojan, vless, vmess, wireguard},
        transport::internet::hysteria as transport_hysteria,
    },
};
use xrustcore_proxy::{
    hysteria::HysteriaUser,
    masque::{MasqueTunnelRegistry, MasqueUser},
    shadowsocks::ShadowsocksServerConfig,
    trojan::TrojanServerConfig,
    vless::reverse::PublicPortal,
    vmess::VmessServerConfig,
};
use xrustcore_transport::{HysteriaIdentity, ListenContext, TransportSettings};

use crate::{
    SettingsResult,
    config::{parse_inbound_vless_user, validate_vision_transport},
    inbound::{InboundConfig, Protocol},
    reverse::account_portal,
};

pub(crate) struct LiveProtocol {
    current: RwLock<Snapshot>,
    masque_tunnels: Option<Arc<MasqueTunnelRegistry>>,
}

struct Snapshot {
    protocol: Arc<Protocol>,
    users: Option<Vec<User>>,
}

impl LiveProtocol {
    pub(crate) fn new(protocol: Protocol, settings: &TypedMessage) -> SettingsResult<Self> {
        let masque_tunnels =
            matches!(&protocol, Protocol::Masque(_)).then(|| Arc::new(MasqueTunnelRegistry::new()));
        let users = match &protocol {
            Protocol::Vless { .. } => Some(settings.unpack::<vless::inbound::Config>()?.users),
            Protocol::Vmess(_) => Some(settings.unpack::<vmess::inbound::Config>()?.user),
            Protocol::Trojan(_) => Some(settings.unpack::<trojan::ServerConfig>()?.users),
            Protocol::Hysteria(_) => Some(settings.unpack::<hysteria::ServerConfig>()?.users),
            Protocol::WireGuard(_) => Some(settings.unpack::<wireguard::DeviceConfig>()?.users),
            Protocol::Masque(_) => Some(settings.unpack::<masque::ServerConfig>()?.users),
            Protocol::Shadowsocks(_) => Some(settings.unpack::<shadowsocks::ServerConfig>()?.users),
            Protocol::Shadowsocks2022(config) if config.server.is_multi_user() => Some(
                settings
                    .unpack::<shadowsocks_2022::MultiUserServerConfig>()?
                    .users,
            ),
            _ => None,
        };
        Ok(Self {
            current: RwLock::new(Snapshot {
                protocol: Arc::new(protocol),
                users,
            }),
            masque_tunnels,
        })
    }

    /// Active-tunnel registry for a MASQUE inbound (shared with the server).
    pub(crate) fn masque_tunnel_registry(&self) -> Option<Arc<MasqueTunnelRegistry>> {
        self.masque_tunnels.clone()
    }

    pub(crate) fn snapshot(&self) -> Arc<Protocol> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .protocol
            .clone()
    }

    pub(crate) fn reverse_portals(&self) -> Vec<Arc<PublicPortal>> {
        match self.snapshot().as_ref() {
            Protocol::Vless { server, .. } => server.reverse_portals.values().cloned().collect(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn users(&self, email: &str) -> Result<Vec<User>, Status> {
        let active = self.current.read().unwrap_or_else(|e| e.into_inner());
        let users = active.users.as_ref().ok_or_else(unsupported)?;
        if !email.is_empty() {
            return Ok(users
                .iter()
                .find(|user| same_email(&active.protocol, user, email))
                .cloned()
                .into_iter()
                .collect());
        }
        let named_only = matches!(
            active.protocol.as_ref(),
            Protocol::Vless { .. } | Protocol::Trojan(_) | Protocol::Shadowsocks2022(_)
        );
        Ok(users
            .iter()
            .filter(|user| !named_only || !user.email.is_empty())
            .cloned()
            .collect())
    }

    /// Current MASQUE users converted for request authentication.
    pub(crate) fn masque_users(&self) -> Vec<MasqueUser> {
        let active = self.current.read().unwrap_or_else(|e| e.into_inner());
        let Some(users) = active.users.as_ref() else {
            return Vec::new();
        };
        users
            .iter()
            .filter_map(|user| {
                let account = user.account.as_ref()?.unpack::<masque::Account>().ok()?;
                MasqueUser::new(user.email.clone(), account.password, user.level).ok()
            })
            .collect()
    }

    pub(crate) fn count(&self) -> Result<i64, Status> {
        let active = self.current.read().unwrap_or_else(|e| e.into_inner());
        let users = active.users.as_ref().ok_or_else(unsupported)?;
        let named_only = matches!(
            active.protocol.as_ref(),
            Protocol::Vless { .. } | Protocol::Trojan(_)
        );
        Ok(users
            .iter()
            .filter(|user| !named_only || !user.email.is_empty())
            .count() as i64)
    }
}

fn unsupported() -> Status {
    Status::failed_precondition("proxy is not a UserManager")
}

fn same_email(protocol: &Protocol, user: &User, email: &str) -> bool {
    if matches!(protocol, Protocol::Hysteria(_) | Protocol::WireGuard(_)) {
        user.email == email
    } else {
        user.email.to_lowercase() == email.to_lowercase()
    }
}

impl InboundConfig {
    pub(crate) fn add_user(
        &self,
        user: User,
        attach: impl FnOnce(&[Arc<PublicPortal>]) -> Result<(), Status>,
    ) -> Result<(), Status> {
        let mut active = self
            .protocol
            .current
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut next = active.protocol.as_ref().clone();
        let users = active.users.as_mut().ok_or_else(unsupported)?;
        if matches!(next, Protocol::WireGuard(_)) {
            return Err(Status::failed_precondition(
                "live WireGuard peer changes are unsupported",
            ));
        }
        if !matches!(next, Protocol::Shadowsocks(_) | Protocol::Hysteria(_))
            && !user.email.is_empty()
            && users
                .iter()
                .any(|other| same_email(&next, other, &user.email))
        {
            return Err(Status::already_exists(format!(
                "User {} already exists.",
                user.email
            )));
        }
        let index = if let Protocol::Vless {
            server, decryption, ..
        } = &mut next
        {
            let (mut parsed, account) = parse_inbound_vless_user(user.clone()).map_err(invalid)?;
            if parsed.flow.is_some() {
                if self.stream.protocol_name == "xdrive" {
                    return Err(Status::invalid_argument(
                        "the xdrive transport doesn't support VLESS flow",
                    ));
                }
                validate_vision_transport(&self.stream, decryption.is_some()).map_err(invalid)?;
            }
            if let Some(portal) = account_portal(&mut parsed, &account).map_err(invalid)? {
                let key = parsed.id.to_string();
                if server.reverse_portals.contains_key(&key) {
                    return Err(Status::already_exists("duplicate VLESS reverse account ID"));
                }
                attach(std::slice::from_ref(&portal))?;
                server.reverse_portals.insert(key, portal);
            }
            server.users.push(parsed);
            None
        } else {
            self.insert_user(&mut next, &user).map_err(invalid)?
        };
        if let Some(index) = index {
            users[index] = user;
        } else {
            users.push(user);
        }
        active.protocol = Arc::new(next);
        Ok(())
    }

    fn insert_user(&self, protocol: &mut Protocol, user: &User) -> SettingsResult<Option<usize>> {
        match protocol {
            Protocol::Vmess(server) => {
                let parsed = VmessServerConfig::try_from(vmess::inbound::Config {
                    user: vec![user.clone()],
                    ..Default::default()
                })?;
                server.users.extend(parsed.users);
            }
            Protocol::Trojan(server) => {
                let parsed = TrojanServerConfig::try_from(trojan::ServerConfig {
                    users: vec![user.clone()],
                    ..Default::default()
                })?;
                server.users.extend(parsed.users);
            }
            Protocol::Shadowsocks(config) => {
                let parsed = ShadowsocksServerConfig::try_from(shadowsocks::ServerConfig {
                    users: vec![user.clone()],
                    ..Default::default()
                })?;
                Arc::make_mut(&mut config.server).users.extend(parsed.users);
            }
            Protocol::Shadowsocks2022(config) => {
                Arc::make_mut(&mut config.server).add_user(user)?;
            }
            Protocol::Hysteria(server) => {
                let parsed = HysteriaUser::try_from(user)?;
                if let Some(index) = server.user_by_token(&parsed) {
                    server.users[index] = parsed;
                    return Ok(Some(index));
                }
                server.users.push(parsed);
            }
            Protocol::Masque(_) => {
                let account = user
                    .account
                    .as_ref()
                    .ok_or("MASQUE user has no account")?
                    .unpack::<masque::Account>()?;
                MasqueUser::new(user.email.clone(), account.password, user.level)?;
            }
            _ => return Err("proxy is not a UserManager".into()),
        }
        Ok(None)
    }

    pub(crate) fn remove_user(
        &self,
        email: &str,
        detach: impl FnOnce(&[Arc<PublicPortal>]) -> Result<(), Status>,
    ) -> Result<(), Status> {
        if email.is_empty() {
            return Err(Status::invalid_argument("Email must not be empty."));
        }
        let masque_tunnels = self.protocol.masque_tunnel_registry();
        let mut active = self
            .protocol
            .current
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut next = active.protocol.as_ref().clone();
        let users = active.users.as_mut().ok_or_else(unsupported)?;
        if matches!(next, Protocol::WireGuard(_)) {
            return Err(Status::failed_precondition(
                "live WireGuard peer changes are unsupported",
            ));
        }
        let Some(index) = users.iter().position(|user| same_email(&next, user, email)) else {
            return if matches!(next, Protocol::Hysteria(_)) {
                Ok(())
            } else {
                Err(Status::not_found(format!("User {email} not found.")))
            };
        };
        match &mut next {
            Protocol::Vless { server, .. } => {
                let user = server.users.remove(index);
                if let Some(tag) = user.reverse_tag
                    && let Some(portal) = server.reverse_portals.remove(&tag)
                {
                    detach(std::slice::from_ref(&portal))?;
                }
            }
            Protocol::Vmess(server) => {
                server.users.remove(index);
            }
            Protocol::Trojan(server) => {
                server.users.remove(index);
            }
            Protocol::Shadowsocks(config) => {
                Arc::make_mut(&mut config.server).users.remove(index);
            }
            Protocol::Shadowsocks2022(config) => {
                Arc::make_mut(&mut config.server).remove_user(index)
            }
            Protocol::Hysteria(server) => {
                server.users.remove(index);
            }
            Protocol::Masque(_) => {}
            _ => return Err(unsupported()),
        }
        users.remove(index);
        active.protocol = Arc::new(next);
        drop(active);
        if let Some(registry) = masque_tunnels {
            let _ = registry.remove_user(email);
        }
        Ok(())
    }

    pub(crate) fn configure_hysteria(
        self: &Arc<Self>,
        ctx: &mut ListenContext,
    ) -> SettingsResult<()> {
        let shared_auth = match &self.stream.transport_settings {
            Some(TransportSettings::Typed(settings)) => {
                settings.unpack::<transport_hysteria::Config>()?.auth
            }
            _ => String::new(),
        };
        let inbound = self.clone();
        ctx.hysteria_validator = Some(Arc::new(move |auth| {
            let protocol = inbound.protocol.snapshot();
            let Protocol::Hysteria(server) = protocol.as_ref() else {
                return None;
            };
            if server.users.is_empty() {
                return server.validate_shared(&shared_auth, auth);
            }
            let (user, vless_route) = server.validate(auth)?;
            Some(HysteriaIdentity {
                email: user.email.clone(),
                level: user.level,
                vless_route,
            })
        }));
        Ok(())
    }
}

fn invalid(error: Box<dyn std::error::Error + Send + Sync>) -> Status {
    Status::invalid_argument(error.to_string())
}
