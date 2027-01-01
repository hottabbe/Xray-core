use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};

use xrustcore_api::tonic::Status;
use xrustcore_proto::{
    TypedMessage,
    xray::{
        common::protocol::User,
        proxy::{hysteria, masque, shadowsocks, shadowsocks_2022, trojan, vless, vmess},
        transport::internet::hysteria as transport_hysteria,
    },
};
use xrustcore_proxy::{
    account::AccountLifecycle,
    hysteria::HysteriaUser,
    masque::{MasqueTunnelRegistry, MasqueUser, MasqueUsers},
    shadowsocks::ShadowsocksServerConfig,
    trojan::TrojanServerConfig,
    vless::reverse::PublicPortal,
    vmess::VmessServerConfig,
};
use xrustcore_transport::{
    HysteriaIdentity, ListenContext, TransportSettings, masque::MasqueRequest,
};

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
    masque_users: Option<MasqueUsers>,
}

impl LiveProtocol {
    pub(crate) fn new(mut protocol: Protocol, settings: &TypedMessage) -> SettingsResult<Self> {
        let masque_tunnels =
            matches!(&protocol, Protocol::Masque(_)).then(|| Arc::new(MasqueTunnelRegistry::new()));
        let masque_users = match &protocol {
            Protocol::Masque(config) => Some(config.users().clone()),
            _ => None,
        };
        let users = match &mut protocol {
            Protocol::Vless { .. } => Some(settings.unpack::<vless::inbound::Config>()?.users),
            Protocol::Vmess(server) => {
                let mut keys = HashSet::new();
                for user in server.users.iter().rev() {
                    if !keys.insert(user.cmd_key()) {
                        user.lifecycle.disable_authentication();
                    }
                }
                Some(settings.unpack::<vmess::inbound::Config>()?.user)
            }
            Protocol::Trojan(_) => Some(settings.unpack::<trojan::ServerConfig>()?.users),
            Protocol::Hysteria(_) => Some(settings.unpack::<hysteria::ServerConfig>()?.users),
            Protocol::Masque(_) => Some(settings.unpack::<masque::ServerConfig>()?.users),
            Protocol::Shadowsocks(_) => Some(settings.unpack::<shadowsocks::ServerConfig>()?.users),
            Protocol::Shadowsocks2022(config) if config.server.is_multi_user() => {
                let mut users = settings
                    .unpack::<shadowsocks_2022::MultiUserServerConfig>()?
                    .users;
                let server = Arc::make_mut(&mut config.server);
                for (index, user) in users.iter_mut().enumerate() {
                    if user.email.is_empty() {
                        user.email =
                            format!("unnamed-user-{index}-{}", xrustcore_util::Uuid::new_v4()?);
                        server.set_user_email(index, user.email.clone());
                    }
                }
                Some(users)
            }
            _ => None,
        };
        if matches!(
            protocol,
            Protocol::Vless { .. }
                | Protocol::Vmess(_)
                | Protocol::Trojan(_)
                | Protocol::Shadowsocks2022(_)
        ) && let Some(users) = &users
        {
            let mut emails = HashSet::new();
            for user in users.iter().filter(|user| !user.email.is_empty()) {
                if !emails.insert(user.email.to_lowercase()) {
                    return Err(format!("User {} already exists.", user.email).into());
                }
            }
        }
        Ok(Self {
            current: RwLock::new(Snapshot {
                protocol: Arc::new(protocol),
                users,
                masque_users,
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
        if let Protocol::WireGuard(server) = active.protocol.as_ref() {
            return Ok(server.users(email));
        }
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

    pub(crate) fn authenticate_masque(&self, request: &MasqueRequest) -> Option<Arc<MasqueUser>> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .masque_users
            .as_ref()?
            .authenticate_account_headers(&request.headers)
    }

    pub(crate) fn contains_masque_user(&self, user: &Arc<MasqueUser>) -> bool {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .masque_users
            .as_ref()
            .is_some_and(|users| users.contains_account(user))
    }

    pub(crate) fn count(&self) -> Result<i64, Status> {
        let active = self.current.read().unwrap_or_else(|e| e.into_inner());
        if let Protocol::WireGuard(server) = active.protocol.as_ref() {
            return Ok(server.count());
        }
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
    Status::unknown("app/proxyman/command: proxy is not a UserManager")
}

pub(crate) fn ensure_user_account(user: &User) -> Result<(), Status> {
    let account = user.account.as_ref().ok_or_else(|| {
        Status::unknown(
            "app/proxyman/command: failed to parse user > common/protocol: Account is missing",
        )
    })?;
    account.unpack_dynamic().map_err(|error| {
        let cause = match error {
            xrustcore_proto::TypedMessageError::UnknownType(_) => "proto: not found",
            _ => "proto: cannot parse invalid wire-format data",
        };
        Status::unknown(format!(
            "app/proxyman/command: failed to parse user > {cause}"
        ))
    })?;
    Ok(())
}

fn validator_name(protocol: &Protocol) -> &'static str {
    match protocol {
        Protocol::Vless { .. } => "proxy/vless",
        Protocol::Vmess(_) => "proxy/vmess/inbound",
        Protocol::Trojan(_) => "proxy/trojan",
        Protocol::Shadowsocks(_) => "proxy/shadowsocks",
        Protocol::Shadowsocks2022(_) => "proxy/shadowsocks_2022",
        Protocol::Masque(_) => "proxy/masque",
        _ => "app/proxyman/command",
    }
}

fn same_email(protocol: &Protocol, user: &User, email: &str) -> bool {
    if matches!(protocol, Protocol::Hysteria(_)) {
        user.email == email
    } else {
        user.email.to_lowercase() == email.to_lowercase()
    }
}

// Map-backed Go validators delete the wire credential even if another
// email had overwritten that entry. Only the removed email's sessions end.
fn revoke_credential<U, K: PartialEq>(
    users: &[U],
    removed: &U,
    key: impl Fn(&U) -> K,
    lifecycle: impl Fn(&U) -> &AccountLifecycle,
) {
    let removed_key = key(removed);
    for user in users.iter().filter(|user| key(user) == removed_key) {
        lifecycle(user).disable_authentication();
    }
    lifecycle(removed).revoke();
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
        let Snapshot {
            protocol,
            users,
            masque_users,
        } = &mut *active;
        let mut next = protocol.as_ref().clone();
        let users = users.as_mut().ok_or_else(unsupported)?;
        ensure_user_account(&user)?;
        if !matches!(next, Protocol::Shadowsocks(_) | Protocol::Hysteria(_))
            && !user.email.is_empty()
            && users
                .iter()
                .any(|other| same_email(&next, other, &user.email))
        {
            let message = if matches!(next, Protocol::Shadowsocks2022(_) | Protocol::Masque(_)) {
                format!("user {} already exists", user.email)
            } else {
                format!("User {} already exists.", user.email)
            };
            return Err(Status::unknown(format!(
                "{}: {message}",
                validator_name(&next)
            )));
        }
        let index = if let Protocol::Vless {
            server, decryption, ..
        } = &mut next
        {
            let (mut parsed, account) = parse_inbound_vless_user(user.clone()).map_err(invalid)?;
            if parsed.flow.is_some() {
                if self.stream.protocol_name == "xdrive" {
                    return Err(Status::unknown(
                        "the xdrive transport doesn't support VLESS flow",
                    ));
                }
                validate_vision_transport(&self.stream, decryption.is_some()).map_err(invalid)?;
            }
            if let Some((key, portal)) = account_portal(&mut parsed, &account).map_err(invalid)? {
                attach(std::slice::from_ref(&portal))?;
                server.reverse_portals.insert(key, portal);
            }
            server.users.push(parsed);
            None
        } else if let Some(masque_users) = masque_users {
            let account = user
                .account
                .as_ref()
                .ok_or_else(|| Status::unknown("MASQUE user has no account"))?
                .unpack::<masque::Account>()
                .map_err(|error| invalid(error.into()))?;
            masque_users
                .add(MasqueUser {
                    email: user.email.clone(),
                    password: account.password,
                    level: user.level,
                })
                .map_err(|error| invalid(error.into()))?;
            None
        } else {
            self.insert_user(&mut next, &user).map_err(invalid)?
        };
        if let Some(index) = index {
            users[index] = user;
        } else {
            users.push(user);
        }
        *protocol = Arc::new(next);
        Ok(())
    }

    fn insert_user(&self, protocol: &mut Protocol, user: &User) -> SettingsResult<Option<usize>> {
        match protocol {
            Protocol::Vmess(server) => {
                let parsed = VmessServerConfig::try_from(vmess::inbound::Config {
                    user: vec![user.clone()],
                    ..Default::default()
                })?;
                for new in &parsed.users {
                    let key = new.cmd_key();
                    for user in server.users.iter().filter(|user| user.cmd_key() == key) {
                        user.lifecycle.disable_authentication();
                    }
                }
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
            _ => return Err("proxy is not a UserManager".into()),
        }
        Ok(None)
    }

    pub(crate) fn remove_user(
        &self,
        email: &str,
        detach: impl FnOnce(&[Arc<PublicPortal>]) -> Result<(), Status>,
    ) -> Result<(), Status> {
        let masque_tunnels = self.protocol.masque_tunnel_registry();
        let mut active = self
            .protocol
            .current
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let Snapshot {
            protocol,
            users,
            masque_users,
        } = &mut *active;
        let mut next = protocol.as_ref().clone();
        let users = users.as_mut().ok_or_else(unsupported)?;
        let validator = validator_name(&next);
        if email.is_empty() {
            let message = match next {
                Protocol::Hysteria(_) | Protocol::Masque(_) => None,
                Protocol::Shadowsocks2022(_) => Some("email must not be empty"),
                _ => Some("Email must not be empty."),
            };
            if let Some(message) = message {
                return Err(Status::unknown(format!("{validator}: {message}")));
            }
        }
        let Some(index) = users.iter().position(|user| same_email(&next, user, email)) else {
            return if matches!(next, Protocol::Hysteria(_)) {
                Ok(())
            } else {
                let message = if matches!(next, Protocol::Shadowsocks2022(_) | Protocol::Masque(_))
                {
                    format!("user {email} not found")
                } else {
                    format!("User {email} not found.")
                };
                Err(Status::unknown(format!("{validator}: {message}")))
            };
        };
        match &mut next {
            Protocol::Vless { server, .. } => {
                let user = server.users.remove(index);
                if let Some(tag) = &user.reverse_tag
                    && let Some(portal) = server.reverse_portals.remove(tag)
                {
                    detach(std::slice::from_ref(&portal))?;
                }
                revoke_credential(
                    &server.users,
                    &user,
                    |user| user.id.processed(),
                    |user| &user.lifecycle,
                );
            }
            Protocol::Vmess(server) => {
                let user = server.users.swap_remove(index);
                revoke_credential(
                    &server.users,
                    &user,
                    |user| user.cmd_key(),
                    |user| &user.lifecycle,
                );
            }
            Protocol::Trojan(server) => {
                let user = server.users.remove(index);
                revoke_credential(
                    &server.users,
                    &user,
                    |user| user.hash,
                    |user| &user.lifecycle,
                );
            }
            Protocol::Shadowsocks(config) => {
                Arc::make_mut(&mut config.server)
                    .users
                    .swap_remove(index)
                    .lifecycle
                    .revoke();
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
        let removed = if matches!(next, Protocol::Vmess(_) | Protocol::Shadowsocks(_)) {
            users.swap_remove(index)
        } else {
            users.remove(index)
        };
        *protocol = Arc::new(next);
        if let Some(users) = masque_users {
            users.remove(&removed.email);
            if let Some(registry) = masque_tunnels {
                let _ = registry.remove_user(&removed.email);
            }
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
    Status::unknown(error.to_string())
}
