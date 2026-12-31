//! The Go loaders dispatch on the lower-case protocol before decoding settings.
//! Keep the two registries separate: some identifiers are direction-specific.
mod devices;
mod direct;
mod shadowsocks;
mod users;

use std::collections::{BTreeMap, HashMap};

use crate::ConfigError;
use serde::Deserialize;
use serde_json::Value;
use xrustcore_proto::xray::{
    app::proxyman::{ReceiverConfig, SenderConfig},
    common::{
        net::{Endpoint, Network},
        protocol::{ServerEndpoint, User},
    },
    proxy::{dns, dokodemo, http, loopback, socks},
};
use xrustcore_util::PlatformEnv;

use super::{
    Context, Result, TypedMessage,
    common::{
        Ports, Strings, address, decode, network, parse_ip, resolve_address, split_host_port,
    },
    handlers::{Sniffing, private_address},
    invalid, removed, routing,
};

/// View of one protocol's raw settings or user. A missing field has Go's zero
/// value, whereas a present field of the wrong type is an error.
#[derive(Clone, Copy)]
struct Settings<'a> {
    raw: &'a Value,
    env: &'a HashMap<String, String>,
    platform: &'a PlatformEnv,
}

impl<'a> Settings<'a> {
    fn new(
        raw: &'a Value,
        env: &'a HashMap<String, String>,
        platform: &'a PlatformEnv,
    ) -> Result<Self> {
        if !raw.is_object() {
            return Err(invalid("expected settings object"));
        }
        Ok(Self { raw, env, platform })
    }

    fn raw_field(self, name: &str) -> Option<&'a Value> {
        self.raw.get(name).or_else(|| {
            self.raw
                .as_object()?
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    }

    fn field(self, name: &str) -> Option<&'a Value> {
        self.raw_field(name).filter(|v| !v.is_null())
    }

    fn read<T: Deserialize<'a> + Default>(self, name: &str) -> Result<T> {
        match self.field(name) {
            Some(v) => T::deserialize(v).context(format_args!("invalid {name}")),
            None => Ok(T::default()),
        }
    }

    fn text(self, name: &str) -> Result<&'a str> {
        self.read(name)
    }

    fn child(self, name: &str) -> Result<Option<Self>> {
        self.field(name)
            .map(|v| Self::new(v, self.env, self.platform))
            .transpose()
    }

    fn list(self, name: &str) -> Result<Vec<Self>> {
        let Some(value) = self.field(name) else {
            return Ok(Vec::new());
        };
        value
            .as_array()
            .ok_or_else(|| invalid(format!("expected array for {name}")))?
            .iter()
            .map(|item| Self::new(item, self.env, self.platform))
            .collect()
    }

    fn users(self) -> Result<Vec<Self>> {
        self.list(if self.field("clients").is_some() {
            "clients"
        } else {
            "users"
        })
    }

    fn networks(self) -> Result<Vec<i32>> {
        Ok(self
            .read::<Option<Strings>>("network")?
            .map_or_else(|| vec![Network::Tcp.into()], |n| n.networks()))
    }

    fn user(self, account: TypedMessage) -> Result<User> {
        Ok(User {
            level: self.read("level")?,
            email: self.read("email")?,
            account: Some(account),
        })
    }

    fn server(self, user: Option<User>) -> Result<ServerEndpoint> {
        let host = self.read::<Option<&str>>("address")?.unwrap_or("0.0.0.0");
        Ok(ServerEndpoint {
            address: Some(address(&resolve_address(host, self.env))),
            port: self.read::<u16>("port")?.into(),
            user,
        })
    }

    fn rewrite(self) -> Result<Endpoint> {
        let host = self
            .read::<Option<&str>>("address")?
            .or(self.read("rewriteAddress")?);
        let port = match self.read::<u16>("port")? {
            0 => self.read("rewritePort")?,
            n => n,
        };
        Ok(Endpoint {
            address: host.map(|s| address(&resolve_address(s, self.env))),
            port: port.into(),
            ..Default::default()
        })
    }

    fn sniffing(self) -> Result<Option<xrustcore_proto::xray::app::proxyman::SniffingConfig>> {
        self.field("sniffing")
            .map(|v| decode::<Sniffing>(v)?.build(self.platform))
            .transpose()
            .context("failed to build sniffing config")
    }

    fn reject_non_vless_reverse(self) -> Result<()> {
        let nested_reverse = ["users", "clients"]
            .into_iter()
            .filter_map(|key| self.field(key).and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_object)
            .any(|user| {
                user.iter()
                    .any(|(key, value)| key.eq_ignore_ascii_case("reverse") && !value.is_null())
            });
        if self.field("reverse").is_some() || nested_reverse {
            return Err(invalid("reverse requires VLESS"));
        }
        Ok(())
    }

    fn reject_unknown(self, section: &str, allowed: &[&str]) -> Result<()> {
        if let Some(fields) = self.raw.as_object() {
            for key in fields.keys() {
                if !allowed.iter().any(|name| key.eq_ignore_ascii_case(name)) {
                    return Err(invalid(format!("unsupported {section} field {key:?}")));
                }
            }
        }
        Ok(())
    }
}

fn unknown(direction: &str, protocol: &str) -> ConfigError {
    invalid(format!(
        "failed to load {direction} detour config for protocol {protocol} > infra/conf: unknown config id: {}",
        protocol.to_ascii_lowercase()
    ))
}

pub(super) fn inbound(
    protocol: &str,
    raw: Option<Value>,
    env: &HashMap<String, String>,
    platform: &PlatformEnv,
    receiver: &mut ReceiverConfig,
) -> Result<TypedMessage> {
    let raw = raw.unwrap_or_else(|| Value::Object(Default::default()));
    let s = Settings::new(&raw, env, platform).context(format_args!(
        "failed to load inbound detour config for protocol {protocol}"
    ))?;
    if protocol.eq_ignore_ascii_case("vless") {
        if s.field("reverse").is_some() {
            return Err(invalid("VLESS inbound reverse belongs in users or clients"));
        }
    } else {
        s.reject_non_vless_reverse()?;
    }
    let xdrive = receiver
        .stream_settings
        .as_ref()
        .is_some_and(|s| s.protocol_name == "xdrive");
    match protocol.to_ascii_lowercase().as_str() {
        "tunnel" | "dokodemo-door" => tunnel(s, receiver),
        "mixed" | "socks" => local(s, false),
        "http" => local(s, true),
        "shadowsocks" => shadowsocks::inbound(s, false),
        "shadowsocks-2022" => shadowsocks::inbound(s, true),
        "vless" => users::vless_in(s, xdrive),
        "vmess" => users::vmess_in(s),
        "trojan" => users::trojan_in(s),
        "tun" => devices::tun(s),
        "wireguard" => devices::wireguard(s, false),
        "masque" => devices::masque(s, false),
        "hysteria" => devices::hysteria(s, false),
        _ => return Err(unknown("inbound", protocol)),
    }
    .context(format_args!(
        "failed to build inbound handler for protocol {protocol}"
    ))
}

pub(super) fn outbound(
    protocol: &str,
    raw: Option<Value>,
    env: &HashMap<String, String>,
    platform: &PlatformEnv,
    sender: &mut SenderConfig,
) -> Result<TypedMessage> {
    let raw = raw.unwrap_or_else(|| Value::Object(Default::default()));
    let s = Settings::new(&raw, env, platform).context(format_args!(
        "failed to load outbound detour config for protocol {protocol}"
    ))?;
    let xdrive = sender
        .stream_settings
        .as_ref()
        .is_some_and(|s| s.protocol_name == "xdrive");
    let id = protocol.to_ascii_lowercase();
    if id != "vless" {
        s.reject_non_vless_reverse()?;
    }
    let handler = format!("failed to build outbound handler for protocol {protocol}");
    let legacy = match id.as_str() {
        "vless" => Some(("VLESS", "vnext")),
        "vmess" => Some(("VMess", "vnext")),
        "socks" => Some(("SOCKS", "servers")),
        "http" => Some(("HTTP", "servers")),
        "trojan" => Some(("Trojan", "servers")),
        "shadowsocks" | "shadowsocks-2022" => Some(("Shadowsocks", "servers")),
        _ => None,
    };
    // These are json.RawMessage (not pointers): even an explicit null
    // counts as presence of a removed field.
    if let Some((name, key)) = legacy
        && s.raw_field(key).is_some()
    {
        return Err(removed(
            &format!("{name} outbound \"settings.{key}\""),
            r#"flat "settings" ("address", "port", ... directly in "settings")"#,
        ))
        .context(handler);
    }
    let config = match id.as_str() {
        "direct" | "freedom" => direct::freedom(s, sender),
        "block" | "blackhole" => direct::blackhole(s),
        "loopback" => loopback(s),
        "dns" => dns_out(s),
        "http" => upstream(s, true),
        "socks" => upstream(s, false),
        "shadowsocks" => shadowsocks::outbound(s, false),
        "shadowsocks-2022" => shadowsocks::outbound(s, true),
        "vless" => {
            // Go validates XDrive after building the protocol handler. Keep
            // transport errors outside the handler's diagnostic context.
            let (mut config, account) = users::vless_out(s).context(&handler)?;
            if xdrive {
                users::apply_xdrive(&account, &mut config.multiplex)?;
            }
            Ok(TypedMessage::pack(&config))
        }
        "vmess" => users::vmess_out(s),
        "trojan" => users::trojan_out(s),
        "wireguard" => devices::wireguard(s, true),
        "masque" => devices::masque(s, true),
        "hysteria" => devices::hysteria(s, true),
        _ => return Err(unknown("outbound", protocol)),
    }
    .context(handler)?;
    if matches!(id.as_str(), "vless" | "trojan")
        && sender
            .stream_settings
            .as_ref()
            .is_none_or(|s| s.security_type.is_empty())
        && (id == "trojan" || s.text("encryption")? == "none")
        && !private_address(&resolve_address(s.text("address")?, env))
    {
        let name = if id == "trojan" {
            "trojan without TLS"
        } else {
            "vless without TLS or other encryption"
        };
        return Err(invalid(format!(
            "{name} is prohibited unless the server address is a private IP or domain"
        )));
    }
    Ok(config)
}

fn local(s: Settings, is_http: bool) -> Result<TypedMessage> {
    let mut accounts = HashMap::new();
    for user in s.list(if s.field("accounts").is_some() {
        "accounts"
    } else {
        "users"
    })? {
        accounts.insert(user.read("user")?, user.read("pass")?);
    }
    let user_level = s.read("userLevel")?;
    if is_http {
        return Ok(TypedMessage::pack(&http::ServerConfig {
            accounts,
            user_level,
            allow_transparent: s.read("allowTransparent")?,
        }));
    }
    let ip = resolve_address(s.text("ip")?, s.env);
    Ok(TypedMessage::pack(&socks::ServerConfig {
        accounts,
        user_level,
        udp_enabled: s.read("udp")?,
        address: parse_ip(&ip).map(|_| address(&ip)),
        auth_type: if s.text("auth")? == "password" {
            socks::AuthType::Password
        } else {
            socks::AuthType::NoAuth
        }
        .into(),
    }))
}

fn upstream(s: Settings, is_http: bool) -> Result<TypedMessage> {
    let fields = ["address", "port", "user", "pass", "level", "email"];
    if let Some(key) = s.raw.as_object().and_then(|object| {
        object.keys().find(|key| {
            !(fields.iter().any(|field| key.eq_ignore_ascii_case(field))
                || is_http && key.eq_ignore_ascii_case("headers"))
        })
    }) {
        return Err(invalid(format!("unknown proxy outbound setting {key:?}")));
    }

    let username = s.text("user")?.to_owned();
    let password: String = s.read("pass")?;
    let level = s.read("level")?;
    let email = s.read("email")?;
    let user = if username.is_empty() {
        if !password.is_empty() {
            return Err(invalid("proxy outbound pass requires a user"));
        }
        None
    } else {
        let account = if is_http {
            TypedMessage::pack(&http::Account { username, password })
        } else {
            TypedMessage::pack(&socks::Account { username, password })
        };
        Some(User {
            level,
            email,
            account: Some(account),
        })
    };
    let server = Some(s.server(user)?);
    Ok(if is_http {
        let header = s
            .read::<BTreeMap<String, String>>("headers")?
            .into_iter()
            .map(|(key, value)| http::Header { key, value })
            .collect();
        TypedMessage::pack(&http::ClientConfig { server, header })
    } else {
        TypedMessage::pack(&socks::ClientConfig { server })
    })
}

fn tunnel(s: Settings, receiver: &mut ReceiverConfig) -> Result<TypedMessage> {
    let rewrite = s.rewrite()?;
    let allowed_networks = s
        .read::<Option<Strings>>("network")?
        .or(s.read("allowedNetwork")?)
        .map_or_else(|| vec![Network::Tcp.into()], |n| n.networks());
    let port_map = s.read::<HashMap<String, String>>("portMap")?;
    for target in port_map.values() {
        if split_host_port(target).is_none() {
            return Err(invalid(format!("invalid portMap: {target}")));
        }
    }
    receiver.receive_original_destination = s.read("followRedirect")?;
    Ok(TypedMessage::pack(&dokodemo::Config {
        allowed_networks,
        rewrite_address: rewrite.address,
        rewrite_port: rewrite.port,
        port_map,
        follow_redirect: receiver.receive_original_destination,
        user_level: s.read("userLevel")?,
    }))
}

fn loopback(s: Settings) -> Result<TypedMessage> {
    Ok(TypedMessage::pack(&loopback::Config {
        inbound_tag: s.read("inboundTag")?,
        sniffing: s.sniffing()?,
    }))
}

fn dns_out(s: Settings) -> Result<TypedMessage> {
    use dns::{DnsRuleConfig, RuleAction::*};
    let mut endpoint = s.rewrite()?;
    let mode = s.text("network")?;
    endpoint.network = network(if mode.is_empty() {
        s.text("rewriteNetwork")?
    } else {
        mode
    });
    let mut rule = Vec::new();
    if s.field("nonIPQuery").is_some() || s.field("blockTypes").is_some() {
        if s.field("rules").is_some() {
            return Err(invalid(
                "legacy nonIPQuery and blockTypes cannot be mixed with rules",
            ));
        }
        let (action, r_code) = match s.text("nonIPQuery")? {
            "reject" | "" => (Return, 5),
            "drop" => (Drop, 0),
            "skip" => (Direct, 0),
            other => return Err(invalid(format!("unknown nonIPQuery: {other}"))),
        };
        let blocked = s.read::<Vec<u16>>("blockTypes")?;
        if !blocked.is_empty() {
            rule.push(DnsRuleConfig {
                action: if r_code == 5 { Return } else { Drop }.into(),
                r_code,
                q_type: blocked.into_iter().map(i32::from).collect(),
                ..Default::default()
            });
        }
        rule.push(DnsRuleConfig {
            action: Hijack.into(),
            q_type: vec![1, 28],
            ..Default::default()
        });
        rule.push(DnsRuleConfig {
            action: action.into(),
            r_code,
            ..Default::default()
        });
    }
    for item in s.list("rules")? {
        let action = match item.text("action")?.to_ascii_lowercase().as_str() {
            "direct" => Direct,
            "drop" => Drop,
            "return" => Return,
            "hijack" => Hijack,
            other => return Err(invalid(format!("unknown action: {other}"))),
        };
        let mut q_type = vec![];
        if let Some(ports) = item.read::<Option<Ports>>("qType")? {
            for r in ports.0.range {
                if r.to > 65535 || (r.from..=r.to).size_hint().0 > 65536 - q_type.len() {
                    return Err(invalid("too many qType entries"));
                }
                q_type.extend((r.from..=r.to).map(|n| n as i32));
            }
        }
        rule.push(DnsRuleConfig {
            action: action.into(),
            q_type,
            domain: routing::domains(item.read("domain")?, s.platform)?,
            r_code: item.read::<u16>("rCode")?.into(),
        });
    }
    Ok(TypedMessage::pack(&dns::Config {
        rewrite_server: Some(endpoint),
        user_level: s.read("userLevel")?,
        rule,
    }))
}
