use xrustcore_proto::xray::{
    common::protocol::{SecurityConfig, SecurityType, User},
    proxy::{trojan, vless, vmess},
};
use xrustcore_util::{Uuid, base64};

use super::{ConfigError, Result, Settings, TypedMessage, Value, invalid};
use crate::schema::common::{infer_destination, with_default};

const VISION: &str = "xtls-rprx-vision";

fn uuid(s: Settings) -> Result<String> {
    let id = s.text("id")?;
    Uuid::parse_xray(id)
        .map(|id| id.to_string())
        .map_err(|_| ConfigError::Schema(format!("common/uuid: invalid UUID: {id}")))
}

fn multiplex(s: Settings) -> Result<Option<vless::Multiplex>> {
    let Some(m) = s.child("multiplex")? else {
        return Ok(None);
    };
    let mut config = vless::Multiplex {
        max_inner_conns: m.read::<i16>("maxInnerConns")?.into(),
        xudp_max_inner_conns: m.read::<i16>("xudpMaxInnerConns")?.into(),
        xudp_proxy_udp443: with_default(m.text("xudpProxyUDP443")?, "reject"),
        max_reuse_times: m.read("maxReuseTimes")?,
        xudp_max_reuse_times: m.read("xudpMaxReuseTimes")?,
        hray_no_udp_mux: m.read("hrayNoUdpMux")?,
    };
    let error = |message: &str| ConfigError::Schema(format!("proxy/vless: {message}"));
    if config.max_inner_conns < 0
        || config.xudp_max_inner_conns < 0
        || config.max_reuse_times < 0
        || config.xudp_max_reuse_times < 0
    {
        return Err(error(
            r#"multiplex "maxInnerConns", "xudpMaxInnerConns", "maxReuseTimes" and "xudpMaxReuseTimes" must be non-negative"#,
        ));
    }
    if !matches!(
        config.xudp_proxy_udp443.as_str(),
        "reject" | "allow" | "skip"
    ) {
        return Err(error(&format!(
            "unknown \"xudpProxyUDP443\": {}",
            config.xudp_proxy_udp443
        )));
    }
    if config.hray_no_udp_mux && config.xudp_max_inner_conns != 0 {
        return Err(error(
            r#""hrayNoUdpMux" cannot be combined with a nonzero "xudpMaxInnerConns""#,
        ));
    }
    if !config.hray_no_udp_mux && config.max_inner_conns == 0 && config.xudp_max_inner_conns == 0 {
        return Ok(None);
    }
    if config.max_reuse_times == 0 {
        config.max_reuse_times = 1024;
    }
    if config.xudp_max_reuse_times == 0 {
        config.xudp_max_reuse_times = 1024;
    }
    Ok(Some(config))
}

#[derive(Default)]
struct Encryption {
    key: String,
    padding: String,
    xor_mode: u32,
    seconds: u32,
    from: i64,
    to: i64,
}

fn encryption(s: Settings, outbound: bool) -> Result<Encryption> {
    let (key, scope) = if outbound {
        ("encryption", "users")
    } else {
        ("decryption", "settings")
    };
    let raw = s.text(key)?;
    let mut enc = Encryption::default();
    if raw == "none" {
        enc.key = raw.into();
        return Ok(enc);
    }
    if raw.is_empty() {
        return Err(invalid(format!(
            "VLESS {scope}: please add/set \"{key}\":\"none\""
        )));
    }
    let parts: Vec<_> = raw.split('.').collect();
    let ["mlkem768x25519plus", mode, time, _, ..] = parts.as_slice() else {
        return Err(invalid(format!(
            "VLESS {scope}: unsupported \"{key}\": {raw}"
        )));
    };
    let rest = &parts[3..];
    enc.xor_mode = match *mode {
        "native" => 0,
        "xorpub" => 1,
        "random" => 2,
        _ => {
            return Err(invalid(format!(
                "VLESS {scope}: unsupported \"{key}\" mode: {mode}"
            )));
        }
    };
    if outbound {
        enc.seconds = match *time {
            "1rtt" => 0,
            "0rtt" => 1,
            _ => {
                return Err(invalid(format!(
                    "VLESS {scope}: unsupported \"{key}\" rtt: {time}"
                )));
            }
        };
    } else {
        let time = time.strip_suffix('s').unwrap_or(time);
        let (from, to) = time.split_once('-').unwrap_or((time, "0"));
        enc.from = from.parse().map_err(invalid)?;
        enc.to = to.parse().map_err(invalid)?;
    }
    let at = rest
        .iter()
        .position(|v| v.len() >= 20)
        .ok_or_else(|| invalid(format!("VLESS {scope}: missing \"{key}\" key segment")))?;
    let (padding, keys) = rest.split_at(at);
    let alt_len = if outbound { 1184 } else { 64 };
    for data in keys {
        if !base64::URL_SAFE_NO_PAD
            .decode(data)
            .is_ok_and(|v| v.len() == 32 || v.len() == alt_len)
        {
            return Err(invalid(format!(
                "VLESS {scope}: invalid \"{key}\" key segment"
            )));
        }
    }
    enc.key = keys.join(".");
    enc.padding = padding.join(".");
    Ok(enc)
}

fn reverse(s: Settings, inbound: bool) -> Result<Option<vless::Reverse>> {
    let Some(r) = s.child("reverse")? else {
        return Ok(None);
    };
    let tag = r.text("tag")?;
    if tag.is_empty() {
        return Err(invalid(if inbound {
            "VLESS users: \"tag\" can't be empty for \"reverse\""
        } else {
            "VLESS reverse: \"tag\" can't be empty"
        }));
    }
    if inbound && r.field("sniffing").is_some() {
        return Err(invalid(
            "VLESS users: inbound's \"reverse\" can't have \"sniffing\"",
        ));
    }
    r.reject_unknown("VLESS reverse", &["tag", "sniffing"])?;
    if let Some(sniffing) = r.child("sniffing")? {
        sniffing.reject_unknown(
            "VLESS reverse sniffing",
            &[
                "enabled",
                "destOverride",
                "domainsExcluded",
                "ipsExcluded",
                "metadataOnly",
                "routeOnly",
            ],
        )?;
    }
    Ok(Some(vless::Reverse {
        tag: tag.into(),
        sniffing: r.sniffing()?,
    }))
}

pub(super) fn vless_out(s: Settings) -> Result<(vless::outbound::Config, vless::Account)> {
    let multiplex = multiplex(s)?;
    let id = uuid(s)?;
    let flow = s.text("flow")?;
    if !matches!(flow, "" | VISION | "xtls-rprx-vision-udp443") {
        return Err(invalid(format!(
            "VLESS users: \"flow\" doesn't support \"{flow}\" in this version"
        )));
    }
    let reverse = reverse(s, false)?;
    if reverse.is_some() && s.field("fallbacks").is_some() {
        return Err(invalid("VLESS reverse outbound does not support fallbacks"));
    }
    let enc = encryption(s, true)?;
    let account = vless::Account {
        id,
        flow: flow.into(),
        encryption: enc.key,
        seconds: enc.seconds,
        xor_mode: enc.xor_mode,
        padding: enc.padding,
        reverse,
        testpre: s.read("testpre")?,
        testseed: s.read("testseed")?,
    };
    let user = s.user(TypedMessage::pack(&account))?;
    let config = vless::outbound::Config {
        vnext: Some(s.server(Some(user))?),
        multiplex,
    };
    Ok((config, account))
}

pub(super) fn apply_xdrive(
    account: &vless::Account,
    multiplex: &mut Option<vless::Multiplex>,
) -> Result<()> {
    if !account.flow.is_empty() {
        return Err(invalid(
            "the xdrive transport doesn't support VLESS \"flow\"",
        ));
    }
    if account.encryption == "none" {
        return Err(invalid(
            "the xdrive transport needs VLESS \"encryption\", run \"xray vlessenc\" to get one",
        ));
    }
    if account.reverse.is_none() {
        let mux = multiplex.get_or_insert_with(|| vless::Multiplex {
            max_inner_conns: 128,
            ..Default::default()
        });
        if mux.xudp_proxy_udp443 == "skip" {
            return Err(invalid(
                "the xdrive transport does not support \"xudpProxyUDP443\":\"skip\"",
            ));
        }
    }
    if account.testpre != 0 {
        return Err(invalid(
            "the xdrive transport doesn't support VLESS \"testpre\"",
        ));
    }
    Ok(())
}

pub(super) fn vless_in(s: Settings, xdrive: bool) -> Result<TypedMessage> {
    let flow = s.text("flow")?;
    if !matches!(flow, "" | VISION) {
        return Err(invalid(format!(
            "VLESS \"settings.flow\" doesn't support \"{flow}\" in this version"
        )));
    }
    let default_testseed: Vec<u32> = s.read("testseed")?;
    let mut users = vec![];
    for u in s.users()? {
        let flow = with_default(u.text("flow")?, flow);
        if !matches!(flow.as_str(), "" | VISION) {
            return Err(invalid(format!(
                "VLESS users: \"flow\" doesn't support \"{flow}\" in this version"
            )));
        }
        if xdrive && !flow.is_empty() {
            return Err(invalid(
                "the xdrive transport doesn't support VLESS \"flow\"",
            ));
        }
        if !u.text("encryption")?.is_empty() {
            return Err(invalid(
                "VLESS users: \"encryption\" should not be in inbound settings",
            ));
        }
        let mut testseed: Vec<u32> = u.read("testseed")?;
        if testseed.len() < 4 {
            testseed = default_testseed.clone();
        }
        users.push(u.user(TypedMessage::pack(&vless::Account {
            id: uuid(u)?,
            flow,
            testseed,
            reverse: reverse(u, true)?,
            testpre: u.read("testpre")?,
            ..Default::default()
        }))?);
    }
    let enc = encryption(s, false)?;
    if xdrive && enc.key == "none" {
        return Err(invalid(
            "the xdrive transport needs VLESS \"decryption\", run \"xray vlessenc\" to get one",
        ));
    }
    if enc.key != "none" && s.field("fallbacks").is_some() {
        return Err(invalid(
            "VLESS settings: \"fallbacks\" can not be used together with \"decryption\"",
        ));
    }
    Ok(TypedMessage::pack(&vless::inbound::Config {
        users,
        decryption: enc.key,
        padding: enc.padding,
        xor_mode: enc.xor_mode,
        seconds_from: enc.from,
        seconds_to: enc.to,
        fallbacks: fallbacks(s, "VLESS")?,
    }))
}

fn vmess_user(s: Settings) -> Result<User> {
    let security = match s.text("security")?.to_ascii_lowercase().as_str() {
        "aes-128-gcm" => SecurityType::Aes128Gcm,
        "chacha20-poly1305" => SecurityType::Chacha20Poly1305,
        _ => SecurityType::Auto,
    };
    s.user(TypedMessage::pack(&vmess::Account {
        id: uuid(s)?,
        security_settings: Some(SecurityConfig {
            r#type: security.into(),
        }),
        tests_enabled: s.read("experiments")?,
    }))
}

pub(super) fn vmess_in(s: Settings) -> Result<TypedMessage> {
    let default = if let Some(d) = s.child("default")? {
        Some(vmess::inbound::DefaultConfig {
            level: d.read::<u8>("level")?.into(),
        })
    } else {
        None
    };
    Ok(TypedMessage::pack(&vmess::inbound::Config {
        user: s
            .users()?
            .into_iter()
            .map(vmess_user)
            .collect::<Result<_>>()?,
        default,
    }))
}

pub(super) fn vmess_out(s: Settings) -> Result<TypedMessage> {
    Ok(TypedMessage::pack(&vmess::outbound::Config {
        multiplex: multiplex(s)?,
        receiver: Some(s.server(Some(vmess_user(s)?))?),
    }))
}

fn trojan_user(s: Settings) -> Result<User> {
    s.read::<u8>("level")?;
    s.user(TypedMessage::pack(&trojan::Account {
        password: s.read("password")?,
    }))
}

pub(super) fn trojan_out(s: Settings) -> Result<TypedMessage> {
    if !s.text("flow")?.is_empty() {
        return Err(invalid("unsupported Trojan outbound flow"));
    }
    if s.read::<u16>("port")? == 0 {
        return Err(invalid("Invalid Trojan port."));
    }
    if s.text("password")?.is_empty() {
        return Err(invalid("Trojan password is not specified."));
    }
    Ok(TypedMessage::pack(&trojan::ClientConfig {
        server: Some(s.server(Some(trojan_user(s)?))?),
    }))
}

pub(super) fn trojan_in(s: Settings) -> Result<TypedMessage> {
    let users = s
        .users()?
        .into_iter()
        .map(trojan_user)
        .collect::<Result<_>>()?;
    let fallbacks = fallbacks(s, "Trojan")?
        .into_iter()
        .map(|f| trojan::Fallback {
            name: f.name,
            alpn: f.alpn,
            path: f.path,
            r#type: f.r#type,
            dest: f.dest,
            xver: f.xver,
        })
        .collect();
    Ok(TypedMessage::pack(&trojan::ServerConfig {
        users,
        fallbacks,
    }))
}

fn fallbacks(s: Settings, protocol: &str) -> Result<Vec<vless::inbound::Fallback>> {
    let mut out = vec![];
    for f in s.list("fallbacks")? {
        let mut dest = match f.field("dest") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(_)) => f.read::<u16>("dest")?.to_string(),
            _ => String::new(),
        };
        let path = f.text("path")?;
        let xver = f.read::<u64>("xver")?;
        if !path.is_empty() && !path.starts_with('/') {
            return Err(invalid(format!(
                "{protocol} fallbacks: \"path\" must be empty or start with \"/\""
            )));
        }
        let r#type = match f.text("type")? {
            "" if dest == "serve-ws-none" => "serve",
            "" => infer_destination(&mut dest)?.ok_or_else(|| {
                invalid(format!(
                    "{protocol} fallbacks: please fill in a valid value for every \"dest\""
                ))
            })?,
            other => other,
        };
        if xver > 2 {
            return Err(invalid(format!(
                "{protocol} fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2"
            )));
        }
        out.push(vless::inbound::Fallback {
            name: f.read("name")?,
            alpn: f.read("alpn")?,
            path: path.into(),
            dest,
            r#type: r#type.into(),
            xver,
        });
    }
    Ok(out)
}
