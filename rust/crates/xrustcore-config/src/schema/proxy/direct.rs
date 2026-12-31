use xrustcore_proto::xray::{
    app::proxyman::SenderConfig,
    common::{log::Severity, protocol::ServerEndpoint},
    proxy::freedom::{self, FirewallConfig, RuleAction},
    transport::internet::finalmask::proxyprotocol,
};
use xrustcore_util::base64;

use super::{Result, Settings, Strings, TypedMessage, address, invalid, removed, routing};
use crate::schema::common::{Range, hex, split_host_port, strategy};

pub(super) fn blackhole(s: Settings) -> Result<TypedMessage> {
    let rule = FirewallConfig {
        action: RuleAction::Block.into(),
        delay: Some(freedom::Range::default()),
        log_level: Some(Severity::Unknown.into()),
        reply: s.child("response")?.map(reply).transpose()?,
        ..Default::default()
    };
    Ok(TypedMessage::pack(&freedom::Config {
        firewall: vec![rule],
        ..Default::default()
    }))
}

fn reply(s: Settings) -> Result<freedom::Reply> {
    let r#type = match s.text("type")?.to_ascii_lowercase().as_str() {
        "" | "none" => "none",
        "http" => "http",
        "custom" => "custom",
        name => return Err(invalid(format!("unknown firewall reply: {name}"))),
    };
    let custom_response_data = if r#type == "custom" {
        base64::STANDARD
            .decode(s.text("customResponseData")?)
            .map_err(invalid)?
    } else {
        Vec::new()
    };
    Ok(freedom::Reply {
        r#type: r#type.into(),
        custom_response_data,
    })
}

fn firewall(s: Settings) -> Result<FirewallConfig> {
    let action = match s.text("action")?.to_ascii_lowercase().as_str() {
        "block" => RuleAction::Block,
        "allow" => RuleAction::Allow,
        name => return Err(invalid(format!("unknown action: {name}"))),
    };
    let mut rule = FirewallConfig {
        action: action.into(),
        networks: s.read::<Strings>("network")?.networks(),
        port_list: s.read::<Option<super::Ports>>("port")?.map(|p| p.0),
        ip: routing::ips(s.read("ip")?, s.platform)?,
        ..Default::default()
    };
    let delay = s.read::<Option<Range>>("blockDelay")?.or(s.read("delay")?);
    let level = s.text("logLevel")?.to_ascii_lowercase();
    let response = s.child("reply")?;
    if action == RuleAction::Allow {
        if delay.is_some() || !level.is_empty() || response.is_some() {
            return Err(invalid(
                "delay, logLevel and reply are only supported for firewall action block",
            ));
        }
        return Ok(rule);
    }
    rule.delay = delay.map(|r| {
        let (min, max) = r.bounds();
        freedom::Range {
            min: min as u64,
            max: max as u64,
        }
    });
    rule.reply = response.map(reply).transpose()?;
    rule.log_level = Some(
        match level.as_str() {
            "" | "info" => Severity::Info,
            "none" => Severity::Unknown,
            "error" => Severity::Error,
            "warning" => Severity::Warning,
            "debug" => Severity::Debug,
            _ => return Err(invalid(format!("unknown firewall.logLevel: {level}"))),
        }
        .into(),
    );
    Ok(rule)
}

fn fragment(s: Settings) -> Result<freedom::Fragment> {
    let packets = Range::packets(s.text("packets")?)?;
    let (a, b) = s
        .read::<Option<Range>>("length")?
        .ok_or_else(|| invalid("Length can't be empty"))?
        .bounds();
    if a == 0 {
        return Err(invalid("LengthMin can't be 0"));
    }
    let (c, d) = s
        .read::<Option<Range>>("interval")?
        .ok_or_else(|| invalid("Interval can't be empty"))?
        .bounds();
    let (e, f) = s.read::<Range>("maxSplit")?.bounds();
    Ok(freedom::Fragment {
        packets_from: packets.0 as u64,
        packets_to: packets.1 as u64,
        length_min: a as u64,
        length_max: b as u64,
        interval_min: c as u64,
        interval_max: d as u64,
        max_split_min: e as u64,
        max_split_max: f as u64,
    })
}

fn noise(s: Settings) -> Result<freedom::Noise> {
    let mut n = freedom::Noise::default();
    let text = s.text("packet")?.trim();
    match s.text("type")? {
        "rand" => {
            let Range(min, max) = Range::parse(text)?;
            if min == 0 {
                return Err(invalid("rand lengthMin or lengthMax cannot be 0"));
            }
            n.length_min = min as u64;
            n.length_max = max as u64;
        }
        "str" => n.packet = text.as_bytes().to_vec(),
        "hex" => n.packet = hex(text)?,
        "base64" => {
            n.packet = base64::URL_SAFE_NO_PAD
                .decode(&text.replace('+', "-").replace('/', "_").replace('=', ""))
                .map_err(invalid)?
        }
        _ => {
            return Err(invalid(
                "Invalid packet, only rand/str/hex/base64 are supported",
            ));
        }
    }
    let (min, max) = s.read::<Range>("delay")?.bounds();
    n.delay_min = min as u64;
    n.delay_max = max as u64;
    n.apply_to = match s.text("applyTo")?.to_ascii_lowercase().as_str() {
        "" | "ip" | "all" => "ip",
        "ipv4" => "ipv4",
        "ipv6" => "ipv6",
        _ => return Err(invalid("Invalid applyTo, only ip/ipv4/ipv6 are supported")),
    }
    .into();
    Ok(n)
}

pub(super) fn freedom(s: Settings, sender: &mut SenderConfig) -> Result<TypedMessage> {
    let target = s.text("targetStrategy")?;
    let domain_strategy = strategy(
        if target.is_empty() {
            s.text("domainStrategy")?
        } else {
            target
        },
        false,
    )?;
    let fragment = s.child("fragment")?.map(fragment).transpose()?;
    if s.field("noise").is_some() {
        return Err(removed("noise = { ... }", "noises = [ { ... } ]"));
    }
    let noises = s
        .list("noises")?
        .into_iter()
        .map(noise)
        .collect::<Result<_>>()?;
    let redirect = s.text("redirect")?;
    let destination_override = if redirect.is_empty() {
        None
    } else {
        let (host, port) =
            split_host_port(redirect).ok_or_else(|| invalid("invalid redirect address"))?;
        Some(freedom::DestinationOverride {
            server: Some(ServerEndpoint {
                address: (!host.is_empty()).then(|| address(host)),
                port: port.parse::<u16>().map_err(invalid)?.into(),
                user: None,
            }),
        })
    };
    let rules = if s.field("firewall").is_some() {
        "firewall"
    } else {
        "finalRules"
    };
    let firewall = s
        .list(rules)?
        .into_iter()
        .map(firewall)
        .collect::<Result<_>>()?;
    let version = s.read::<u32>("proxyProtocol")?;
    if matches!(version, 1 | 2) {
        let masks = &mut sender.stream_settings.get_or_insert_default().tcpmasks;
        let mask = TypedMessage::pack(&proxyprotocol::Config { version });
        if !masks.iter().any(|m| m.r#type == mask.r#type) {
            masks.push(mask);
        }
    }
    if sender
        .stream_settings
        .as_ref()
        .and_then(|v| v.socket_settings.as_ref())
        .is_some_and(|s| s.address_port_strategy != 0)
    {
        return Err(invalid(
            "freedom outbound does not support \"sockopt.addressPortStrategy\"",
        ));
    }
    let user_level = s.read("userLevel")?;
    let effective = if sender.target_strategy != 0 {
        eprintln!(
            r#"The "outbound.targetStrategy" setting is not supported directly by freedom and has been automatically migrated to "sockopt.domainStrategy" with no behavior change."#
        );
        std::mem::take(&mut sender.target_strategy)
    } else {
        if domain_strategy != 0 {
            eprintln!(
                r#"The "freedom.domainStrategy" setting is deprecated and will be removed. For compatibility, its value has been automatically migrated to "sockopt.domainStrategy". Please update your config before removal."#
            );
        }
        domain_strategy
    };
    if effective != 0 {
        sender
            .stream_settings
            .get_or_insert_default()
            .socket_settings
            .get_or_insert_default()
            .domain_strategy = effective;
    }
    Ok(TypedMessage::pack(&freedom::Config {
        domain_strategy,
        destination_override,
        user_level,
        fragment,
        noises,
        firewall,
    }))
}
