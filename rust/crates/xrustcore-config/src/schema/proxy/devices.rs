use std::{
    collections::HashSet,
    net::{IpAddr, Ipv6Addr},
};

use xrustcore_proto::xray::proxy::{hysteria, masque, tun, wireguard};
use xrustcore_util::{Uuid, base64, fill_random};

use super::{Result, Settings, TypedMessage, invalid, routing};
use crate::schema::common::with_default;

pub(super) fn hysteria(s: Settings, client: bool) -> Result<TypedMessage> {
    if s.read::<i32>("version")? != 2 {
        return Err(invalid("version != 2"));
    }
    if client {
        return Ok(TypedMessage::pack(&hysteria::ClientConfig {
            server: Some(s.server(None)?),
        }));
    }
    let mut users = Vec::new();
    for user in s.users()? {
        users.push(user.user(TypedMessage::pack(&hysteria::account::Account {
            auth: user.read("auth")?,
        }))?);
    }
    Ok(TypedMessage::pack(&hysteria::ServerConfig { users }))
}

fn remote_dns(s: Settings, protocol: &str) -> Result<Vec<String>> {
    let dns: Vec<String> = s.read("remoteDNS")?;
    for addr in &dns {
        let scoped = addr
            .split_once('%')
            .is_some_and(|(ip, zone)| !zone.is_empty() && ip.parse::<Ipv6Addr>().is_ok());
        if !scoped && addr.parse::<IpAddr>().is_err() {
            let reason = match addr.find(['.', ':', '%']).map(|i| addr.as_bytes()[i]) {
                Some(b'.') => {
                    let rest = addr.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
                    if rest.is_empty() {
                        "invalid IPv4 address".into()
                    } else {
                        format!("unexpected character (at {rest:?})")
                    }
                }
                Some(b':') if addr.ends_with('%') => "zone must be a non-empty string".into(),
                Some(b':') => "invalid IPv6 address".into(),
                Some(b'%') => "missing IPv6 address".into(),
                _ => "unable to parse IP".into(),
            };
            return Err(invalid(format!(
                "{protocol}: invalid \"remoteDNS\" {addr} > ParseAddr({addr:?}): {reason}"
            )));
        }
    }
    Ok(dns)
}

pub(super) fn masque(s: Settings, client: bool) -> Result<TypedMessage> {
    if client {
        let server = s.server(None)?;
        if server.port == 0 {
            return Err(invalid("MASQUE: \"port\" is not set"));
        }
        return Ok(TypedMessage::pack(&masque::ClientConfig {
            server: Some(server),
            remote_dns: remote_dns(s, "MASQUE")?,
        }));
    }
    let mut emails = HashSet::new();
    let mut users = Vec::new();
    for user in s.users()? {
        let email = user.text("email")?;
        if email.is_empty() {
            return Err(invalid("MASQUE: \"email\" is empty"));
        }
        if email.contains(':') {
            return Err(invalid(format!("MASQUE: invalid \"email\" {email}")));
        }
        let pass = user.text("pass")?;
        if pass.is_empty() {
            return Err(invalid(format!("MASQUE: \"pass\" of {email} is empty")));
        }
        if !emails.insert(email.to_lowercase()) {
            return Err(invalid(format!("MASQUE: duplicate \"email\" {email}")));
        }
        users.push(user.user(TypedMessage::pack(&masque::Account {
            password: pass.into(),
        }))?);
    }
    let address: Vec<String> = s.read("address")?;
    if address.is_empty() {
        return Err(invalid("MASQUE: \"address\" is not set"));
    }
    let mut families = HashSet::new();
    for item in &address {
        if !item.contains('/') || !families.insert(routing::cidr(item)?.ip.len()) {
            return Err(invalid(
                "MASQUE: \"address\" takes at most one IPv4 and one IPv6 prefix",
            ));
        }
    }
    let mtu = s.read::<u32>("mtu")?;
    if !matches!(mtu, 0 | 1280..=65535) {
        return Err(invalid("MASQUE: \"mtu\" must be between 1280 and 65535"));
    }
    Ok(TypedMessage::pack(&masque::ServerConfig {
        users,
        address,
        mtu,
    }))
}

fn wg_key(text: &str) -> Result<String> {
    if text.is_empty() {
        return Ok(String::new());
    }
    if text.len() == 64 && text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Ok(text.into());
    }
    let encoding = if text.contains(['+', '/']) {
        &base64::STANDARD_NO_PAD
    } else {
        &base64::URL_SAFE_NO_PAD
    };
    let bytes = encoding
        .decode(text.strip_suffix('=').unwrap_or(text))
        .map_err(|_| invalid("failed to deserialize key"))?;
    if bytes.len() != 32 {
        return Err(invalid("invalid WireGuard key length"));
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub(super) fn wireguard(s: Settings, is_client: bool) -> Result<TypedMessage> {
    let secret_key = wg_key(s.text("secretKey")?)?;
    if secret_key.is_empty() {
        // infra/conf/wireguard.go uses errors.New (concatenation, not Errorf).
        return Err(invalid(
            "invalid WireGuard secret key: %winfra/conf: key must not be empty",
        ));
    }
    let endpoint = s
        .read::<Option<Vec<String>>>("address")?
        .unwrap_or_else(|| {
            vec![
                "10.0.0.1".into(),
                "fd59:7153:2388:b5fd:0000:0000:0000:0001".into(),
            ]
        });
    let mut peers = Vec::new();
    let mut users = Vec::new();
    let peer_list = if !is_client && s.field("users").is_some() {
        if s.field("peers").is_some() {
            return Err(invalid(
                "WireGuard inbound cannot specify both peers and users",
            ));
        }
        s.list("users")?
    } else {
        if is_client && s.field("users").is_some() {
            return Err(invalid("WireGuard outbound requires peers, not users"));
        }
        s.list("peers")?
    };
    for peer in peer_list {
        let cfg = wireguard::PeerConfig {
            public_key: wg_key(peer.text("publicKey")?)?,
            pre_shared_key: wg_key(peer.text("preSharedKey")?)?,
            endpoint: peer.read("endpoint")?,
            keep_alive: match peer.read::<u32>("keepAlive")? {
                0 => String::new(),
                n => n.to_string(),
            },
            allowed_ips: peer
                .read::<Option<Vec<String>>>("allowedIPs")?
                .unwrap_or_else(|| vec!["0.0.0.0/0".into(), "::0/0".into()]),
        };
        if is_client {
            peers.push(cfg);
        } else {
            users.push(peer.user(TypedMessage::pack(&cfg))?);
        }
    }
    let reserved: Vec<u8> = if let Some(value) = s.field("reserved").and_then(|v| v.as_str()) {
        base64::STANDARD.decode(value).map_err(invalid)?
    } else {
        s.read("reserved")?
    };
    if !matches!(reserved.len(), 0 | 3) {
        return Err(invalid("\"reserved\" should be empty or 3 bytes"));
    }
    let config = wireguard::DeviceConfig {
        secret_key,
        endpoint,
        peers,
        users,
        reserved,
        is_client,
        mtu: match s.read("mtu")? {
            0 => 1420,
            mtu => mtu,
        },
        no_kernel_tun: s.read("noKernelTun")?,
        dns: remote_dns(s, "WireGuard")?,
    };
    xrustcore_wireguard::DeviceConfig::try_from(config.clone())
        .and_then(xrustcore_wireguard::WireGuardDevice::new)
        .map_err(invalid)?;
    Ok(TypedMessage::pack(&config))
}

fn tun_prefix(value: &str, field: &str, local: bool) -> Result<IpAddr> {
    let bad = || {
        invalid(format!(
            "TUN: invalid {field} {value:?}: expected IPv4 or IPv6 CIDR"
        ))
    };
    let (host, bits) = value.split_once('/').ok_or_else(bad)?;
    if host.is_empty() || bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let ip: IpAddr = host.parse().map_err(|_| bad())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits: u32 = bits.parse().map_err(|_| bad())?;
    if bits > max {
        return Err(invalid(format!(
            "TUN: invalid {field} CIDR {value:?}: prefix length {bits} exceeds {max}"
        )));
    }
    if local && (bits == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()) {
        return Err(invalid(format!(
            "TUN: invalid {field} address {value:?}: expected a unicast interface address"
        )));
    }
    Ok(ip)
}

fn tun_interface_name(value: &str, field: &str) -> Result<()> {
    if value.contains('\0') || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid(format!(
            "TUN: invalid {field} {value:?}: control or whitespace characters are not allowed"
        )));
    }
    if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )) && value.len() > 15
    {
        return Err(invalid(format!(
            "TUN: invalid {field} {value:?}: name is longer than 15 bytes"
        )));
    }
    Ok(())
}

pub(super) fn tun(s: Settings) -> Result<TypedMessage> {
    let guid = s.text("guid")?.to_ascii_lowercase();
    if !guid.is_empty() && (guid.len() != 36 || guid.parse::<Uuid>().is_err()) {
        return Err(invalid("invalid TUN GUID"));
    }
    let mtu = match s.read::<u32>("mtu")? {
        0 => 1500,
        n if (68..=65535).contains(&n) => n,
        _ => return Err(invalid("TUN: mtu must be between 68 and 65535")),
    };
    let auto_system_routing_table: Vec<String> = s.read("autoSystemRoutingTable")?;
    for route in &auto_system_routing_table {
        tun_prefix(route, "autoSystemRoutingTable", false)?;
    }
    let auto_outbounds_interface = s
        .read::<Option<String>>("autoOutboundsInterface")?
        .unwrap_or_else(|| {
            if auto_system_routing_table.is_empty() {
                String::new()
            } else {
                "auto".into()
            }
        });
    if !auto_outbounds_interface.is_empty()
        && !auto_outbounds_interface.eq_ignore_ascii_case("auto")
    {
        tun_interface_name(&auto_outbounds_interface, "autoOutboundsInterface")?;
    }
    let gateway: Vec<String> = s.read("gateway")?;
    let mut gateway_ips = HashSet::new();
    for address in &gateway {
        let ip = tun_prefix(address, "gateway", true)?;
        if !gateway_ips.insert(ip) {
            return Err(invalid(format!(
                "TUN: duplicate gateway address {address:?}"
            )));
        }
    }
    let auto_system_dns_to_gateway: bool = s.read("autoSystemDnsToGateway")?;
    if cfg!(any(target_os = "linux", target_os = "freebsd"))
        && auto_system_dns_to_gateway
        && gateway.is_empty()
    {
        return Err(invalid("autoSystemDnsToGateway needs gateway to be set"));
    }
    let mut name = s.read::<String>("name")?;
    if name.is_empty() {
        name = tun_name()?;
    }
    tun_interface_name(&name, "name")?;
    let dns: Vec<String> = s.read("dns")?;
    for server in &dns {
        if server.parse::<IpAddr>().is_err() {
            return Err(invalid(format!(
                "TUN: invalid dns address {server:?}: expected an IP literal"
            )));
        }
    }
    let (auto_system_wfp_block_leak, blocks_dns) = expand_leaks(s.read("autoSystemWfpBlockLeak")?)?;
    if cfg!(windows) {
        if !auto_system_wfp_block_leak.is_empty() && auto_system_routing_table.is_empty() {
            return Err(invalid(
                "autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set",
            ));
        }
        if blocks_dns && dns.is_empty() {
            return Err(invalid("autoSystemWfpBlockLeak needs dns to be set"));
        }
    }
    Ok(TypedMessage::pack(&tun::Config {
        name,
        desc: with_default(s.text("desc")?, "Wintun"),
        mtu,
        guid,
        dns,
        user_level: s.read("userLevel")?,
        auto_system_routing_table,
        auto_outbounds_interface,
        auto_system_dns_to_gateway,
        gateway,
        auto_system_wfp_block_leak,
    }))
}

fn tun_name() -> Result<String> {
    let mut bytes = [0; 4];
    fill_random(&mut bytes).map_err(invalid)?;
    let start = u32::from_ne_bytes(bytes) % 1015;
    for offset in 0..1015 {
        let name = format!("utun{}", 10 + (start + offset) % 1015);
        if !cfg!(target_os = "linux")
            || !std::path::Path::new("/sys/class/net").join(&name).exists()
        {
            return Ok(name);
        }
    }
    Err(invalid(
        "no available TUN interface name in range utun10-utun1024",
    ))
}

fn expand_leaks(values: Vec<String>) -> Result<(Vec<String>, bool)> {
    let mut seen = HashSet::new();
    let mut expanded = vec![];
    let mut blocks_dns = false;
    for value in values {
        let input = value.to_ascii_lowercase();
        let bad = || invalid(format!("unknown autoSystemWfpBlockLeak value: {value}"));
        let (prefix, rule) = if let Some((cidr, rest)) = input.rsplit_once(':') {
            let bracketed = cidr.starts_with('[');
            let cidr = if bracketed {
                cidr.strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or_else(bad)?
            } else {
                cidr
            };
            let (host, bits) = cidr.split_once('/').ok_or_else(bad)?;
            let bits = bits.parse::<u32>().map_err(|_| bad())?;
            let prefix = match host.parse::<IpAddr>().map_err(|_| bad())? {
                IpAddr::V4(ip) if !bracketed && bits <= 32 => {
                    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or_default();
                    format!("{}/{bits}:", std::net::Ipv4Addr::from(ip.to_bits() & mask))
                }
                IpAddr::V6(ip) if bracketed && bits <= 128 && ip.to_ipv4_mapped().is_none() => {
                    let mask = u128::MAX.checked_shl(128 - bits).unwrap_or_default();
                    format!(
                        "[{}/{bits}]:",
                        std::net::Ipv6Addr::from(ip.to_bits() & mask)
                    )
                }
                _ => return Err(bad()),
            };
            (prefix, rest)
        } else {
            (String::new(), input.as_str())
        };
        let mut add = |item: &str| {
            let text = format!("{prefix}{item}");
            if seen.insert(text.clone()) {
                expanded.push(text);
            }
        };
        match rule {
            "dns" | "allexceptlan" => {
                if rule == "allexceptlan" {
                    add(rule);
                }
                for entry in ["53", "853", "windnsclient"] {
                    add(entry);
                }
                blocks_dns = true;
            }
            "tcp" | "udp" | "all" | "windnsclient" => {
                add(rule);
                blocks_dns = true;
            }
            "icmp" | "misconfigtun" => add(rule),
            _ => {
                let (protocol, ports) = rule
                    .split_once('/')
                    .map_or(("", rule), |(proto, p)| (proto, p));
                if !matches!(protocol, "tcp" | "udp") && rule.contains('/') {
                    return Err(bad());
                }
                let (lo, hi) = ports.split_once('-').unwrap_or((ports, ports));
                let lo = lo.parse::<u16>().map_err(|_| bad())?;
                let hi = hi.parse::<u16>().map_err(|_| bad())?;
                if lo == 0 || hi < lo {
                    return Err(bad());
                }
                blocks_dns |= (lo..=hi).contains(&53);
                let range = if lo == hi {
                    lo.to_string()
                } else {
                    format!("{lo}-{hi}")
                };
                if protocol.is_empty() {
                    add(&range);
                } else if (lo, hi) == (1, 65535) {
                    add(protocol);
                } else {
                    add(&format!("{protocol}/{range}"));
                }
            }
        }
    }
    Ok((expanded, blocks_dns))
}
