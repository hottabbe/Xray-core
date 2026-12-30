use std::{collections::HashMap, net::IpAddr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use xrustcore_proto::xray::{
    common::net::{IpOrDomain, Network, PortList, PortRange, ip_or_domain::Address},
    transport::internet::DomainStrategy,
};

pub(super) use super::decode::decode;
use super::{Result, invalid};

pub(super) fn with_default(text: &str, default: &str) -> String {
    if text.is_empty() { default } else { text }.to_owned()
}

pub(super) fn resolve_address(value: &str, env: &HashMap<String, String>) -> String {
    let Some(name) = value.strip_prefix("env:") else {
        return value.to_owned();
    };
    if name.contains('\0') {
        return String::new();
    }
    let get = |name: &str| env.get(name).cloned().or_else(|| std::env::var(name).ok());
    get(name)
        .or_else(|| get(&crate::normalize_env_name(name)))
        .unwrap_or_default()
}

// Address fields outside of proxy RawMessages are decoded before Config.Build
// applies its own env section. The process environment is visible at this point.
pub(super) fn input_address(value: &str) -> String {
    let text = resolve_address(value, &HashMap::new());
    match parse_ip(&text) {
        Some(IpAddr::V6(ip)) => format!("[{ip}]"),
        Some(ip) => ip.to_string(),
        None => text,
    }
}

pub(super) fn address_field<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(|s| input_address(&s)))
}

pub(super) fn parse_ip(text: &str) -> Option<IpAddr> {
    let s = text.trim();
    s.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s)
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

pub(super) fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

pub(super) fn address(text: &str) -> IpOrDomain {
    let addr = match parse_ip(text) {
        Some(ip) => Address::Ip(ip_bytes(ip)),
        None => Address::Domain(text.trim().to_owned()),
    };
    IpOrDomain {
        address: Some(addr),
    }
}

// net.SplitHostPort checks the brackets and separator; the service need not
// be numeric. Only protocols that require a number should parse the port.
pub(super) fn split_host_port(input: &str) -> Option<(&str, &str)> {
    let (host, port) = input.rsplit_once(':')?;
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        bracketed.strip_suffix(']')?
    } else {
        if host.contains(':') {
            return None;
        }
        host
    };
    if host.contains(['[', ']']) || port.contains(['[', ']']) {
        return None;
    }
    Some((host, port))
}

/// Infer the network and normalize shorthand destinations for fallbacks and REALITY.
pub(super) fn infer_destination(dest: &mut String) -> Result<Option<&'static str>> {
    if dest.starts_with(['/', '@']) {
        if cfg!(any(target_os = "linux", target_os = "android")) && dest.starts_with("@@") {
            // Linux abstract sockets may require a full sockaddr_un.sun_path.
            let mut padded = dest.as_bytes()[1..].to_vec();
            padded.resize(108, 0);
            *dest = String::from_utf8(padded).map_err(invalid)?;
        }
        return Ok(Some("unix"));
    }
    if dest.parse::<i64>().is_ok() {
        dest.insert_str(0, "localhost:");
    }
    Ok(split_host_port(dest).map(|_| "tcp"))
}

pub(super) fn network(value: &str) -> i32 {
    match value.to_ascii_lowercase().as_str() {
        "tcp" => Network::Tcp,
        "udp" => Network::Udp,
        "unix" => Network::Unix,
        _ => Network::Unknown,
    }
    .into()
}

pub(super) fn strategy(value: &str, target: bool) -> Result<i32> {
    use DomainStrategy::*;
    Ok(match value.to_ascii_lowercase().as_str() {
        "" | "asis" => AsIs,
        "useip" => UseIp,
        "useipv4" => UseIp4,
        "useipv6" => UseIp6,
        "useipv4v6" => UseIp46,
        "useipv6v4" => UseIp64,
        "forceip" => ForceIp,
        "forceipv4" => ForceIp4,
        "forceipv6" => ForceIp6,
        "forceipv4v6" => ForceIp46,
        "forceipv6v4" => ForceIp64,
        _ => {
            let prefix = if target { "target " } else { "" };
            return Err(invalid(format!(
                "unsupported {prefix}domain strategy: {value}"
            )));
        }
    }
    .into())
}

#[derive(Default, Serialize)]
#[serde(transparent)]
pub(super) struct Strings(pub Vec<String>);

impl<'de> Deserialize<'de> for Strings {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            List(Vec<String>),
            Single(String),
        }
        Ok(Self(match Input::deserialize(d)? {
            Input::List(items) => items,
            Input::Single(text) => text.split(',').map(str::to_owned).collect(),
        }))
    }
}

impl Strings {
    pub(super) fn networks(&self) -> Vec<i32> {
        self.0.iter().map(|s| network(s)).collect()
    }
}

pub(super) struct Ports(pub PortList);

impl<'de> Deserialize<'de> for Ports {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        // Go's numeric PortList branch reads a uint32 directly, unlike
        // individual ports and string ranges, which use net.Port.
        enum Input {
            Number(u32),
            List(String),
        }
        #[derive(Deserialize)]
        struct PortList(Input);
        let mut range = vec![];
        match PortList::deserialize(d)?.0 {
            Input::Number(0) => (),
            Input::Number(port) => range.push(PortRange {
                from: port,
                to: port,
            }),
            Input::List(list) => {
                for part in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let expanded;
                    let s = if let Some(name) = part.strip_prefix("env:") {
                        if name.contains('\0') {
                            return Err(D::Error::custom("invalid port variable"));
                        }
                        expanded = crate::env_flag_value(name).unwrap_or_default();
                        &expanded
                    } else if !part.contains('-') {
                        let port = serde_json::from_str::<u16>(part).map_err(D::Error::custom)?;
                        range.push(PortRange {
                            from: port.into(),
                            to: port.into(),
                        });
                        continue;
                    } else {
                        part
                    };
                    let (left, right) = s.split_once('-').unwrap_or((s, s));
                    let parse = |s: &str| {
                        s.parse::<u16>()
                            .map(u32::from)
                            .map_err(|_| D::Error::custom(format!("invalid port: {s}")))
                    };
                    range.push(PortRange {
                        from: parse(left)?,
                        to: parse(right)?,
                    });
                }
            }
        }
        Ok(Self(xrustcore_proto::xray::common::net::PortList { range }))
    }
}

impl Serialize for Ports {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if let [r] = self.0.range.as_slice()
            && r.from == r.to
        {
            return serializer.serialize_u32(r.from);
        }
        let text = self
            .0
            .range
            .iter()
            .map(|r| {
                if r.from == r.to {
                    r.from.to_string()
                } else {
                    format!("{}-{}", r.from, r.to)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        serializer.serialize_str(&text)
    }
}

/// Keep the original order for `-dump`, sort endpoints for protobuf.
#[derive(Clone, Copy, Default, PartialEq)]
pub(super) struct Range(pub i32, pub i32);

impl Range {
    pub(super) fn packets(text: &str) -> Result<Self> {
        match text.to_ascii_lowercase().as_str() {
            "tlshello" => Ok(Self(0, 1)),
            "" => Ok(Self::default()),
            text => {
                let range = Self::parse(text)?;
                if range.0 == 0 {
                    return Err(invalid("PacketsFrom can't be 0"));
                }
                Ok(range)
            }
        }
    }

    pub(super) fn parse(text: &str) -> Result<Self> {
        if text.is_empty() {
            return Ok(Self::default());
        }
        let split = text.char_indices().skip(1).find(|(_, ch)| *ch == '-');
        let (l, r) = if let Some((i, _)) = split {
            (&text[..i], &text[i + 1..])
        } else {
            (text, text)
        };
        Ok(Self(
            l.parse().map_err(invalid)?,
            r.parse().map_err(invalid)?,
        ))
    }
    pub(super) fn bounds(self) -> (i32, i32) {
        (self.0.min(self.1), self.0.max(self.1))
    }
}

impl<'de> Deserialize<'de> for Range {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            Number(i32),
            Text(String),
        }
        match Input::deserialize(d)? {
            Input::Number(n) => Ok(Self(n, n)),
            Input::Text(text) => Self::parse(&text).map_err(D::Error::custom),
        }
    }
}

impl Serialize for Range {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if self.0 == self.1 {
            s.serialize_i32(self.0)
        } else {
            s.serialize_str(&format!("{}-{}", self.0, self.1))
        }
    }
}

#[derive(Default)]
pub(super) struct Duration(pub i64);

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let input = String::deserialize(d)?;
        duration_ns(&input)
            .map(Self)
            .ok_or_else(|| D::Error::custom("invalid duration"))
    }
}

pub(super) fn duration_ns(text: &str) -> Option<i64> {
    let mut rest = text.strip_prefix(['+', '-']).unwrap_or(text);
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut ns = 0u64;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (num, suffix) = rest.split_at(end);
        let (units, scale) = [
            ("ns", 1),
            ("us", 1000),
            ("µs", 1000),
            ("μs", 1000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000),
        ]
        .into_iter()
        .find(|(u, _)| suffix.starts_with(u))?;
        let (whole, fraction) = num.split_once('.').unwrap_or((num, ""));
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        if !whole.is_empty() {
            ns = ns.checked_add(whole.parse::<u64>().ok()?.checked_mul(scale)?)?;
        }
        if !fraction.is_empty() {
            if !fraction.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let part = &fraction[..fraction.len().min(18)];
            let extra =
                (part.parse::<u128>().ok()? * u128::from(scale)) / 10u128.pow(part.len() as u32);
            ns = ns.checked_add(extra as u64)?;
        }
        rest = &suffix[units.len()..];
    }
    let signed = if text.starts_with('-') {
        -i128::from(ns)
    } else {
        i128::from(ns)
    };
    signed.try_into().ok()
}

impl Serialize for Duration {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let ns = self.0.unsigned_abs();
        let mut out = if self.0 < 0 {
            "-".to_owned()
        } else {
            String::new()
        };
        let (value, digits, unit) = match ns {
            0 => (0, 0, "s"),
            1..1000 => (ns, 0, "ns"),
            1000..1_000_000 => (ns, 3, "µs"),
            1_000_000..1_000_000_000 => (ns, 6, "ms"),
            _ => {
                let min = ns / 60_000_000_000;
                if min >= 60 {
                    out.push_str(&format!("{}h", min / 60));
                }
                if min > 0 {
                    out.push_str(&format!("{}m", min % 60));
                }
                (ns % 60_000_000_000, 9, "s")
            }
        };
        let base = 10u64.pow(digits);
        out.push_str(&(value / base).to_string());
        if !value.is_multiple_of(base) {
            let tail = format!(".{:0width$}", value % base, width = digits as usize);
            out.push_str(tail.trim_end_matches('0'));
        }
        out.push_str(unit);
        s.serialize_str(&out)
    }
}

pub(super) fn hex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid hex string"));
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|part| {
            let text = str::from_utf8(part).map_err(invalid)?;
            u8::from_str_radix(text, 16).map_err(invalid)
        })
        .collect()
}
