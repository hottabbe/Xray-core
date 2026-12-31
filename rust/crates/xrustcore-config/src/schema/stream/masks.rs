//! Additional FinalMask settings are decoded only at Build time.
pub(super) mod custom;
pub(super) mod extra;
pub(super) mod tunnels;
pub(super) mod xmc;

use std::net::IpAddr;

use serde::Deserialize;
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::finalmask::{fragment, mkcp, noise, udphop};
use xrustcore_util::{PlatformEnv, base64};

use super::{
    Result, TypedMessage,
    common::{Ports, Range, decode, hex, with_default},
    invalid,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Fragment {
    packets: String,
    length: Range,
    delay: Range,
    lengths: Vec<Range>,
    delays: Vec<Range>,
    max_split: Range,
}

pub(super) fn fragment(settings: &Value) -> Result<TypedMessage> {
    fn limits(mut list: Vec<Range>, single: Range) -> (Vec<i64>, Vec<i64>) {
        if list.is_empty() {
            list.push(single);
        }
        list.into_iter()
            .map(|r| {
                let (lo, hi) = r.bounds();
                (i64::from(lo), i64::from(hi))
            })
            .unzip()
    }

    let c: Fragment = decode(settings)?;
    let Range(from, to) = Range::packets(&c.packets)?;
    let (lengths_min, lengths_max) = limits(c.lengths, c.length);
    if lengths_min.last() == Some(&0) {
        return Err(invalid("last lengths entry min can't be 0"));
    }
    let (delays_min, delays_max) = limits(c.delays, c.delay);
    let (min, max) = c.max_split.bounds();
    Ok(TypedMessage::pack(&fragment::Config {
        packets_from: from.into(),
        packets_to: to.into(),
        lengths_min,
        lengths_max,
        delays_min,
        delays_max,
        max_split_min: min.into(),
        max_split_max: max.into(),
    }))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Noise {
    reset: Range,
    noise: Vec<NoiseItem>,
    script: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NoiseItem {
    rand: Range,
    rand_range: Option<Range>,
    r#type: String,
    packet: Option<Value>,
    delay: Range,
}

impl NoiseItem {
    fn build(self) -> Result<noise::Item> {
        let (rand_min, rand_max) = self.rand.bounds();
        if self.packet.is_some() && rand_max > 0 {
            return Err(invalid("len(item.Packet) > 0 && item.Rand.To > 0"));
        }
        let (delay_min, delay_max) = self.delay.bounds();
        if self.r#type.eq_ignore_ascii_case("exp") {
            let Some(Value::String(expression)) = self.packet else {
                return Err(invalid("noise expression packet must be a string"));
            };
            return Ok(noise::Item {
                segments: noise_expression(&expression)?,
                delay_min: delay_min.into(),
                delay_max: delay_max.into(),
                ..Default::default()
            });
        }
        let (rand_range_min, rand_range_max) = random_bounds(self.rand_range)?;
        Ok(noise::Item {
            rand_min: rand_min.into(),
            rand_max: rand_max.into(),
            rand_range_min,
            rand_range_max,
            packet: packet_bytes(&self.r#type, self.packet)?,
            delay_min: delay_min.into(),
            delay_max: delay_max.into(),
            segments: Vec::new(),
        })
    }
}

fn random_bounds(range: Option<Range>) -> Result<(i32, i32)> {
    let (min, max) = range.unwrap_or(Range(0, 255)).bounds();
    if min < 0 || max > 255 {
        return Err(invalid("invalid randRange"));
    }
    Ok((min, max))
}

fn packet_bytes(kind: &str, packet: Option<Value>) -> Result<Vec<u8>> {
    match (kind.to_ascii_lowercase().as_str(), packet) {
        ("" | "array", None) => Ok(Vec::new()),
        ("" | "array" | "base64", Some(Value::String(s))) => {
            base64::STANDARD.decode(&s).map_err(invalid)
        }
        ("" | "array", Some(v)) => decode(&v),
        ("str", Some(Value::String(s))) => Ok(s.into_bytes()),
        ("hex", Some(Value::String(s))) => hex(&s),
        _ => Err(invalid("invalid finalmask packet or type")),
    }
}

fn noise_expression(mut expression: &str) -> Result<Vec<noise::Segment>> {
    use noise::segment::Kind;
    let mut segments = Vec::new();
    while !expression.trim().is_empty() {
        let Some((segment, remaining)) = expression
            .trim_start()
            .strip_prefix('<')
            .and_then(|s| s.split_once('>'))
        else {
            return Err(invalid("invalid noise expression segment"));
        };
        expression = remaining;
        let segment = segment.trim();
        let (name, arg) = segment
            .split_once(char::is_whitespace)
            .unwrap_or((segment, ""));
        let arg = arg.trim();
        let mut segment = noise::Segment::default();
        let kind = match name {
            "b" => {
                let bytes: String = arg.split_whitespace().collect();
                let bytes = bytes
                    .strip_prefix("0x")
                    .or_else(|| bytes.strip_prefix("0X"))
                    .unwrap_or(&bytes);
                if bytes.is_empty() {
                    return Err(invalid("empty bytes in noise expression"));
                }
                segment.bytes = hex(bytes)?;
                Kind::Bytes
            }
            "r" | "rc" | "rd" if !arg.is_empty() => {
                let Range(min, max) = Range::parse(arg)?;
                if min < 0 || max < min || max > 65535 {
                    return Err(invalid("invalid size in noise expression"));
                }
                segment.min_size = min.into();
                segment.max_size = max.into();
                match name {
                    "r" => Kind::Random,
                    "rc" => Kind::RandomAscii,
                    _ => Kind::RandomDigit,
                }
            }
            "t" if arg.is_empty() => Kind::Timestamp,
            "c" if arg.is_empty() => Kind::Counter,
            "n" if arg.is_empty() => Kind::Nonce,
            _ => {
                return Err(invalid(format!(
                    "invalid noise expression segment <{name}>"
                )));
            }
        };
        segment.kind = kind.into();
        segments.push(segment);
    }
    if segments.is_empty() {
        return Err(invalid("empty noise expression"));
    }
    Ok(segments)
}

pub(super) fn noise(settings: &Value, platform: &PlatformEnv) -> Result<TypedMessage> {
    let c: Noise = decode(settings)?;
    let (min, max) = c.reset.bounds();
    if !c.script.is_empty() {
        if !c.noise.is_empty() {
            return Err(invalid("\"script\" and \"noise\" can't be used together"));
        }
        xrustcore_lua::Program::compile(&c.script, platform)
            .map_err(|error| invalid(format!("failed to compile the noise script: {error}")))?;
        return Ok(TypedMessage::pack(&noise::Config {
            reset_min: min.into(),
            reset_max: max.into(),
            items: Vec::new(),
            script: c.script,
        }));
    }
    Ok(TypedMessage::pack(&noise::Config {
        reset_min: min.into(),
        reset_max: max.into(),
        items: c
            .noise
            .into_iter()
            .map(NoiseItem::build)
            .collect::<Result<_>>()?,
        script: String::new(),
    }))
}

pub(super) fn udp_hop(settings: &Value) -> Result<TypedMessage> {
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "camelCase")]
    struct Settings {
        mode: String,
        interval: Range,
        #[serde(rename = "remoteIPs")]
        remote_ips: Vec<String>,
        remote_ports: Option<Ports>,
    }
    let c: Settings = decode(settings)?;
    let mut config = udphop::Config::default();
    for mode in c.mode.split(',') {
        match mode.to_ascii_lowercase().as_str() {
            "intervallocal" => config.local = true,
            "intervalremote" => config.remote = true,
            "perconnremote" => config.remote_once = true,
            _ => return Err(invalid(format!("invalid udphop mode {mode}"))),
        }
    }
    let (min, max) = match c.interval {
        Range(0, 0) => (30, 30),
        range => range.bounds(),
    };
    if min < 5 {
        return Err(invalid("udphop interval must be at least 5"));
    }
    config.interval_min = min.into();
    config.interval_max = max.into();
    for prefix in c.remote_ips {
        let (address, bits) = prefix.split_once('/').unwrap_or((&prefix, ""));
        let address: IpAddr = address.parse().map_err(invalid)?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let bits = if prefix.contains('/') {
            bits.parse::<u8>().map_err(invalid)?
        } else {
            width
        };
        if bits > width {
            return Err(invalid("invalid udphop remote prefix"));
        }
        config.remote_i_ps.push(format!("{address}/{bits}"));
    }
    if let Some(ports) = c.remote_ports {
        for range in ports.0.range {
            if range.from == 0 || range.to > u32::from(u16::MAX) || range.from > range.to {
                return Err(invalid("invalid udphop remote ports"));
            }
            config.remote_ports.extend(range.from..=range.to);
        }
    }
    Ok(TypedMessage::pack(&config))
}

pub(super) fn mkcp_legacy(settings: &Value) -> Result<TypedMessage> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Legacy {
        header: String,
        value: String,
    }

    let Legacy { header, value } = decode(settings)?;
    let id = match header.to_ascii_lowercase().as_str() {
        "" if value.is_empty() => return Ok(TypedMessage::pack(&mkcp::original::Config {})),
        "" => {
            return Ok(TypedMessage::pack(&mkcp::aes128gcm::Config {
                password: value,
            }));
        }
        "dns" => 0,
        "dtls" => 1,
        "srtp" => 2,
        "utp" => 3,
        "wechat" => 4,
        "wireguard" => 5,
        _ => return Err(invalid(format!("invalid header {header}"))),
    };
    let domain = if id == 0 {
        with_default(&value, "www.baidu.com")
    } else {
        String::new()
    };
    Ok(TypedMessage::pack(&mkcp::header::Config { id, domain }))
}
