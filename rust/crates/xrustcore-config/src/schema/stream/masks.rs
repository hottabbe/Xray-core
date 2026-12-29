//! Additional FinalMask settings are decoded only at Build time.
use serde::Deserialize;
use serde_json::Value;
use xrustcore_proto::xray::transport::internet::finalmask::{fragment, mkcp, noise};
use xrustcore_util::base64;

use super::{
    Result, TypedMessage,
    common::{Range, decode, hex, with_default},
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
        let (rand_range_min, rand_range_max) = self.rand_range.unwrap_or(Range(0, 255)).bounds();
        if rand_range_min < 0 || rand_range_max > 255 {
            return Err(invalid("invalid randRange"));
        }
        let packet = match (self.r#type.to_ascii_lowercase().as_str(), self.packet) {
            ("" | "array", None) => Vec::new(),
            ("" | "array" | "base64", Some(Value::String(s))) => {
                base64::STANDARD.decode(&s).map_err(invalid)?
            }
            ("" | "array", Some(v)) => decode::<Vec<u8>>(&v)?,
            ("str", Some(Value::String(s))) => s.into_bytes(),
            ("hex", Some(Value::String(s))) => hex(&s)?,
            ("exp", _) => return Err(invalid("unsupported finalmask noise expression")),
            _ => return Err(invalid("invalid noise packet or type")),
        };
        let (delay_min, delay_max) = self.delay.bounds();
        Ok(noise::Item {
            rand_min: rand_min.into(),
            rand_max: rand_max.into(),
            rand_range_min,
            rand_range_max,
            packet,
            delay_min: delay_min.into(),
            delay_max: delay_max.into(),
            segments: Vec::new(),
        })
    }
}

pub(super) fn noise(settings: &Value) -> Result<TypedMessage> {
    let c: Noise = decode(settings)?;
    if !c.script.is_empty() {
        return Err(invalid("unsupported finalmask noise script"));
    }
    let (min, max) = c.reset.bounds();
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
