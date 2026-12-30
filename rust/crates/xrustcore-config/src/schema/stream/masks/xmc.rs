//! XMC's JSON password is expanded into a PKCS#1 private key and SPKI,
//! just like infra/conf. No key generation takes place on a network read.

use crypto_primes::{Flavor, is_prime};
use rsa::{BoxedUint, PrivateKey, pkcs1::EncodeRsaPrivateKey, pkcs8::EncodePublicKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use xrustcore_proto::xray::transport::internet::finalmask::xmc;
use xrustcore_util::Uuid;

use super::{Range, Result, TypedMessage, decode, extra::endpoint, invalid};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Settings {
    hostname: String,
    profiles: Vec<Profile>,
    password: String,
    paddings: Option<Vec<Turn>>,
    no_padding: bool,
    data_channel: String,
    padding_channel: String,
    protocol_version: u32,
    yggdrasil: Option<Yggdrasil>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    username: String,
    uuid: String,
    textures_value: String,
    textures_signature: String,
}

#[derive(Deserialize)]
struct Turn {
    length: String,
    direction: String,
    #[serde(default)]
    delay: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Yggdrasil {
    api: String,
    username: String,
    password: String,
    player: String,
    allow: Vec<Allow>,
}

#[derive(Deserialize)]
struct Allow {
    uuid: String,
    #[serde(default)]
    name: String,
}

fn uuid(text: &str) -> Result<Vec<u8>> {
    let text = text
        .strip_prefix("urn:uuid:")
        .or_else(|| text.strip_prefix('{')?.strip_suffix('}'))
        .unwrap_or(text);
    Ok(text.parse::<Uuid>().map_err(invalid)?.as_bytes().to_vec())
}

fn username(name: &str) -> bool {
    (3..=16).contains(&name.len()) && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

impl Yggdrasil {
    fn build(self) -> Result<xmc::Yggdrasil> {
        let bad = || invalid("invalid xmc yggdrasil API or account");
        let (scheme, address) = self.api.split_once("://").ok_or_else(bad)?;
        if !matches!(scheme, "http" | "https")
            || address.contains(['?', '#'])
            || self.username.is_empty() != self.password.is_empty()
            || (!self.player.is_empty() && !username(&self.player))
        {
            return Err(bad());
        }
        endpoint(address.split('/').next().unwrap_or_default(), 443)?;
        let mut allow = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for item in self.allow {
            let id = uuid(&item.uuid)?;
            if seen.insert(id.clone()) {
                allow.push(xmc::YggdrasilAllow {
                    uuid: id,
                    name: item.name,
                });
            }
        }
        Ok(xmc::Yggdrasil {
            api: self.api.strip_suffix('/').unwrap_or(&self.api).to_owned(),
            username: self.username,
            password: self.password,
            player: self.player,
            allow,
        })
    }
}

fn channel(value: String, default: &str) -> Result<String> {
    if value.is_empty() {
        return Ok(default.to_owned());
    }
    let valid = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b);
    if value.len() > 128
        || !value.split_once(':').is_some_and(|(ns, path)| {
            !matches!(ns, "" | ".." | "minecraft")
                && !path.is_empty()
                && ns.bytes().all(valid)
                && path.bytes().all(|b| valid(b) || b == b'/')
        })
    {
        return Err(invalid("invalid xmc custom payload channel"));
    }
    Ok(value)
}

fn padding(turns: Vec<Turn>, disabled: bool) -> Result<Vec<xmc::Padding>> {
    if turns.len() > 256 || disabled && !turns.is_empty() {
        return Err(invalid("invalid xmc padding schedule"));
    }
    let mut total = 0_i64;
    let mut delays = 0_i64;
    let mut result = Vec::new();
    for (i, turn) in turns.into_iter().enumerate() {
        let direction = match turn.direction.as_str() {
            "c2s" | "client-to-server" => 1,
            "s2c" | "server-to-client" if i > 0 => 2,
            _ => return Err(invalid("invalid xmc padding direction")),
        };
        let Range(lo, hi) = Range::parse(&turn.length)?;
        let Range(min, max) = Range::parse(&turn.delay)?;
        total += i64::from(hi);
        delays += i64::from(max);
        if lo < 1
            || (i == 0 && lo <= 2)
            || hi < lo
            || hi > 8 << 20
            || min < 0
            || max < min
            || total > 64 << 20
            || delays > 110_000
        {
            return Err(invalid("invalid xmc padding length or delay"));
        }
        result.push(xmc::Padding {
            length_min: lo.into(),
            length_max: hi.into(),
            direction,
            delay_min: min.into(),
            delay_max: max.into(),
        });
    }
    Ok(result)
}

// Two independent SHA-256 streams. Use the same candidate order and Euler
// private exponent as Go, including the order of the primes in PKCS#1.
fn legacy_key(password: &str) -> Result<PrivateKey> {
    fn prime(password: &str, suffix: &str, other: Option<&BoxedUint>) -> Result<BoxedUint> {
        let mut seed = [0; 64];
        for (counter, block) in seed.as_chunks_mut::<32>().0.iter_mut().enumerate() {
            let hash = Sha256::new()
                .chain_update(password)
                .chain_update(suffix)
                .chain_update(if counter == 0 { b"-0" } else { b"-1" })
                .finalize();
            block.copy_from_slice(&hash);
        }
        seed[0] |= 0xc0;
        seed[63] |= 1;
        let mut candidate = BoxedUint::from_be_slice_vartime(&seed);
        let mut rem = seed
            .iter()
            .fold(0_u32, |r, b| (r * 256 + u32::from(*b)) % 65537);
        let two = BoxedUint::from(2_u32);
        for _ in 0..16_384 {
            if rem != 1 && Some(&candidate) != other && is_prime(Flavor::Any, &candidate) {
                return Ok(candidate);
            }
            candidate.wrapping_add_assign(&two);
            rem = (rem + 2) % 65537;
        }
        Err(invalid("xmc key derivation limit"))
    }
    let p = prime(password, "-p-prime", None)?;
    let q = prime(password, "-q-prime", Some(&p))?;
    PrivateKey::from_primes(vec![p, q], BoxedUint::from(65537_u32)).map_err(invalid)
}

pub(in super::super) fn build(settings: &Value) -> Result<TypedMessage> {
    let c: Settings = decode(settings)?;
    if !matches!(c.protocol_version, 0 | 767..=777) {
        return Err(invalid("unsupported xmc protocolVersion"));
    }
    let no_padding = c.no_padding || c.paddings.as_ref().is_some_and(Vec::is_empty);
    let paddings = padding(c.paddings.unwrap_or_default(), no_padding)?;
    let data_channel = channel(c.data_channel, "xmc:data")?;
    let padding_channel = channel(c.padding_channel, "xmc:pad")?;
    if data_channel == padding_channel {
        return Err(invalid("xmc channels must differ"));
    }
    let yggdrasil = c.yggdrasil.map(Yggdrasil::build).transpose()?;
    let mut profiles = Vec::new();
    for p in c.profiles {
        if !username(&p.username) || p.textures_signature.is_empty() || p.textures_value.is_empty()
        {
            return Err(invalid("invalid xmc profile"));
        }
        profiles.push(xmc::Profile {
            username: p.username,
            uuid: uuid(&p.uuid)?,
            textures_value: p.textures_value,
            textures_signature: p.textures_signature,
        });
    }
    let (key, password) = if yggdrasil.is_some() {
        (
            PrivateKey::new(&mut getrandom::SysRng, 1024).map_err(invalid)?,
            String::new(),
        )
    } else {
        if profiles.is_empty() || !(1..=113).contains(&c.password.len()) {
            return Err(invalid(
                "xmc requires profiles and a password of 1..113 bytes",
            ));
        }
        (legacy_key(&c.password)?, c.password)
    };
    Ok(TypedMessage::pack(&xmc::Config {
        password,
        hostname: c.hostname,
        profiles,
        paddings,
        no_padding,
        data_channel,
        padding_channel,
        protocol_version: c.protocol_version,
        yggdrasil,
        rsa_public_key: key
            .as_public_key()
            .to_public_key_der()
            .map_err(invalid)?
            .as_bytes()
            .to_vec(),
        rsa_private_key: key.to_pkcs1_der().map_err(invalid)?.as_bytes().to_vec(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn go_legacy_key_der_and_channels() {
        let c: xmc::Config = build(&json!({"password":"interop-short","paddings":[],
            "profiles":[{"username":"Tester","uuid":"0123456789abcdef0123456789abcdef","texturesValue":"abc","texturesSignature":"xyz"}]}))
            .unwrap().unpack().unwrap();
        assert!(c.no_padding);
        assert_eq!(c.data_channel, "xmc:data");
        assert_eq!(c.padding_channel, "xmc:pad");
        // SHA-256 of conf.XMC.Build's PKCS#1 and SubjectPublicKeyInfo.
        use crate::schema::common::hex;
        assert_eq!(
            Sha256::digest(c.rsa_private_key).as_slice(),
            hex("c85ed2f84e557758fcf45c79570a1184c3449543a361eb23483b50e024aa547e").unwrap()
        );
        assert_eq!(
            Sha256::digest(c.rsa_public_key).as_slice(),
            hex("2d402dcf51315e434988221a442d62149904fe4c8b676b19516fc54ee038975c").unwrap()
        );
    }

    #[test]
    fn rejects_bad_profiles_channels_and_turns() {
        for id in [
            "minecraft:data",
            "No:pad",
            "a:",
            ":pad",
            "bad",
            "one:two:three",
        ] {
            assert!(channel(id.into(), "xmc:data").is_err());
        }
        for (dir, len, delay) in [
            ("s2c", "5", ""),
            ("c2s", "2", ""),
            ("c2s", "3", "110001"),
            ("c2s", "5-3", ""),
        ] {
            assert!(
                padding(
                    vec![Turn {
                        direction: dir.into(),
                        length: len.into(),
                        delay: delay.into()
                    }],
                    false
                )
                .is_err()
            );
        }
        assert!(build(&json!({"password":"p","profiles":[{"username":"x","uuid":"a","texturesValue":"v","texturesSignature":"s"}]})).is_err());
        assert!(build(&json!({"yggdrasil":{"api":"https://auth.test","player":"-1"}})).is_err());
    }
}
