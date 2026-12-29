use std::time::Duration;

use base64::{Engine, alphabet, engine::general_purpose};
use xrustcore_proto::xray::proxy::vless;
use zeroize::Zeroizing;

use super::{EncryptionError::Config, Result, crypto::between};

/// Relay and record-header masking (`xorMode`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Mode {
    Native = 0,
    XorPub = 1,
    Random = 2,
}

impl TryFrom<u32> for Mode {
    type Error = super::EncryptionError;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            0 => Ok(Self::Native),
            1 => Ok(Self::XorPub),
            2 => Ok(Self::Random),
            _ => Err(Config("invalid xorMode")),
        }
    }
}

/// Outbound RTT preference or inbound ticket lifetime in seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Timing {
    OneRtt,
    ZeroRtt,
    Server { from: i64, to: i64 },
}

/// Validated dot string or split protobuf settings. `none` is represented
/// by `Ok(None)`; an empty *JSON* string is an error. No Debug for key material.
pub struct EncryptionConfig {
    pub(super) mode: Mode,
    pub(super) timing: Timing,
    pub(super) padding: Padding,
    pub(super) keys: Vec<Zeroizing<Vec<u8>>>,
}

impl EncryptionConfig {
    /// `mlkem768x25519plus.<mode>.<1rtt|0rtt>.[padding.]<public keys>`
    pub fn parse_client(raw: &str) -> Result<Option<Self>> {
        Self::parse(raw, true)
    }

    /// `mlkem768x25519plus.<mode>.<N|N-M>[s].[padding.]<private keys>`
    pub fn parse_server(raw: &str) -> Result<Option<Self>> {
        Self::parse(raw, false)
    }

    /// The Go handler also treats missing protobuf `encryption` as disabled.
    pub fn from_account(account: &vless::Account) -> Result<Option<Self>> {
        if matches!(account.encryption.as_str(), "" | "none") {
            return Ok(None);
        }
        let timing = if account.seconds == 0 {
            Timing::OneRtt
        } else {
            Timing::ZeroRtt
        };
        Self::build(
            account.xor_mode.try_into()?,
            timing,
            &account.padding,
            &account.encryption,
        )
    }

    /// Use the fields already separated by the configuration builder.
    pub fn from_inbound(config: &vless::inbound::Config) -> Result<Option<Self>> {
        if matches!(config.decryption.as_str(), "" | "none") {
            return Ok(None);
        }
        if !config.fallbacks.is_empty() {
            return Err(Config("fallbacks cannot be used with decryption"));
        }
        Self::build(
            config.xor_mode.try_into()?,
            Timing::Server {
                from: config.seconds_from,
                to: config.seconds_to,
            },
            &config.padding,
            &config.decryption,
        )
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn timing(&self) -> Timing {
        self.timing
    }

    pub fn relay_count(&self) -> usize {
        self.keys.len()
    }

    fn parse(raw: &str, outbound: bool) -> Result<Option<Self>> {
        if raw == "none" {
            return Ok(None);
        }
        if raw.is_empty() {
            return Err(Config(if outbound {
                "please set encryption to \"none\" or a key configuration"
            } else {
                "please set decryption to \"none\" or a key configuration"
            }));
        }
        let mut fields = raw.splitn(4, '.');
        let (Some("mlkem768x25519plus"), Some(mode), Some(time), Some(rest)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(Config(
                "expected mlkem768x25519plus.mode.time.[padding.]key",
            ));
        };
        let mode = match mode {
            "native" => Mode::Native,
            "xorpub" => Mode::XorPub,
            "random" => Mode::Random,
            _ => return Err(Config("expected native, xorpub or random")),
        };
        let timing = if outbound {
            match time {
                "1rtt" => Timing::OneRtt,
                "0rtt" => Timing::ZeroRtt,
                _ => return Err(Config("expected 1rtt or 0rtt")),
            }
        } else {
            let time = time.strip_suffix('s').unwrap_or(time);
            let (from, to) = time.split_once('-').unwrap_or((time, "0"));
            Timing::Server {
                from: from.parse().map_err(|_| Config("invalid ticket seconds"))?,
                to: to.parse().map_err(|_| Config("invalid ticket seconds"))?,
            }
        };
        // infra/conf uses byte length, not syntax, to find the first key.
        let mut keys = rest;
        while let Some((segment, tail)) = keys.split_once('.') {
            if segment.len() >= 20 {
                break;
            }
            keys = tail;
        }
        if keys.len() < 20 {
            return Err(Config("missing key segment"));
        }
        let padding = &rest[..(rest.len() - keys.len()).saturating_sub(1)];
        Self::build(mode, timing, padding, keys)
    }

    fn build(mode: Mode, timing: Timing, padding: &str, keys: &str) -> Result<Option<Self>> {
        let server = matches!(timing, Timing::Server { .. });
        let mut decoded = Vec::new();
        for segment in keys.split('.') {
            // Go RawURLEncoding ignores CR/LF and unused trailing bits, but
            // rejects '='. Bound the scratch space even on malformed inputs.
            const RAW: general_purpose::GeneralPurpose = general_purpose::GeneralPurpose::new(
                &alphabet::URL_SAFE,
                general_purpose::NO_PAD.with_decode_allow_trailing_bits(true),
            );
            let encoded = Zeroizing::new(
                segment
                    .bytes()
                    .filter(|b| !matches!(b, b'\n' | b'\r'))
                    .take(1580)
                    .collect::<Vec<_>>(),
            );
            let size = match encoded.len() {
                43 => 32,
                86 => 64,
                1579 => 1184,
                _ => return Err(Config("invalid key segment length")),
            };
            let mut key = Zeroizing::new(vec![0; size]);
            let len = RAW
                .decode_slice(&*encoded, &mut key)
                .map_err(|_| Config("invalid unpadded base64url key segment"))?;
            if len != 32 && len != if server { 64 } else { 1184 } {
                return Err(Config(if server {
                    "expected 32-byte X25519 private key or 64-byte ML-KEM seed"
                } else {
                    "expected 32-byte X25519 or 1184-byte ML-KEM public key"
                }));
            }
            key.truncate(len);
            decoded.push(key);
        }
        Ok(Some(Self {
            mode,
            timing,
            padding: Padding::parse(padding)?,
            keys: decoded,
        }))
    }
}

/// Alternating length and gap triplets, including an optional trailing gap.
pub(super) struct Padding(Vec<[u64; 3]>);

pub(super) struct Fragments {
    pub lengths: Vec<usize>,
    pub gaps: Vec<Duration>,
    pub total: usize,
}

impl Padding {
    fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() {
            return Ok(Self(vec![[100, 111, 1111], [75, 0, 111], [50, 0, 3333]]));
        }
        let mut rules = Vec::new();
        let mut maximum = 0;
        for (i, segment) in raw.split('.').enumerate() {
            let mut parts = segment.split('-');
            let mut number = || {
                parts
                    .next()
                    .and_then(|s| s.parse::<i64>().ok())
                    .map(|n| n as u64)
                    .ok_or(Config("expected padding probability-min-max"))
            };
            // Like Go ParsePadding, only the first three parts are significant.
            let rule = [number()?, number()?, number()?];
            if i == 0 && (rule[0] < 100 || rule[1].min(rule[2]) < 35) {
                return Err(Config(
                    "first padding length must be guaranteed and at least 35",
                ));
            }
            if i % 2 == 0 {
                maximum += rule[1].max(rule[2]);
                if maximum > 65553 {
                    return Err(Config("total padding length exceeds 65553"));
                }
            }
            rules.push(rule);
        }
        Ok(Self(rules))
    }

    pub(super) fn sample(&self) -> Result<Fragments> {
        let mut fragments = Fragments {
            lengths: vec![],
            gaps: vec![],
            total: 0,
        };
        for (i, &[chance, from, to]) in self.0.iter().enumerate() {
            let value = if chance >= between(0, 100)? {
                between(from, to)?
            } else {
                0
            };
            if i % 2 == 0 {
                fragments.lengths.push(value as usize);
                fragments.total += value as usize;
            } else {
                // Go time.Duration is signed nanoseconds.
                let ns = (value as i64).wrapping_mul(1_000_000);
                fragments.gaps.push(Duration::from_nanos(ns.max(0) as u64));
            }
        }
        Ok(fragments)
    }
}
