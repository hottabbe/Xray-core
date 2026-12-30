//! Route12 operates on **one handshake message**, not a TLS record. The
//! caller must sign before transcript hashing. Bootstrap uses an unsigned
//! full TLS 1.2 handshake and must not send HTTP or application data.

mod gate;
pub use gate::Bootstrap;
pub(super) use gate::Gate;

use std::time::Duration;

use ring::{digest, hmac};
use subtle::ConstantTimeEq;
use xrustcore_proto::xray::transport::internet::chimera::Route12;
use xrustcore_util::base64;
use zeroize::Zeroizing;

use super::headers::dns_name;
use crate::{
    TransportError,
    TransportError::{Chimera, InvalidConfig},
    tls::{TlsInfo, TlsVersion},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direct {
    FullOrResume,
    ResumeOnly,
    Tls13Full,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Offer {
    Browser,
    NoTls13,
    Tunnel,
}

pub struct Route12Config {
    pub sni: String,
    pub direct: Direct,
    pub offer: Offer,
    pub require_same_name: bool,
    pub bootstrap_port: Option<u16>,
    pub ticket_max_uses: u32,
    pub ticket_max_age: Option<Duration>,
    key: Zeroizing<[u8; 32]>,
    pins: Vec<[u8; 32]>,
}

fn bytes32(s: &str) -> Option<[u8; 32]> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut bytes = [0; 32];
        for (i, dst) in bytes.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(bytes);
    }
    if s.bytes()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .take(45)
        .count()
        > 44
    {
        return None;
    }
    [
        &base64::URL_SAFE_NO_PAD,
        &base64::URL_SAFE,
        &base64::STANDARD_NO_PAD,
        &base64::STANDARD,
    ]
    .into_iter()
    .find_map(|e| e.decode(s).ok()?.try_into().ok())
}

impl TryFrom<Route12> for Route12Config {
    type Error = TransportError;

    fn try_from(r: Route12) -> Result<Self, Self::Error> {
        let encoded = Zeroizing::new(r.key);
        if r.version != 1 || !dns_name(&r.sni) {
            return Err(InvalidConfig(
                "chimera: invalid route12 version or DNS name",
            ));
        }
        let key =
            Zeroizing::new(bytes32(&encoded).ok_or(InvalidConfig("chimera: invalid route12.key"))?);
        let pins = r
            .spki_sha256
            .iter()
            .map(|s| bytes32(s).ok_or(InvalidConfig("chimera: invalid route12 SPKI pin")))
            .collect::<Result<_, _>>()?;
        let direct = match r.direct.as_str() {
            "" | "full-or-resume" => Direct::FullOrResume,
            "tls13-full" => Direct::Tls13Full,
            "resume-only" => Direct::ResumeOnly,
            _ => return Err(InvalidConfig("chimera: unsupported route12.direct")),
        };
        let bootstrap_port = if direct == Direct::ResumeOnly {
            if !(1..=65535).contains(&r.bootstrap_port)
                || r.ticket_max_uses > 1_000_000
                || r.ticket_max_age_seconds > 604800
            {
                return Err(InvalidConfig(
                    "chimera: invalid bootstrapPort or ticket limits",
                ));
            }
            Some(r.bootstrap_port as u16)
        } else {
            if r.bootstrap_port != 0 || r.ticket_max_uses != 0 || r.ticket_max_age_seconds != 0 {
                return Err(InvalidConfig(
                    "chimera: bootstrap and ticket limits require resume-only",
                ));
            }
            None
        };
        let offer = match (direct, r.offer.as_str()) {
            (Direct::Tls13Full, "") => Offer::Tunnel,
            (Direct::Tls13Full, _) => {
                return Err(InvalidConfig("chimera: tls13-full does not take an offer"));
            }
            (_, "" | "browser") => Offer::Browser,
            (_, "no-1.3-offer") => Offer::NoTls13,
            _ => return Err(InvalidConfig("chimera: unsupported route12.offer")),
        };
        Ok(Self {
            sni: r.sni,
            direct,
            offer,
            key,
            pins,
            bootstrap_port,
            require_same_name: r.require_same_name || direct != Direct::FullOrResume,
            ticket_max_uses: r.ticket_max_uses,
            ticket_max_age: (r.ticket_max_age_seconds != 0)
                .then(|| Duration::from_secs(r.ticket_max_age_seconds.into())),
        })
    }
}

fn check_hello(raw: &[u8]) -> Result<(), TransportError> {
    if raw.len() < 71
        || raw[0] != 1
        || raw[38] != 32
        || u32::from_be_bytes([0, raw[1], raw[2], raw[3]]) as usize != raw.len() - 4
    {
        return Err(Chimera("expected one ClientHello with a 32-byte SessionID"));
    }
    Ok(())
}

impl Route12Config {
    pub fn check_identity(
        &self,
        server_name: &str,
        host: &str,
        resumption: bool,
    ) -> Result<(), TransportError> {
        if self.direct == Direct::ResumeOnly && !resumption {
            return Err(InvalidConfig(
                "chimera: resume-only requires enableSessionResumption",
            ));
        }
        if self.require_same_name {
            if !self.sni.eq_ignore_ascii_case(server_name) {
                return Err(InvalidConfig("chimera: route12.sni must match serverName"));
            }
            if !host.is_empty()
                && !host.eq_ignore_ascii_case(&self.sni)
                && !host.split_once(':').is_some_and(|(name, port)| {
                    name.eq_ignore_ascii_case(&self.sni)
                        && port.bytes().all(|b| b.is_ascii_digit())
                        && port.parse::<u16>().is_ok_and(|p| p != 0)
                })
            {
                return Err(InvalidConfig("chimera: route12.sni must match HTTP host"));
            }
        }
        Ok(())
    }

    fn tag(&self, raw: &[u8], bucket: i64) -> hmac::Tag {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.key.as_ref());
        let mut mac = hmac::Context::with_key(&key);
        mac.update(b"Hray/route12/v1\0");
        mac.update(&bucket.to_be_bytes());
        mac.update(&raw[..39]);
        mac.update(&[0; 32]);
        mac.update(&raw[71..]);
        mac.sign()
    }

    /// Also works with an externally built browser offer. The SessionID is
    /// the only mutable field; all extensions and lengths are authenticated.
    pub fn sign_client_hello(
        &self,
        raw: &mut [u8],
        unix_seconds: i64,
    ) -> Result<(), TransportError> {
        check_hello(raw)?;
        let tag = self.tag(raw, unix_seconds / 30);
        raw[39..71].copy_from_slice(tag.as_ref());
        Ok(())
    }

    /// Verify the current and adjacent time buckets. Dispatcher replay
    /// tracking, SNI parsing and TLS authentication are distinct checks.
    pub fn verify_client_hello(&self, raw: &[u8], unix_seconds: i64) -> bool {
        self.verified_bucket(raw, unix_seconds).is_some()
    }

    fn verified_bucket(&self, raw: &[u8], unix_seconds: i64) -> Option<i64> {
        if check_hello(raw).is_err() {
            return None;
        }
        let now = unix_seconds / 30;
        let mut matched = None;
        for bucket in [now - 1, now, now + 1] {
            if bool::from(self.tag(raw, bucket).as_ref().ct_eq(&raw[39..71])) {
                matched = Some(bucket);
            }
        }
        matched
    }

    /// Serialize the unsigned uTLS HelloCustom presets. Random and public
    /// key share come from the handshake owner. The browser offer is built
    /// by the browser TLS backend instead.
    pub fn custom_hello(
        &self,
        random: [u8; 32],
        ticket: &[u8],
        x25519: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, TransportError> {
        if self.offer == Offer::Browser {
            return Err(TransportError::UnsupportedSetting("browser ClientHello"));
        }
        if !dns_name(&self.sni)
            || ticket.len() > u16::MAX as usize
            || (self.offer == Offer::Tunnel && !ticket.is_empty())
            || (self.offer == Offer::NoTls13 && x25519.is_some())
        {
            return Err(Chimera("invalid custom ClientHello parameters"));
        }
        let mut hello = vec![1, 0, 0, 0, 3, 3];
        hello.extend(random);
        hello.push(32);
        hello.extend([0; 32]);
        if self.offer == Offer::Tunnel {
            hello.extend([0, 6, 0x13, 1, 0x13, 2, 0x13, 3]);
        } else {
            hello.extend([0, 4, 0xc0, 0x2f, 0xc0, 0x2b]);
        }
        hello.extend([1, 0]); // null compression
        let len_at = hello.len();
        hello.extend([0, 0]);
        let mut extension = |id: u16, bytes: &[u8]| {
            hello.extend(id.to_be_bytes());
            hello.extend((bytes.len() as u16).to_be_bytes());
            hello.extend(bytes);
        };
        let n = self.sni.len() as u16;
        let mut names = (n + 3).to_be_bytes().to_vec();
        names.push(0);
        names.extend(n.to_be_bytes());
        names.extend(self.sni.as_bytes());
        extension(0, &names);
        if self.offer == Offer::Tunnel {
            extension(10, &[0, 6, 0, 29, 0, 23, 0, 24]);
            extension(
                13,
                &[
                    0, 20, 4, 3, 5, 3, 6, 3, 8, 4, 8, 5, 8, 6, 8, 7, 4, 1, 5, 1, 6, 1,
                ],
            );
            extension(43, &[2, 3, 4]);
            let mut share = vec![0, 36, 0, 29, 0, 32];
            share.extend(x25519.ok_or(Chimera("missing X25519 public key share"))?);
            extension(51, &share);
        } else {
            extension(23, &[]); // EMS
            extension(0xff01, &[0]);
            extension(10, &[0, 4, 0, 29, 0, 23]);
            extension(11, &[1, 0]);
            extension(13, &[0, 6, 8, 4, 4, 1, 4, 3]);
            extension(35, ticket);
            extension(16, &[0, 3, 2, b'h', b'2']);
            extension(43, &[2, 3, 3]);
        }
        let n = u16::try_from(hello.len() - len_at - 2)
            .map_err(|_| Chimera("oversized TLS extensions"))?;
        hello[len_at..len_at + 2].copy_from_slice(&n.to_be_bytes());
        let len = (hello.len() - 4) as u32;
        hello[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        Ok(hello)
    }

    /// Called *after* normal PKIX/name verification, including on resumption.
    /// `verified_leaf_spki` is DER SubjectPublicKeyInfo, not the whole cert.
    pub fn verify_handshake(
        &self,
        tls: TlsInfo<'_>,
        ems: bool,
        verified_leaf_spki: Option<&[u8]>,
        bootstrap: bool,
    ) -> Result<(), TransportError> {
        if bootstrap && (self.direct != Direct::ResumeOnly || tls.resumed) {
            return Err(Chimera("expected full bootstrap handshake"));
        }
        if self.direct == Direct::Tls13Full {
            if tls.version != TlsVersion::Tls13 || tls.alpn.is_some() || tls.resumed {
                return Err(Chimera("expected full TLS 1.3 without ALPN"));
            }
        } else {
            if tls.version != TlsVersion::Tls12 || tls.alpn != Some(b"h2") || !ems {
                return Err(Chimera("route12 requires TLS 1.2, h2 and EMS"));
            }
            if self.direct == Direct::ResumeOnly && !bootstrap && !tls.resumed {
                return Err(Chimera("direct session was not resumed"));
            }
        }
        let spki = verified_leaf_spki
            .filter(|s| !s.is_empty())
            .ok_or(Chimera("missing verified leaf certificate"))?;
        let hash = digest::digest(&digest::SHA256, spki);
        if !self.pins.is_empty()
            && !self
                .pins
                .iter()
                .any(|pin| bool::from(hash.as_ref().ct_eq(pin)))
        {
            return Err(Chimera("route12 server SPKI pin mismatch"));
        }
        Ok(())
    }
}
