//! Xray REALITY 26.12.22, xtls/reality 4bb46b2afd8b.
//!
//! The caller owns time, the TLS transcript and I/O. Keep the original stream
//! bytes for the transport's Dest fallback if `open` fails. Only an authenticated
//! leaf followed by TLS CertificateVerify and Finished permits application data.
//! A PKI leaf / spider response belongs to a separate transport path.

mod cert;
mod config;

use std::time::Duration;

use ring::{aead, hkdf};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::{
    ClientHello, ClientHelloParams, ClientKeys, Error, Result, X25519, X25519_MLKEM768,
    build_client_hello,
    keys::{EK_LEN, dh},
    parse_client_hello,
};
pub use cert::{RealityIdentity, VerifiedLeaf};
pub use config::{LimitFallback, RealityClientConfig, RealityServerConfig};

pub const XRAY_VERSION: [u8; 3] = [26, 12, 22];
const SID: std::ops::Range<usize> = 39..71;

/// Per-handshake key. Kept separate from the negotiated TLS shared secret.
pub struct AuthKey(Zeroizing<[u8; 32]>);

impl AuthKey {
    fn derive(secret: &StaticSecret, peer: &[u8], random: &[u8; 32]) -> Result<Self> {
        let shared = dh(secret, peer)?;
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]).extract(&*shared);
        let mut key = Zeroizing::new([0; 32]);
        prk.expand(&[b"REALITY"], &aead::AES_256_GCM)
            .and_then(|okm| okm.fill(&mut *key))
            .map_err(|_| Error::Crypto)?;
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn aead(&self) -> Result<aead::LessSafeKey> {
        aead::UnboundKey::new(&aead::AES_256_GCM, self.as_bytes())
            .map(aead::LessSafeKey::new)
            .map_err(|_| Error::Crypto)
    }
}

fn nonce(random: &[u8; 32]) -> Result<aead::Nonce> {
    aead::Nonce::try_assume_unique_for_key(&random[20..]).map_err(|_| Error::Crypto)
}

pub struct SealedHello {
    /// Final ClientHello handshake, including encrypted SessionID.
    pub raw: Vec<u8>,
    pub auth_key: AuthKey,
    pub keys: ClientKeys,
}

pub struct Authenticated<'a> {
    pub hello: ClientHello<'a>,
    pub auth_key: AuthKey,
    pub version: [u8; 3],
    pub unix_seconds: u32,
    pub short_id: [u8; 8],
}

impl RealityClientConfig {
    /// Consume fresh key material and randomness exactly once. `params.server_name`
    /// is the destination fallback when the config has no explicit server name.
    pub fn seal<'a>(
        &'a self,
        mut params: ClientHelloParams<'a>,
        unix_seconds: u32,
    ) -> Result<SealedHello> {
        let mut spec = self.spec()?;
        // Reuse the per-connection draw used to generate our private keys.
        if self
            .fingerprint
            .to_ascii_lowercase()
            .starts_with("hellorandomized")
            && let Some(
                chosen @ crate::ClientHelloSpec::Randomized {
                    alpn, tls13: true, ..
                },
            ) = params.keys.spec
            && (self.fingerprint.eq_ignore_ascii_case("hellorandomized")
                || alpn == self.fingerprint.eq_ignore_ascii_case("hellorandomizedalpn"))
        {
            spec = chosen;
        }
        if !self.server_name.is_empty() {
            params.server_name = &self.server_name;
        }
        params.session_id = [0; 32];
        let mut raw = build_client_hello(spec, &params)?;
        let auth_key =
            AuthKey::derive(params.keys.auth_secret()?, &self.public_key, &params.random)?;
        let mut block = Zeroizing::new([0; 16]);
        block[..3].copy_from_slice(&XRAY_VERSION);
        // Byte 3 is reserved and zero.
        block[4..8].copy_from_slice(&unix_seconds.to_be_bytes());
        block[8..].copy_from_slice(&self.short_id);
        let tag = auth_key
            .aead()?
            .seal_in_place_separate_tag(nonce(&params.random)?, aead::Aad::from(&raw), &mut *block)
            .map_err(|_| Error::Crypto)?;
        let sid = &mut raw[SID];
        sid[..16].copy_from_slice(&*block);
        sid[16..].copy_from_slice(tag.as_ref());
        Ok(SealedHello {
            raw,
            auth_key,
            keys: params.keys,
        })
    }
}

fn peer_key<'a>(hello: &ClientHello<'a>) -> Result<&'a [u8]> {
    if !hello.supported_versions.contains(&0x0304)
        || !hello
            .cipher_suites
            .as_chunks::<2>()
            .0
            .iter()
            .any(|c| matches!(c, [0x13, 1..=3]))
        || hello.session_id.len() != 32
    {
        return Err(Error::RealityOffer);
    }
    // Since v26.9.9 even when using the standalone X25519 key for auth,
    // REALITY requires a preceding hybrid offer. Lengths and duplicates have
    // already been checked by parse_client_hello.
    let mut hybrid = None;
    for share in &hello.key_shares {
        match share.group {
            X25519_MLKEM768 => hybrid = Some(&share.data[EK_LEN..]),
            X25519 if hybrid.is_some() => return Ok(share.data),
            X25519 => return Err(Error::RealityOffer),
            _ => {}
        }
    }
    hybrid.ok_or(Error::RealityOffer)
}

impl RealityServerConfig {
    /// Authenticate a raw ClientHello or a single TLS record. `now` is time
    /// since UNIX_EPOCH; preserve sub-second precision for max_time_diff.
    pub fn open<'a>(&self, input: &'a [u8], now: Duration) -> Result<Authenticated<'a>> {
        self.validate()?;
        let hello = parse_client_hello(input)?;
        let name = hello.server_name.unwrap_or_default();
        if !self.server_names.iter().any(|s| s == name) {
            return Err(Error::ServerName);
        }
        let peer = peer_key(&hello)?;
        let auth_key = AuthKey::derive(&StaticSecret::from(*self.private_key), peer, hello.random)?;
        let mut aad = hello.raw.to_vec();
        aad[SID].fill(0);
        let mut encrypted = Zeroizing::new([0; 32]);
        encrypted.copy_from_slice(hello.session_id);
        let plain = auth_key
            .aead()?
            .open_in_place(nonce(hello.random)?, aead::Aad::from(&aad), &mut *encrypted)
            .map_err(|_| Error::Authentication)?;
        let version: [u8; 3] = plain[..3].try_into().map_err(|_| Error::Authentication)?;
        if self.min_client_ver.is_some_and(|min| version < min)
            || self.max_client_ver.is_some_and(|max| version > max)
        {
            return Err(Error::Version);
        }
        let unix_seconds =
            u32::from_be_bytes(plain[4..8].try_into().map_err(|_| Error::Authentication)?);
        let timestamp = Duration::from_secs(u64::from(unix_seconds));
        if self.max_time_diff != 0
            && now.abs_diff(timestamp) > Duration::from_millis(self.max_time_diff)
        {
            return Err(Error::Time);
        }
        let short_id = plain[8..].try_into().map_err(|_| Error::Authentication)?;
        if !self.short_ids.contains(&short_id) {
            return Err(Error::ShortId);
        }
        Ok(Authenticated {
            hello,
            auth_key,
            version,
            unix_seconds,
            short_id,
        })
    }
}
