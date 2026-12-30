//! Shared XUDP GlobalID generation matching Go `common/xudp/xudp.go`.
//!
//! Go derives an eight-byte `GlobalID` as the first eight bytes of keyed
//! BLAKE3 over `inbound.Source.String()` (for example
//! `udp:127.0.0.1:5353`). Hashing is enabled only for UDP sources of the
//! `dokodemo-door`, `socks`, `shadowsocks` and `tun` inbounds; every other
//! packet carries eight zero bytes. The 32-byte key comes from
//! `xray.xudp.basekey` (base64url without padding) or is generated randomly
//! once per process.

use std::{net::SocketAddr, sync::OnceLock};

use xrustcore_net::{Destination, Network};
use xrustcore_util::{PlatformEnv, base64::URL_SAFE_NO_PAD};

/// Length of an XUDP GlobalID on the wire.
pub const XUDP_GLOBAL_ID_LEN: usize = 8;
/// XUDP GlobalID type carried in mux/XUDP frames.
pub type GlobalId = [u8; XUDP_GLOBAL_ID_LEN];
/// Environment variable holding the base64url raw 32-byte base key.
pub const XUDP_BASE_KEY_ENV: &str = "xray.xudp.basekey";
/// Inbound protocol names whose UDP source receives a non-zero GlobalID.
pub const XUDP_SOURCE_INBOUND_NAMES: [&str; 4] = ["dokodemo-door", "socks", "shadowsocks", "tun"];

/// Base-key/GlobalID configuration failure.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum XudpConfigError {
    /// `xray.xudp.basekey` was not valid base64url for exactly 32 bytes, or
    /// was not valid UTF-8.
    #[error("xray.xudp.basekey must encode 32 bytes")]
    InvalidBaseKey,
    /// The OS random source failed while creating the per-process key.
    #[error("failed to generate an XUDP base key")]
    RandomSource,
}

/// Reports whether Go `common/xudp.GetGlobalID` hashes UDP sources of this
/// inbound protocol name.
pub fn inbound_uses_xudp_global_id(inbound_name: &str) -> bool {
    XUDP_SOURCE_INBOUND_NAMES.contains(&inbound_name)
}

/// Decodes a Go-compatible base64url (no padding) 32-byte base key.
pub fn decode_base_key(value: &str) -> Result<[u8; 32], XudpConfigError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| XudpConfigError::InvalidBaseKey)?;
    bytes
        .try_into()
        .map_err(|_| XudpConfigError::InvalidBaseKey)
}

fn process_random_key() -> Result<[u8; 32], XudpConfigError> {
    static BASE_KEY: OnceLock<Option<[u8; 32]>> = OnceLock::new();
    BASE_KEY
        .get_or_init(|| {
            let mut key = [0u8; 32];
            xrustcore_util::fill_random(&mut key).ok().map(|()| key)
        })
        .ok_or(XudpConfigError::RandomSource)
}

/// Generates keyed BLAKE3 GlobalIDs with one fixed 32-byte base key.
#[derive(Clone)]
pub struct XudpGlobalIdGenerator {
    key: [u8; 32],
}

impl std::fmt::Debug for XudpGlobalIdGenerator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XudpGlobalIdGenerator")
            .field("key", &"<redacted>")
            .finish()
    }
}

impl XudpGlobalIdGenerator {
    /// Creates a generator from an explicit base key.
    pub const fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Resolves `xray.xudp.basekey` from `env`, or creates the per-process
    /// random key when the variable is unset or empty.
    pub fn from_env(env: &PlatformEnv) -> Result<Self, XudpConfigError> {
        Self::from_env_with_rng(env, process_random_key)
    }

    /// Like [`Self::from_env`], with injectable RNG for tests.
    pub fn from_env_with_rng(
        env: &PlatformEnv,
        random: impl FnOnce() -> Result<[u8; 32], XudpConfigError>,
    ) -> Result<Self, XudpConfigError> {
        if let Some(value) = env.get_os(XUDP_BASE_KEY_ENV) {
            let text = value.to_str().ok_or(XudpConfigError::InvalidBaseKey)?;
            if !text.is_empty() {
                return Ok(Self::new(decode_base_key(text)?));
            }
        }
        random().map(Self::new)
    }

    /// Returns the 32-byte base key.
    pub const fn base_key(&self) -> &[u8; 32] {
        &self.key
    }

    fn hash_source_text(&self, text: &str) -> GlobalId {
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(text.as_bytes());
        let hash = hasher.finalize();
        let mut id = [0u8; XUDP_GLOBAL_ID_LEN];
        id.copy_from_slice(&hash.as_bytes()[..XUDP_GLOBAL_ID_LEN]);
        id
    }

    /// Computes Go's `xudp.GetGlobalID` for an inbound name and source
    /// destination. Returns all zeroes unless `source.network` is UDP and the
    /// inbound name is in [`XUDP_SOURCE_INBOUND_NAMES`].
    pub fn global_id(&self, inbound_name: &str, source: &Destination) -> GlobalId {
        if source.network != Network::Udp || !inbound_uses_xudp_global_id(inbound_name) {
            return [0; XUDP_GLOBAL_ID_LEN];
        }
        self.hash_source_text(&source.to_string())
    }

    /// Computes Go's `xudp.GetGlobalID` from a UDP socket address. IPv4-mapped
    /// IPv6 addresses are canonicalized like Go's `net.IP.String()`.
    pub fn global_id_for_udp_source(&self, inbound_name: &str, source: SocketAddr) -> GlobalId {
        if !inbound_uses_xudp_global_id(inbound_name) {
            return [0; XUDP_GLOBAL_ID_LEN];
        }
        let source = SocketAddr::new(source.ip().to_canonical(), source.port());
        self.hash_source_text(&format!("udp:{source}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_go_keyed_blake3_vectors() {
        let mut key = [0u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = u8::try_from(index + 1).unwrap();
        }
        let generator = XudpGlobalIdGenerator::new(key);
        let v4: Destination = "udp:127.0.0.1:5353".parse().unwrap();
        assert_eq!(
            generator.global_id("socks", &v4),
            [0x02, 0x32, 0xb9, 0xf1, 0x2c, 0xfa, 0x46, 0x44]
        );
        let v6: Destination = "udp:[2001:db8::1]:53".parse().unwrap();
        assert_eq!(
            generator.global_id("dokodemo-door", &v6),
            [0x0e, 0x52, 0x69, 0x85, 0x75, 0x7a, 0x1a, 0xbf]
        );
        let domain: Destination = "udp:example.com:443".parse().unwrap();
        assert_eq!(
            generator.global_id("shadowsocks", &domain),
            [0x07, 0x4d, 0x58, 0x9d, 0x2d, 0xb3, 0xa3, 0x05]
        );
        assert_eq!(
            generator.global_id("tun", &v4),
            generator.global_id_for_udp_source("tun", "127.0.0.1:5353".parse().unwrap())
        );
        assert_eq!(generator.global_id("vless", &v4), [0; 8]);
        let tcp: Destination = "tcp:127.0.0.1:5353".parse().unwrap();
        assert_eq!(generator.global_id("socks", &tcp), [0; 8]);
    }

    #[test]
    fn resolves_env_key_or_injected_random() {
        let key_bytes = [7u8; 32];
        let encoded = URL_SAFE_NO_PAD.encode(&key_bytes);
        let env = PlatformEnv::from_iter([(XUDP_BASE_KEY_ENV, encoded)]);
        let generator =
            XudpGlobalIdGenerator::from_env_with_rng(&env, || Err(XudpConfigError::RandomSource))
                .unwrap();
        assert_eq!(generator.base_key(), &key_bytes);

        let empty = PlatformEnv::from_iter([(XUDP_BASE_KEY_ENV, String::new())]);
        let injected = [9u8; 32];
        let generator = XudpGlobalIdGenerator::from_env_with_rng(&empty, || Ok(injected)).unwrap();
        assert_eq!(generator.base_key(), &injected);

        let invalid = PlatformEnv::from_iter([(XUDP_BASE_KEY_ENV, "bad")]);
        assert!(XudpGlobalIdGenerator::from_env(&invalid).is_err());
    }
}
