//! RFC 9849 Encrypted ClientHello. Use the rustls TLS 1.3 client with a
//! ring-backed HPKE provider and Xray's length-prefixed ECH server key sets.

mod hpke;
mod server;

use rustls::{
    client::EchConfig,
    crypto::hpke::HpkePrivateKey,
    internal::msgs::{
        codec::Codec,
        enums::HpkeKem,
        handshake::{EchConfigPayload, HpkeSymmetricCipherSuite},
    },
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{Error, Result, messages::Reader};
pub use server::{Inner, Negotiated, ServerStream};

const INVALID: Error = Error::Protocol("invalid or unsupported ECH config");

/// Parse a complete binary ECHConfigList. Reject an unconsumed suffix
/// (including bytes hidden inside a known, length-delimited ECHConfig).
pub fn client_config(list: &[u8]) -> Result<EchConfig> {
    if list.len() > u16::MAX as usize + 2 {
        return Err(INVALID);
    }
    let configs = Vec::<EchConfigPayload>::read_bytes(list).map_err(|_| INVALID)?;
    if configs.get_encoding() != list {
        return Err(INVALID);
    }
    Ok(EchConfig::new(list.into(), hpke::SUITES)?)
}

struct Key {
    id: u8,
    secret: HpkePrivateKey,
    suites: Vec<HpkeSymmetricCipherSuite>,
    info: Vec<u8>,
}

pub struct ServerKeys(Vec<Key>);

impl ServerKeys {
    /// Xray `tls ech`: repeated (uint16 private key, uint16 ECHConfig)
    /// vectors, without an additional list prefix.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let mut keys = Vec::new();
        let mut entries = 0usize;
        while !r.0.is_empty() {
            if entries >= 16 {
                return Err(INVALID);
            }
            let sk = r.vec16()?;
            let raw = r.vec16()?;
            entries += 1;
            let EchConfigPayload::V18(config) =
                EchConfigPayload::read_bytes(raw).map_err(|_| INVALID)?
            else {
                // Unknown config versions are skipped by Go's server instead of
                // rejecting the whole key set.
                continue;
            };
            let mut list = Vec::new();
            crate::messages::put16(&mut list, raw)?;
            client_config(&list)?;
            let key = config.key_config;
            let secret = StaticSecret::from(<[u8; 32]>::try_from(sk).map_err(|_| INVALID)?);
            if key.kem_id != HpkeKem::DHKEM_X25519_HKDF_SHA256
                || key.public_key.get_encoding().get(2..)
                    != Some(PublicKey::from(&secret).as_bytes())
            {
                return Err(INVALID);
            }
            keys.push(Key {
                id: key.config_id,
                secret: sk.to_vec().into(),
                suites: key.symmetric_cipher_suites,
                info: [b"tls ech\0".as_slice(), raw].concat(),
            });
        }
        if entries == 0 {
            return Err(INVALID);
        }
        Ok(Self(keys))
    }
}
