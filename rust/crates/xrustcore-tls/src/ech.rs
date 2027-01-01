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
pub use server::{Inner, Negotiated, ServerStream, SharedHandshake};

const INVALID: Error = Error::Protocol("invalid or unsupported ECH config");

/// Parse a complete binary ECHConfigList. Reject an unconsumed suffix
/// (including bytes hidden inside a known, length-delimited ECHConfig).
pub fn client_config(list: &[u8]) -> Result<EchConfig> {
    check_config_list(list)?;
    Ok(EchConfig::new(list.into(), hpke::SUITES)?)
}

pub(crate) fn check_config_list(list: &[u8]) -> Result<()> {
    if list.len() > u16::MAX as usize + 2 {
        return Err(INVALID);
    }
    let configs = Vec::<EchConfigPayload>::read_bytes(list).map_err(|_| INVALID)?;
    if configs.is_empty() || configs.get_encoding() != list {
        return Err(INVALID);
    }
    Ok(())
}

struct Key {
    id: u8,
    secret: HpkePrivateKey,
    suites: Vec<HpkeSymmetricCipherSuite>,
    info: Vec<u8>,
}

pub struct ServerKeys {
    keys: Vec<Key>,
    retry_configs: Vec<u8>,
    tickets: Option<std::sync::Arc<server::Tickets>>,
}

impl ServerKeys {
    /// Enable TLS 1.3 PSK-DHE for connections accepted with this key set.
    /// Each listener gets fresh ticket keys even when ECH keys are reused.
    pub fn with_resumption(mut self) -> Self {
        self.tickets = Some(std::sync::Arc::new(server::Tickets::new()));
        self
    }

    /// Suppress authenticated retry configs (Go's SendAsRetry=false).
    pub fn without_retry_configs(mut self) -> Self {
        self.retry_configs.clear();
        self
    }

    /// Xray `tls ech`: repeated (uint16 private key, uint16 ECHConfig)
    /// vectors, without an additional list prefix.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let mut keys = Vec::new();
        let mut public = Vec::new();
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
            // Xray's key set has no SendAsRetry bit. Advertise the usable
            // public configs in order, within the EncryptedExtensions budget
            // (including the vector headers, SNI and a maximal ALPN).
            const MAX_PUBLIC: usize = u16::MAX as usize - 2 - 4 - 264 - 4 - 2;
            if public.len() + raw.len() <= MAX_PUBLIC {
                public.extend_from_slice(raw);
            }
        }
        if entries == 0 {
            return Err(INVALID);
        }
        if !keys.is_empty() && public.is_empty() {
            return Err(INVALID);
        }
        let mut retry_configs = Vec::new();
        crate::messages::put16(&mut retry_configs, &public)?;
        Ok(Self {
            keys,
            retry_configs,
            tickets: None,
        })
    }
}
