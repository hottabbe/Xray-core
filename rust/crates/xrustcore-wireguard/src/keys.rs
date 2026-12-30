use std::str::FromStr;

use base64ct::{Base64, Encoding};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub(crate) type Secret = Zeroizing<[u8; 32]>;

pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    xrustcore_util::fill_random(bytes.as_mut()).map_err(|_| Error::Random)?;
    Ok(bytes)
}

// `wg` uses padded standard Base64; Xray's JSON builder converts it to hex
// for the protobuf / UAPI boundary. Both decoders are table-free.
fn decode(text: &str) -> Result<Secret> {
    let mut key = Zeroizing::new([0; 32]);
    let bytes = match text.len() {
        44 => Base64::decode(text, key.as_mut()).map_err(|_| Error::Key)?,
        64 => base16ct::mixed::decode(text, key.as_mut()).map_err(|_| Error::Key)?,
        _ => return Err(Error::Key),
    };
    if bytes.len() != 32 {
        return Err(Error::Key);
    }
    Ok(key)
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    pub fn to_base64(self) -> String {
        Base64::encode_string(&self.0)
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Ok(Self(*decode(text)?))
    }
}

/// Private keys and PSKs deliberately don't implement `Debug` or `Display`.
pub struct SecretKey(StaticSecret);

impl SecretKey {
    pub fn generate() -> Result<Self> {
        let mut bytes = random::<32>()?;
        bytes[0] &= 248;
        bytes[31] = (bytes[31] & 127) | 64;
        Self::from_bytes(*bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        if bool::from(bytes.ct_eq(&[0; 32])) {
            return Err(Error::Key);
        }
        Ok(Self(StaticSecret::from(bytes)))
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(Base64::encode_string(self.0.as_bytes()))
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(X25519Public::from(&self.0).to_bytes())
    }

    pub(crate) fn dh(&self, remote: PublicKey) -> Result<Secret> {
        let shared = self.0.diffie_hellman(&X25519Public::from(remote.0));
        if !shared.was_contributory() {
            return Err(Error::Key);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

impl FromStr for SecretKey {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::from_bytes(*decode(text)?)
    }
}

#[derive(Default)]
pub struct PresharedKey(pub(crate) Secret);

impl PresharedKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(Base64::encode_string(self.0.as_ref()))
    }
}

impl FromStr for PresharedKey {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        decode(text).map(Self)
    }
}
