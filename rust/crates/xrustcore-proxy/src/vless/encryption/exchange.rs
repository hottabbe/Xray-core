//! Static relay authentication and the independent ephemeral hybrid exchange.

use ml_kem::{
    Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport, KeyInit, TryKeyInit,
};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::{
    EncryptionError::{Authentication, Config, Invalid, KemKey, X25519},
    Mode, Result,
    crypto::{Mask, Secret, random},
};

const EK: usize = 1184;
const CT: usize = 1088;
pub(super) const OFFER: usize = EK + 32;
pub(super) const ANSWER: usize = CT + 32;

fn dh(secret: &StaticSecret, public: &PublicKey) -> Result<Secret<32>> {
    let shared = secret.diffie_hellman(public);
    if !shared.was_contributory() {
        return Err(X25519);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

fn encapsulate(public: &EncapsulationKey768, wire: &mut Vec<u8>) -> Result<Secret<32>> {
    // FIPS 203 Encaps takes exactly 32 uniform bytes. Obtain them via fallible
    // getrandom rather than an infallible RNG adapter that panics on OS error.
    let coins = random::<32>()?;
    let (ciphertext, shared) = public.encapsulate_deterministic((&*coins).into());
    wire.extend_from_slice(&ciphertext);
    let shared = Zeroizing::new(shared);
    Ok(Zeroizing::new((*shared).into()))
}

fn decapsulate(secret: &DecapsulationKey768, wire: &[u8]) -> Result<Secret<32>> {
    let shared = Zeroizing::new(
        secret
            .decapsulate_slice(wire)
            .map_err(|_| Invalid("ML-KEM ciphertext length"))?,
    );
    Ok(Zeroizing::new((*shared).into()))
}

pub(super) enum Public {
    X(PublicKey),
    Kem(EncapsulationKey768),
}

pub(super) enum Private {
    X(StaticSecret),
    Kem(DecapsulationKey768),
}

struct Relay<K> {
    key: K,
    public: Vec<u8>,
    hash: [u8; 32],
}

pub(super) struct Relays<K> {
    hops: Vec<Relay<K>>,
    pub length: usize,
    pub mode: Mode,
}

impl<K> Relays<K> {
    fn new(
        mode: Mode,
        keys: &[Zeroizing<Vec<u8>>],
        parse: impl Fn(&[u8]) -> Result<(K, Vec<u8>)>,
    ) -> Result<Self> {
        let mut length = 0usize;
        let mut hops = Vec::with_capacity(keys.len());
        for bytes in keys {
            let (key, public) = parse(bytes)?;
            let size = if public.len() == 32 { 32 } else { CT };
            length = length
                .checked_add(size + 32)
                .ok_or(Config("relay chain too long"))?;
            hops.push(Relay {
                key,
                hash: *blake3::hash(&public).as_bytes(),
                public,
            });
        }
        let length = length.checked_sub(32).ok_or(Config("empty relay chain"))?;
        Ok(Self { hops, length, mode })
    }
}

impl Relays<Public> {
    pub(super) fn client(mode: Mode, keys: &[Zeroizing<Vec<u8>>]) -> Result<Self> {
        Self::new(mode, keys, |bytes| {
            let key = if let Ok(x) = <[u8; 32]>::try_from(bytes) {
                Public::X(x.into())
            } else {
                Public::Kem(EncapsulationKey768::new_from_slice(bytes).map_err(|_| KemKey)?)
            };
            Ok((key, bytes.to_vec()))
        })
    }

    pub(super) fn encode(&self, iv: &[u8; 16], wire: &mut Vec<u8>) -> Result<Secret<32>> {
        let mut previous: Option<Mask> = None;
        for (i, hop) in self.hops.iter().enumerate() {
            let start = wire.len();
            let shared = match &hop.key {
                Public::X(public) => {
                    let secret = StaticSecret::from(*random::<32>()?);
                    wire.extend_from_slice(PublicKey::from(&secret).as_bytes());
                    dh(&secret, public)?
                }
                Public::Kem(key) => encapsulate(key, wire)?,
            };
            if self.mode != Mode::Native {
                Mask::new(&hop.public, iv).apply(&mut wire[start..])?;
            }
            if let Some(mut ctr) = previous {
                ctr.apply(&mut wire[start..start + 32])?;
            }
            let Some(next) = self.hops.get(i + 1) else {
                return Ok(shared); // only the final relay supplies the NFS key
            };
            let mut ctr = Mask::new(&*shared, iv);
            let mut hash = next.hash;
            ctr.apply(&mut hash)?;
            wire.extend_from_slice(&hash);
            previous = Some(ctr);
        }
        Err(Config("empty relay chain"))
    }
}

impl Relays<Private> {
    pub(super) fn server(mode: Mode, keys: &[Zeroizing<Vec<u8>>]) -> Result<Self> {
        Self::new(mode, keys, |bytes| {
            if let Ok(x) = <[u8; 32]>::try_from(bytes) {
                let secret = StaticSecret::from(x);
                let public = PublicKey::from(&secret).as_bytes().to_vec();
                Ok((Private::X(secret), public))
            } else {
                let secret = DecapsulationKey768::new_from_slice(bytes).map_err(|_| KemKey)?;
                let public = secret.encapsulation_key().to_bytes().to_vec();
                Ok((Private::Kem(secret), public))
            }
        })
    }

    pub(super) fn decode(&self, iv: &[u8; 16], mut wire: &mut [u8]) -> Result<Secret<32>> {
        if wire.len() != self.length {
            return Err(Invalid("relay length"));
        }
        let mut previous: Option<Mask> = None;
        for (i, hop) in self.hops.iter().enumerate() {
            let size = if matches!(hop.key, Private::X(_)) {
                32
            } else {
                CT
            };
            let (payload, rest) = wire.split_at_mut(size);
            if let Some(mut ctr) = previous {
                ctr.apply(&mut payload[..32])?;
            }
            if self.mode != Mode::Native {
                Mask::new(&hop.public, iv).apply(payload)?;
            }
            let shared = match &hop.key {
                Private::X(secret) => {
                    let bytes: [u8; 32] = payload.try_into().map_err(|_| X25519)?;
                    if bytes[31] & 0x80 != 0 {
                        return Err(X25519);
                    }
                    dh(secret, &bytes.into())?
                }
                Private::Kem(secret) => decapsulate(secret, payload)?,
            };
            let Some(next) = self.hops.get(i + 1) else {
                return Ok(shared);
            };
            let (hash, rest) = rest.split_at_mut(32);
            let mut ctr = Mask::new(&*shared, iv);
            ctr.apply(hash)?;
            if !bool::from(hash.ct_eq(&next.hash)) {
                return Err(Authentication);
            }
            previous = Some(ctr);
            wire = rest;
        }
        Err(Config("empty relay chain"))
    }
}

fn hybrid(kem: Secret<32>, x: Secret<32>) -> Secret<64> {
    let mut key = Zeroizing::new([0; 64]);
    key[..32].copy_from_slice(&*kem);
    key[32..].copy_from_slice(&*x);
    key
}

pub(super) fn unite(pfs: &[u8; 64], nfs: &[u8; 32]) -> Secret<96> {
    let mut united = Zeroizing::new([0; 96]);
    united[..64].copy_from_slice(pfs);
    united[64..].copy_from_slice(nfs);
    united
}

/// One offer, consumed when processing the authenticated response.
pub(super) struct Ephemeral {
    kem: DecapsulationKey768,
    x: StaticSecret,
    pub offer: Vec<u8>,
}

impl Ephemeral {
    pub(super) fn generate() -> Result<Self> {
        let kem = DecapsulationKey768::from_seed((*random::<64>()?).into());
        let x = StaticSecret::from(*random::<32>()?);
        let mut offer = Vec::with_capacity(OFFER);
        offer.extend_from_slice(&kem.encapsulation_key().to_bytes());
        offer.extend_from_slice(PublicKey::from(&x).as_bytes());
        Ok(Self { kem, x, offer })
    }

    pub(super) fn finish(self, answer: &[u8]) -> Result<(Secret<64>, Vec<u8>)> {
        let (ciphertext, x) = answer
            .split_last_chunk::<32>()
            .ok_or(Invalid("PFS answer"))?;
        let key = hybrid(
            decapsulate(&self.kem, ciphertext)?,
            dh(&self.x, &(*x).into())?,
        );
        Ok((key, self.offer))
    }
}

pub(super) fn answer(offer: &[u8]) -> Result<(Secret<64>, Vec<u8>)> {
    let (public, x) = offer.split_last_chunk::<32>().ok_or(Invalid("PFS offer"))?;
    let key = EncapsulationKey768::new_from_slice(public).map_err(|_| KemKey)?;
    let mut answer = Vec::with_capacity(ANSWER);
    let kem = encapsulate(&key, &mut answer)?;
    let secret = StaticSecret::from(*random::<32>()?);
    answer.extend_from_slice(PublicKey::from(&secret).as_bytes());
    Ok((hybrid(kem, dh(&secret, &(*x).into())?), answer))
}
