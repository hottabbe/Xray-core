//! TLS 1.3 key shares. REALITY authenticates with just one X25519 component;
//! the TLS key schedule uses the entire negotiated secret.

use ml_kem::{Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport, TryKeyInit};
use ring::{agreement, rand::SystemRandom};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{ClientHelloSpec, Error, Result, random};

pub const X25519: u16 = 29;
pub const X25519_MLKEM768: u16 = 4588;
pub const P256: u16 = 23;
pub const P384: u16 = 24;
pub(crate) const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;

pub(crate) fn dh(key: &StaticSecret, peer: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let bytes: [u8; 32] = peer.try_into().map_err(|_| Error::KeyShare)?;
    let secret = key.diffie_hellman(&PublicKey::from(bytes));
    if !secret.was_contributory() {
        return Err(Error::KeyShare);
    }
    Ok(Zeroizing::new(secret.to_bytes()))
}

fn curve(group: u16) -> Result<&'static agreement::Algorithm> {
    match group {
        P256 => Ok(&agreement::ECDH_P256),
        P384 => Ok(&agreement::ECDH_P384),
        _ => Err(Error::KeyShare),
    }
}

fn generate_ec(group: u16) -> Result<agreement::EphemeralPrivateKey> {
    agreement::EphemeralPrivateKey::generate(curve(group)?, &SystemRandom::new())
        .map_err(|_| Error::Entropy)
}

fn ec_dh(
    key: agreement::EphemeralPrivateKey,
    group: u16,
    peer: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let peer = agreement::UnparsedPublicKey::new(curve(group)?, peer);
    agreement::agree_ephemeral(key, &peer, |secret| Zeroizing::new(secret.to_vec()))
        .map_err(|_| Error::KeyShare)
}

struct Hybrid {
    x: StaticSecret,
    kem: DecapsulationKey768,
}

impl Hybrid {
    fn write_public(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.kem.encapsulation_key().to_bytes());
        out.extend_from_slice(PublicKey::from(&self.x).as_bytes());
    }
}

/// One offer's ephemeral secrets. Consumed on completion of key agreement.
pub struct ClientKeys {
    pub(crate) spec: Option<ClientHelloSpec>,
    classical: Option<StaticSecret>,
    hybrid: Option<Box<Hybrid>>,
    ec: Option<agreement::EphemeralPrivateKey>,
    p256_public: Option<[u8; 65]>,
}

impl ClientKeys {
    /// A single fresh hybrid share, independent of any browser profile.
    pub fn x25519_mlkem768() -> Result<(Self, Vec<u8>)> {
        let seed = Zeroizing::new(random::<64>()?);
        let hybrid = Box::new(Hybrid {
            x: StaticSecret::from(random::<32>()?),
            kem: DecapsulationKey768::from_seed((*seed).into()),
        });
        let mut public = Vec::with_capacity(EK_LEN + 32);
        hybrid.write_public(&mut public);
        Ok((
            Self {
                spec: None,
                classical: None,
                hybrid: Some(hybrid),
                ec: None,
                p256_public: None,
            },
            public,
        ))
    }

    /// A single fresh share for a custom TLS 1.3 offer.
    pub fn x25519() -> Result<(Self, [u8; 32])> {
        let key = StaticSecret::from(random::<32>()?);
        let public = PublicKey::from(&key).to_bytes();
        Ok((
            Self {
                spec: None,
                classical: Some(key),
                hybrid: None,
                ec: None,
                p256_public: None,
            },
            public,
        ))
    }

    pub fn generate(spec: ClientHelloSpec) -> Result<Self> {
        Self::from_seeds(spec, random()?, random()?, random()?, None)
    }

    /// Generate just the group selected by a validated HelloRetryRequest.
    pub fn retry(group: u16) -> Result<(Self, Vec<u8>)> {
        if group == X25519 {
            let (keys, public) = Self::x25519()?;
            return Ok((keys, public.to_vec()));
        }
        let key = generate_ec(group)?;
        let public = key.compute_public_key().map_err(|_| Error::Crypto)?;
        Ok((
            Self {
                spec: None,
                classical: None,
                hybrid: None,
                ec: Some(key),
                p256_public: None,
            },
            public.as_ref().to_vec(),
        ))
    }

    /// Deterministic X25519 and ML-KEM inputs for interop tests. Firefox
    /// reuses the hybrid X25519 key. An injected Firefox SEC1 public point
    /// is for wire fixtures only; omit it for a usable P-256 private key.
    pub fn from_seeds(
        spec: ClientHelloSpec,
        classical: [u8; 32],
        hybrid: [u8; 32],
        kem: [u8; 64],
        p256_public: Option<[u8; 65]>,
    ) -> Result<Self> {
        let kem = Zeroizing::new(kem);
        let hybrid = StaticSecret::from(hybrid);
        let classical = if spec == ClientHelloSpec::Firefox148 {
            hybrid.clone()
        } else {
            StaticSecret::from(classical)
        };
        let shares = spec.key_share_groups();
        let (p256, p256_public) = match (shares.contains(&P256), p256_public) {
            (true, None) => {
                let key = generate_ec(P256)?;
                let public = key.compute_public_key().map_err(|_| Error::Crypto)?;
                (
                    Some(key),
                    Some(public.as_ref().try_into().map_err(|_| Error::Crypto)?),
                )
            }
            (true, Some(point)) if point[0] == 4 => (None, Some(point)),
            (_, Some(_)) => return Err(Error::KeyShare),
            (_, None) => (None, None),
        };
        Ok(Self {
            spec: Some(spec),
            classical: shares.contains(&X25519).then_some(classical),
            hybrid: shares.contains(&X25519_MLKEM768).then(|| {
                Box::new(Hybrid {
                    x: hybrid,
                    kem: DecapsulationKey768::from_seed((*kem).into()),
                })
            }),
            ec: p256,
            p256_public,
        })
    }

    /// Omit the separate X25519 fallback, retaining the hybrid offer.
    pub fn without_classical(mut self) -> Result<Self> {
        if self.hybrid.is_none() {
            return Err(Error::KeyShare);
        }
        self.classical = None;
        Ok(self)
    }

    pub(crate) fn auth_secret(&self) -> Result<&StaticSecret> {
        self.classical
            .as_ref()
            .or_else(|| self.hybrid.as_ref().map(|h| &h.x))
            .ok_or(Error::KeyShare)
    }

    pub(crate) fn write_offers(&self, out: &mut Vec<u8>) {
        if let Some(h) = &self.hybrid {
            out.extend(X25519_MLKEM768.to_be_bytes());
            out.extend(((EK_LEN + 32) as u16).to_be_bytes());
            h.write_public(out);
        }
        if let Some(key) = &self.classical {
            out.extend(X25519.to_be_bytes());
            out.extend(32_u16.to_be_bytes());
            out.extend_from_slice(PublicKey::from(key).as_bytes());
        }
        if let Some(public) = self.p256_public {
            out.extend(P256.to_be_bytes());
            out.extend(65_u16.to_be_bytes());
            out.extend(public);
        }
    }

    /// Raw input to TLS 1.3's handshake-secret derivation (no HKDF here).
    pub fn complete(self, group: u16, server_share: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match group {
            X25519 => {
                let key = self.classical.as_ref().ok_or(Error::KeyShare)?;
                Ok(Zeroizing::new(dh(key, server_share)?.to_vec()))
            }
            X25519_MLKEM768 if server_share.len() == CT_LEN + 32 => {
                let h = self.hybrid.ok_or(Error::KeyShare)?;
                let (ct, x) = server_share.split_at(CT_LEN);
                let x = dh(&h.x, x)?;
                let pq = Zeroizing::new(h.kem.decapsulate_slice(ct).map_err(|_| Error::KeyShare)?);
                Ok(combine(&pq, &x))
            }
            P256 | P384 => ec_dh(self.ec.ok_or(Error::KeyShare)?, group, server_share),
            _ => Err(Error::KeyShare),
        }
    }
}

fn combine(pq: &[u8], x: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut secret = Zeroizing::new(Vec::with_capacity(64));
    secret.extend_from_slice(pq);
    secret.extend_from_slice(x);
    secret
}

/// `data` is the payload of ServerHello.key_share, excluding group and length.
pub struct ServerShare {
    pub data: Vec<u8>,
    pub secret: Zeroizing<Vec<u8>>,
}

pub fn server_key_share(group: u16, client_share: &[u8]) -> Result<ServerShare> {
    if matches!(group, P256 | P384) {
        let key = generate_ec(group)?;
        let data = key
            .compute_public_key()
            .map_err(|_| Error::Crypto)?
            .as_ref()
            .to_vec();
        return Ok(ServerShare {
            data,
            secret: ec_dh(key, group, client_share)?,
        });
    }
    let (kem, x) = match group {
        X25519 => (None, client_share),
        X25519_MLKEM768 if client_share.len() == EK_LEN + 32 => {
            let (ek, x) = client_share.split_at(EK_LEN);
            (
                Some(EncapsulationKey768::new_from_slice(ek).map_err(|_| Error::KeyShare)?),
                x,
            )
        }
        _ => return Err(Error::KeyShare),
    };
    let key = StaticSecret::from(random::<32>()?);
    let shared = dh(&key, x)?;
    let mut data = Vec::new();
    let secret = if let Some(kem) = kem {
        let coins = Zeroizing::new(random::<32>()?);
        let (ct, pq) = kem.encapsulate_deterministic((&*coins).into());
        data.extend_from_slice(&ct);
        combine(&Zeroizing::new(pq), &shared)
    } else {
        Zeroizing::new(shared.to_vec())
    };
    data.extend_from_slice(PublicKey::from(&key).as_bytes());
    Ok(ServerShare { data, secret })
}
