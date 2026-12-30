use std::{io, net::SocketAddr};

use ring::digest::{Context, SHA256};
use subtle::ConstantTimeEq;
use tokio::time::{Duration, Instant};
use xrustcore_util::fill_random;

use super::{InvalidMask, TransportError};

const MAGIC: &[u8] = b"HYRLMv1\0";
const MIN: usize = 8 + 8 + 1 + 16;
const MAX: usize = MIN + 1024;
pub(super) const TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PunchType {
    Hello = 1,
    Ack = 2,
}

/// REALM's per-attempt metadata. Debug deliberately does not expose it.
#[derive(Clone, PartialEq, Eq)]
pub struct PunchMetadata {
    nonce: [u8; 16],
    obfs: [u8; 32],
}

fn hex<const N: usize>(text: &str) -> Result<[u8; N], TransportError> {
    const BAD: TransportError = InvalidMask("invalid REALM punch metadata");
    if text.len() != 2 * N || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BAD);
    }
    let mut result = [0; N];
    for (i, dst) in result.iter_mut().enumerate() {
        *dst = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| BAD)?;
    }
    Ok(result)
}

impl PunchMetadata {
    pub fn from_hex(nonce: &str, obfs: &str) -> Result<Self, TransportError> {
        Ok(Self {
            nonce: hex(nonce)?,
            obfs: hex(obfs)?,
        })
    }

    pub fn random() -> io::Result<Self> {
        let mut meta = Self {
            nonce: [0; 16],
            obfs: [0; 32],
        };
        fill_random(&mut meta.nonce)?;
        fill_random(&mut meta.obfs)?;
        Ok(meta)
    }

    pub fn to_hex(&self) -> (String, String) {
        (
            format!("{:032x}", u128::from_be_bytes(self.nonce)),
            self.obfs.iter().map(|b| format!("{b:02x}")).collect(),
        )
    }

    fn apply(&self, salt: &[u8], data: &mut [u8]) {
        let mut hash = Context::new(&SHA256);
        hash.update(&self.obfs);
        hash.update(salt);
        for (byte, key) in data.iter_mut().zip(hash.finish().as_ref().iter().cycle()) {
            *byte ^= *key;
        }
    }

    pub fn encode(&self, kind: PunchType) -> io::Result<Vec<u8>> {
        let mut wire = vec![0; fastrand::usize(MIN..=MAX)];
        fill_random(&mut wire)?;
        let (salt, data) = wire.split_at_mut(8);
        data[..8].copy_from_slice(MAGIC);
        data[8] = kind as u8;
        data[9..25].copy_from_slice(&self.nonce);
        self.apply(salt, data);
        Ok(wire)
    }

    pub fn decode(&self, wire: &[u8]) -> Option<PunchType> {
        if !(MIN..=MAX).contains(&wire.len()) {
            return None;
        }
        let mut data = [0; 25];
        data.copy_from_slice(&wire[8..MIN]);
        self.apply(&wire[..8], &mut data);
        if &data[..8] != MAGIC || !bool::from(data[9..].ct_eq(&self.nonce)) {
            return None;
        }
        match data[8] {
            1 => Some(PunchType::Hello),
            2 => Some(PunchType::Ack),
            _ => None,
        }
    }
}

pub(super) struct Attempt {
    pub meta: PunchMetadata,
    pub peers: Vec<SocketAddr>,
    pub deadline: Instant,
    pub done: bool,
}

impl Attempt {
    pub(super) fn new(meta: PunchMetadata, peers: Vec<SocketAddr>) -> Self {
        Self {
            meta,
            peers,
            deadline: Instant::now() + TIMEOUT,
            done: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_punch_header_padding_bounds_and_wrong_nonce() {
        let nonce = "00112233445566778899aabbccddeeff";
        let meta = PunchMetadata::from_hex(nonce, &nonce.repeat(2)).unwrap();
        let wrong = PunchMetadata::from_hex(&"00".repeat(16), &nonce.repeat(2)).unwrap();
        // Go EncodePunchPacket; random padding omitted (0 bytes is legal).
        let wire = hex::<33>("b9dfcc31059126218f33a6a25b3df05905c5180f34597254c079dca7cf08ccc61e")
            .unwrap();
        assert_eq!(meta.decode(&wire), Some(PunchType::Hello));
        assert_eq!(wrong.decode(&wire), None);
        for len in 0..MIN {
            assert!(meta.decode(&wire[..len]).is_none());
        }
        let mut data = wire.to_vec();
        data.resize(MAX, 0);
        assert_eq!(meta.decode(&data), Some(PunchType::Hello));
        data.push(0);
        assert!(meta.decode(&data).is_none());
        for kind in [PunchType::Hello, PunchType::Ack] {
            let mut wire = meta.encode(kind).unwrap();
            assert_eq!(meta.decode(&wire), Some(kind));
            wire[16] ^= 0x80;
            assert!(meta.decode(&wire).is_none());
        }
        assert!(PunchMetadata::from_hex("😄", "").is_err());
    }
}
