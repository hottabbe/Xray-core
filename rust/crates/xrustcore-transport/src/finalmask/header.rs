//! A contiguous group of Go HeaderConn masks. On write
//! apply them in config order, each around the previous result. Go reverses
//! the list in NewFinalMask, then walks it backwards in headerManagerConn.

use std::{
    io,
    sync::atomic::{AtomicU32, Ordering},
};

use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    digest,
};
use xrustcore_proto::{
    Name, TypedMessage,
    xray::transport::internet::finalmask::mkcp::{aes128gcm, header, original},
};
use xrustcore_util::fill_random;

use super::{UDP_SIZE, proto::salamander, salamander::Salamander, unpack};
use crate::TransportError::{self, InvalidConfig, UnsupportedSetting};

const NONCE: usize = 12;
const TAG: usize = 16;

pub(crate) struct Headers {
    layers: Vec<Layer>,
    pub(super) prefix: usize,
    pub(super) overhead: usize,
    sequence: AtomicU32,
}

enum Layer {
    Original,
    Aes(Box<LessSafeKey>),
    Header(Header),
    Salamander(Salamander),
}

impl Layer {
    fn prefix(&self) -> usize {
        match self {
            Self::Original => 6,
            Self::Aes(_) => NONCE,
            Self::Header(header) => header.size(),
            Self::Salamander(_) => 8,
        }
    }
}

impl Headers {
    pub(super) fn supports(m: &TypedMessage) -> bool {
        m.r#type == original::Config::full_name()
            || m.r#type == aes128gcm::Config::full_name()
            || m.r#type == header::Config::full_name()
            || m.r#type == salamander::Config::full_name()
    }

    pub(crate) fn parse(messages: &[TypedMessage]) -> Result<Self, TransportError> {
        let mut layers = Vec::new();
        let mut prefix = 0;
        let mut tags = 0;
        for msg in messages {
            let layer = if msg.r#type == original::Config::full_name() {
                unpack::<original::Config>(msg)?;
                Layer::Original
            } else if msg.r#type == aes128gcm::Config::full_name() {
                let cfg: aes128gcm::Config = unpack(msg)?;
                let hash = digest::digest(&digest::SHA256, cfg.password.as_bytes());
                let key = UnboundKey::new(&aead::AES_128_GCM, &hash.as_ref()[..16])
                    .map_err(|_| InvalidConfig("invalid mKCP AES key"))?;
                tags += TAG;
                Layer::Aes(Box::new(LessSafeKey::new(key)))
            } else if msg.r#type == header::Config::full_name() {
                Layer::Header(Header::parse(unpack(msg)?)?)
            } else if msg.r#type == salamander::Config::full_name() {
                let cfg: salamander::Config = unpack(msg)?;
                Layer::Salamander(Salamander::new(&cfg.password)?)
            } else {
                return Err(UnsupportedSetting("mKCP UDP mask"));
            };
            prefix += layer.prefix();
            layers.push(layer);
        }
        Ok(Self {
            layers,
            prefix,
            overhead: prefix + tags,
            sequence: AtomicU32::new(0),
        })
    }

    pub(crate) fn seal(&self, packet: &mut Vec<u8>) -> io::Result<()> {
        if packet.len() + self.overhead > UDP_SIZE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        packet.resize(packet.len() + self.prefix, 0);
        packet.rotate_right(self.prefix);
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let mut offset = self.prefix;
        for layer in &self.layers {
            let end = offset;
            offset -= layer.prefix();
            match layer {
                Layer::Original => {
                    let p = &mut packet[offset..];
                    let len = (p.len() - 6) as u16;
                    p[4..6].copy_from_slice(&len.to_be_bytes());
                    let hash = checksum(&p[4..]);
                    p[..4].copy_from_slice(&hash.to_be_bytes());
                    for i in 4..p.len() {
                        p[i] ^= p[i - 4];
                    }
                }
                Layer::Aes(key) => {
                    let mut nonce = [0; NONCE];
                    fill_random(&mut nonce)?;
                    packet[offset..end].copy_from_slice(&nonce);
                    let tag = key
                        .seal_in_place_separate_tag(
                            Nonce::assume_unique_for_key(nonce),
                            Aad::empty(),
                            &mut packet[end..],
                        )
                        .map_err(|_| io::Error::other("mKCP packet encryption failed"))?;
                    packet.extend_from_slice(tag.as_ref());
                }
                Layer::Header(header) => header.write(&mut packet[offset..end], sequence),
                Layer::Salamander(s) => s.seal(&mut packet[offset..])?,
            }
        }
        Ok(())
    }

    pub(crate) fn open<'a>(&self, mut packet: &'a mut [u8]) -> Option<&'a [u8]> {
        if packet.len() > UDP_SIZE {
            return None;
        }
        for layer in self.layers.iter().rev() {
            if packet.len() < layer.prefix() {
                return None;
            }
            match layer {
                Layer::Original => {
                    for i in (4..packet.len()).rev() {
                        packet[i] ^= packet[i - 4];
                    }
                    if packet[..4] != checksum(&packet[4..]).to_be_bytes()
                        || packet[4..6] != ((packet.len() - 6) as u16).to_be_bytes()
                    {
                        return None;
                    }
                    packet = &mut packet[6..];
                }
                Layer::Aes(key) => {
                    let (nonce, body) = packet.split_at_mut(NONCE);
                    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
                    packet = key.open_in_place(nonce, Aad::empty(), body).ok()?;
                }
                Layer::Header(header) => {
                    let (prefix, body) = packet.split_at_mut(header.size());
                    if !header.matches(prefix) {
                        return None;
                    }
                    packet = body;
                }
                Layer::Salamander(s) => packet = s.open(packet)?,
            }
        }
        Some(packet)
    }
}

// original.simple: FNV-1a over the length and plaintext, then chained XOR.
fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(0x01000193)
    })
}

enum Header {
    Dns(Vec<u8>),
    Dtls,
    Srtp,
    Utp,
    Wechat,
    Wireguard,
}

impl Header {
    fn parse(config: header::Config) -> Result<Self, TransportError> {
        Ok(match config.id {
            0 => Self::Dns(dns(&config.domain)?),
            1 => Self::Dtls,
            2 => Self::Srtp,
            3 => Self::Utp,
            4 => Self::Wechat,
            5 => Self::Wireguard,
            _ => return Err(InvalidConfig("invalid mKCP header ID")),
        })
    }

    fn size(&self) -> usize {
        match self {
            Self::Dns(bytes) => bytes.len(),
            Self::Dtls | Self::Wechat => 13,
            Self::Srtp | Self::Utp | Self::Wireguard => 4,
        }
    }

    fn write(&self, b: &mut [u8], sequence: u32) {
        // seal() already zeroed the header, including uTP's four zero bytes.
        match self {
            Self::Dns(bytes) => {
                b.copy_from_slice(bytes);
                b[..2].copy_from_slice(&fastrand::u16(..).to_be_bytes());
            }
            Self::Dtls => {
                b[..3].copy_from_slice(&[23, 254, 253]);
                b[7..11].copy_from_slice(&sequence.to_be_bytes());
                // Go increments a synthetic length by 17, subtracting 50 above 100.
                let len = u64::from(sequence) * 17;
                b[12] = if len <= 100 {
                    len
                } else {
                    51 + (len - 51) % 50
                } as u8;
            }
            Self::Srtp => b[2..].copy_from_slice(&(sequence.wrapping_add(1) as u16).to_be_bytes()),
            Self::Utp => {}
            Self::Wechat => {
                b[..2].copy_from_slice(&[0xa1, 8]);
                b[2..6].copy_from_slice(&sequence.wrapping_add(1).to_be_bytes());
                b[6..].copy_from_slice(&[0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Self::Wireguard => b[0] = 4,
        }
    }

    fn matches(&self, b: &[u8]) -> bool {
        match self {
            Self::Dns(bytes) => b[2..] == bytes[2..],
            Self::Dtls => b[..7] == [23, 254, 253, 0, 0, 0, 0],
            Self::Srtp => b[..2] == [0, 0],
            Self::Utp => b == [0; 4],
            Self::Wechat => {
                b[..2] == [0xa1, 8] && b[6..] == [0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]
            }
            Self::Wireguard => b == [4, 0, 0, 0],
        }
    }
}

fn dns(domain: &str) -> Result<Vec<u8>, TransportError> {
    let mut bytes = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let mut label = bytes.len();
    bytes.push(0);
    let mut escaped = false;
    for b in domain.bytes().chain(std::iter::once(b'.')) {
        if !escaped && b == b'\\' {
            escaped = true;
            continue;
        }
        if !escaped && b == b'.' {
            label = bytes.len();
            bytes.push(0);
        } else {
            if bytes[label] == 63 {
                return Err(InvalidConfig("mKCP DNS label exceeds 63 bytes"));
            }
            bytes[label] += 1;
            bytes.push(b);
        }
        escaped = false;
        if bytes.len() > 12 + 256 {
            return Err(InvalidConfig("mKCP DNS name too long"));
        }
    }
    if bytes.len() != label + 1 {
        return Err(InvalidConfig("invalid mKCP DNS escape"));
    }
    bytes.extend_from_slice(&[0, 1, 0, 1]);
    Ok(bytes)
}
