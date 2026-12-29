use ring::{aead, hkdf};

use super::{Detection, MAX_PREFIX, tls::client_hello};

const DRAFT29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];
const V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Inspect client Initial packets coalesced in one UDP datagram. Initial
/// protection uses keys publicly derivable from the destination connection ID
/// (RFC 9001 §5.2 and RFC 9369); no TLS session keys are used.
pub fn sniff_quic(datagram: &[u8]) -> Detection {
    if datagram.len() > MAX_PREFIX {
        return Detection::NotMatched;
    }
    detect(datagram).unwrap_or(Detection::NotMatched)
}

fn detect(mut packets: &[u8]) -> Option<Detection> {
    let mut crypto = Crypto::default();
    let mut connection = None;
    // Bound the number of authentication operations independently of bytes.
    for _ in 0..16 {
        let Some((&first, mut rest)) = packets.split_first() else {
            break;
        };
        if first & 0xc0 != 0xc0 {
            break;
        }
        let version = u32::from_be_bytes(rest.split_off(..4)?.try_into().ok()?);
        let (initial_type, retry_type, salt, labels) = match version {
            0xff00_001d => (0, 3, &DRAFT29, Labels::V1),
            1 => (0, 3, &V1, Labels::V1),
            0x6b33_43cf => (1, 0, &V2, Labels::V2),
            _ => return None,
        };
        let packet_type = (first & 0x30) >> 4;
        if packet_type == retry_type {
            break;
        }
        let dcid = connection_id(&mut rest)?;
        connection_id(&mut rest)?;
        if packet_type == initial_type {
            let token_len = varint(&mut rest)?;
            rest.split_off(..token_len)?;
        }
        let payload_len = varint(&mut rest)?;
        let offset = packets.len() - rest.len();
        let payload = rest.split_off(..payload_len)?;
        let packet = packets.get(..offset + payload.len())?;
        packets = &rest[rest.iter().take_while(|&&byte| byte == 0).count()..];
        if packet_type != initial_type {
            continue;
        }
        if connection.is_some_and(|prior| prior != (version, dcid)) {
            return None;
        }
        connection = Some((version, dcid));
        let mut wire = packet.to_vec();
        let plaintext = open_initial(&mut wire, offset, salt, dcid, labels)?;
        read_frames(plaintext, &mut crypto)?;
        let result = client_hello(crypto.contiguous(), "quic");
        if result != Detection::NeedMore {
            return Some(result);
        }
    }
    connection.map(|_| Detection::NeedMore)
}

fn connection_id<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&len, rest) = bytes.split_first()?;
    *bytes = rest;
    (len <= 20).then_some(())?;
    bytes.split_off(..usize::from(len))
}

fn varint(bytes: &mut &[u8]) -> Option<usize> {
    let first = *bytes.first()?;
    let value = bytes.split_off(..(1 << (first >> 6)))?;
    let number = value[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |n, &b| (n << 8) | u64::from(b));
    // Initial inspection does not need packet numbers, offsets or sizes > 64 KiB.
    Some(usize::from(u16::try_from(number).ok()?))
}

#[derive(Clone, Copy)]
enum Labels {
    V1,
    V2,
}

fn open_initial<'a>(
    wire: &'a mut [u8],
    offset: usize,
    salt: &[u8],
    dcid: &[u8],
    labels: Labels,
) -> Option<&'a [u8]> {
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
    let client = expand::<32>(&initial, b"client in")?;
    let secret = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client);
    let (hp_label, key_label, iv_label): (&[u8], &[u8], &[u8]) = match labels {
        Labels::V1 => (b"quic hp", b"quic key", b"quic iv"),
        Labels::V2 => (b"quicv2 hp", b"quicv2 key", b"quicv2 iv"),
    };
    let hp = aead::quic::HeaderProtectionKey::new(
        &aead::quic::AES_128,
        &expand::<16>(&secret, hp_label)?,
    )
    .ok()?;
    let mask = hp.new_mask(wire.get(offset + 4..offset + 20)?).ok()?;
    wire[0] ^= mask[0] & 0x0f;
    if wire[0] & 0x0c != 0 {
        return None;
    }
    let pn_len = usize::from(wire[0] & 3) + 1;
    let (header, ciphertext) = wire.split_at_mut(offset + pn_len);
    let mut nonce = expand::<12>(&secret, iv_label)?;
    // Like Go, decode the truncated packet number directly for the first flight.
    for ((pn, mask), iv) in header[offset..]
        .iter_mut()
        .zip(&mask[1..])
        .zip(&mut nonce[12 - pn_len..])
    {
        *pn ^= mask;
        *iv ^= *pn;
    }
    let key = aead::UnboundKey::new(&aead::AES_128_GCM, &expand::<16>(&secret, key_label)?).ok()?;
    aead::LessSafeKey::new(key)
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(header),
            ciphertext,
        )
        .ok()
        .map(|bytes| &*bytes)
}

struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand<const N: usize>(secret: &hkdf::Prk, label: &[u8]) -> Option<[u8; N]> {
    let len = u16::try_from(N).ok()?.to_be_bytes();
    let label_len = [u8::try_from(6 + label.len()).ok()?];
    let info: &[&[u8]] = &[&len, &label_len, b"tls13 ", label, &[0]];
    let mut key = [0; N];
    secret.expand(info, KeyLen(N)).ok()?.fill(&mut key).ok()?;
    Some(key)
}

#[derive(Default)]
struct Crypto {
    data: Vec<u8>,
    present: Vec<bool>,
    contiguous: usize,
}

impl Crypto {
    fn insert(&mut self, offset: usize, fragment: &[u8]) -> Option<()> {
        let end = offset + fragment.len();
        if end > MAX_PREFIX {
            return None;
        }
        if end > self.data.len() {
            self.data.resize(end, 0);
            self.present.resize(end, false);
        }
        for (index, &byte) in (offset..end).zip(fragment) {
            if self.present[index] && self.data[index] != byte {
                return None;
            }
            self.data[index] = byte;
            self.present[index] = true;
        }
        self.contiguous += self.present[self.contiguous..]
            .iter()
            .take_while(|&&value| value)
            .count();
        Some(())
    }

    fn contiguous(&self) -> &[u8] {
        &self.data[..self.contiguous]
    }
}

fn read_frames(mut bytes: &[u8], crypto: &mut Crypto) -> Option<()> {
    while !bytes.is_empty() {
        match varint(&mut bytes)? {
            0 | 1 => {} // PADDING, PING
            kind @ (2 | 3) => {
                varint(&mut bytes)?; // Largest Acknowledged
                varint(&mut bytes)?; // ACK Delay
                let ranges = varint(&mut bytes)?;
                let ecn = if kind == 3 { 3 } else { 0 };
                for _ in 0..(1 + ranges * 2 + ecn) {
                    varint(&mut bytes)?;
                }
            }
            6 => {
                let offset = varint(&mut bytes)?;
                let length = varint(&mut bytes)?;
                crypto.insert(offset, bytes.split_off(..length)?)?;
            }
            0x1c => {
                varint(&mut bytes)?; // Error Code
                varint(&mut bytes)?; // Frame Type
                let length = varint(&mut bytes)?;
                bytes.split_off(..length)?;
            }
            _ => return None,
        }
    }
    Some(())
}
