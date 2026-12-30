//! STUN over UDP, shared by REALM discovery and TURN (RFC 5389/5766).
//! Lengths cover padded attributes; MESSAGE-INTEGRITY covers the prefix
//! with the header length adjusted to end just after the integrity TLV.

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use ring::hmac;
use subtle::ConstantTimeEq;
use xrustcore_util::fill_random;

const COOKIE: [u8; 4] = 0x2112_a442u32.to_be_bytes();
const CRC_MASK: u32 = 0x5354_554e;
const HEADER: usize = 20;
const INTEGRITY: u16 = 0x0008;
const FINGERPRINT: u16 = 0x8028;
pub(super) const MAPPED: u16 = 1;
pub(super) const XOR_MAPPED: u16 = 0x20;
pub(super) const BINDING: u16 = 1;
pub(super) const SUCCESS: u16 = 0x100;
pub(super) const ERROR: u16 = 0x110;
pub(super) type Id = [u8; 12];

pub(super) struct Builder(Vec<u8>);

impl Builder {
    pub(super) fn new(kind: u16) -> io::Result<Self> {
        let mut id = [0; 12];
        fill_random(&mut id)?;
        Ok(Self::with_id(kind, id))
    }

    pub(super) fn with_id(kind: u16, id: Id) -> Self {
        let mut wire = Vec::with_capacity(128);
        wire.extend(kind.to_be_bytes());
        wire.extend([0; 2]);
        wire.extend(COOKIE);
        wire.extend(id);
        Self(wire)
    }

    pub(super) fn id(&self) -> Id {
        std::array::from_fn(|i| self.0[8 + i])
    }

    pub(super) fn add(&mut self, ty: u16, value: &[u8]) -> io::Result<()> {
        let size = u16::try_from(value.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let padded = value.len().next_multiple_of(4);
        let length = u16::try_from(self.0.len() + 4 + padded - HEADER)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        self.0[2..4].copy_from_slice(&length.to_be_bytes());
        self.0.extend(ty.to_be_bytes());
        self.0.extend(size.to_be_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(HEADER + length as usize, 0);
        Ok(())
    }

    pub(super) fn address(&mut self, ty: u16, addr: SocketAddr) -> io::Result<()> {
        let mut value = [0; 20];
        value[2..4].copy_from_slice(&addr.port().to_be_bytes());
        let end = match addr.ip() {
            IpAddr::V4(v) => {
                value[1] = 1;
                value[4..8].copy_from_slice(&v.octets());
                8
            }
            IpAddr::V6(v) => {
                value[1] = 2;
                value[4..].copy_from_slice(&v.octets());
                20
            }
        };
        if ty != MAPPED {
            xor_address(&mut value[..end], &self.0);
        }
        self.add(ty, &value[..end])
    }

    pub(super) fn finish(
        mut self,
        key: Option<&hmac::Key>,
        fingerprint: bool,
    ) -> io::Result<Vec<u8>> {
        if let Some(key) = key {
            let pos = self.0.len();
            self.add(INTEGRITY, &[0; 20])?;
            let mac = hmac::sign(key, &self.0[..pos]);
            self.0[pos + 4..].copy_from_slice(mac.as_ref());
        }
        if fingerprint {
            let pos = self.0.len();
            self.add(FINGERPRINT, &[0; 4])?;
            let crc = crc32fast::hash(&self.0[..pos]) ^ CRC_MASK;
            self.0[pos + 4..].copy_from_slice(&crc.to_be_bytes());
        }
        Ok(self.0)
    }
}

fn xor_address(value: &mut [u8], header: &[u8]) {
    value[2] ^= COOKIE[0];
    value[3] ^= COOKIE[1];
    for (b, k) in value[4..].iter_mut().zip(&header[4..20]) {
        *b ^= *k;
    }
}

pub(super) struct Message<'a> {
    pub kind: u16,
    pub id: Id,
    wire: &'a [u8],
    integrity: Option<usize>,
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

impl<'a> Message<'a> {
    pub(super) fn parse(wire: &'a [u8]) -> Option<Self> {
        if wire.len() < HEADER
            || wire[0] & 0xc0 != 0
            || wire[4..8] != COOKIE
            || HEADER + be16(&wire[2..]) as usize != wire.len()
        {
            return None;
        }
        let mut pos = HEADER;
        let mut integrity = None;
        while pos < wire.len() {
            let header = wire.get(pos..pos + 4)?;
            let ty = be16(header);
            let len = be16(&header[2..]) as usize;
            let end = pos + 4 + len.next_multiple_of(4);
            if end > wire.len() || (integrity.is_some() && ty != FINGERPRINT) {
                return None;
            }
            if ty == FINGERPRINT {
                if len != 4
                    || end != wire.len()
                    || (crc32fast::hash(&wire[..pos]) ^ CRC_MASK).to_be_bytes()
                        != wire[pos + 4..end]
                {
                    return None;
                }
            } else if ty == INTEGRITY {
                if len != 20 {
                    return None;
                }
                integrity = Some(pos);
            }
            pos = end;
        }
        Some(Self {
            kind: be16(wire),
            id: wire[8..20].try_into().ok()?,
            wire,
            integrity,
        })
    }

    pub(super) fn get(&self, ty: u16) -> Option<&'a [u8]> {
        // parse() validated all attribute lengths and aligned boundaries.
        let mut attrs = &self.wire[HEADER..];
        while !attrs.is_empty() {
            let len = be16(&attrs[2..]) as usize;
            if be16(attrs) == ty {
                return Some(&attrs[4..4 + len]);
            }
            attrs = &attrs[4 + len.next_multiple_of(4)..];
        }
        None
    }

    pub(super) fn authenticated(&self, key: &hmac::Key) -> bool {
        let Some(pos) = self.integrity else {
            return false;
        };
        let mut mac = hmac::Context::with_key(key);
        mac.update(&self.wire[..2]);
        mac.update(&((pos + 24 - HEADER) as u16).to_be_bytes());
        mac.update(&self.wire[4..pos]);
        mac.sign()
            .as_ref()
            .ct_eq(&self.wire[pos + 4..pos + 24])
            .into()
    }

    pub(super) fn address(&self, ty: u16) -> Option<SocketAddr> {
        let v = self.get(ty)?;
        if !matches!((v.get(1)?, v.len()), (1, 8) | (2, 20)) || v[0] != 0 {
            return None;
        }
        let mut plain = [0; 20];
        plain[..v.len()].copy_from_slice(v);
        if ty != MAPPED {
            xor_address(&mut plain[..v.len()], self.wire);
        }
        let port = be16(&plain[2..]);
        let ip = if v[1] == 1 {
            IpAddr::from(<[u8; 4]>::try_from(&plain[4..8]).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&plain[4..]).ok()?).to_canonical()
        };
        (port != 0 && !ip.is_unspecified()).then_some(SocketAddr::new(ip, port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5769_ipv4_binding_response_and_truncations() {
        let mut wire = *b"\x01\x01\x00\x3c\x21\x12\xa4\x42\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae\
            \x80\x22\x00\x0btest vector \x00\x20\x00\x08\x00\x01\xa1\x47\xe1\x12\xa6\x43\
            \x00\x08\x00\x14\x2b\x91\xf5\x99\xfd\x9e\x90\xc3\x8c\x74\x89\xf9\x2a\xf9\xba\x53\xf0\x6b\xe7\xd7\
            \x80\x28\x00\x04\xc0\x7d\x4c\x96";
        let m = Message::parse(&wire).unwrap();
        assert_eq!(
            m.address(XOR_MAPPED).unwrap(),
            "192.0.2.1:32853".parse().unwrap()
        );
        let key = hmac::Key::new(
            hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            b"VOkJxbRl1RmTxUk/WvJxBt",
        );
        assert!(m.authenticated(&key));
        for i in 0..wire.len() {
            assert!(Message::parse(&wire[..i]).is_none());
            wire[i] ^= 1;
            assert!(Message::parse(&wire).is_none());
            wire[i] ^= 1;
        }
    }

    #[test]
    fn ipv6_and_malformed_attributes() {
        let addr = "[2001:db8::17]:443".parse().unwrap();
        let mut b = Builder::new(SUCCESS | BINDING).unwrap();
        b.address(XOR_MAPPED, addr).unwrap();
        let mut wire = b.finish(None, false).unwrap();
        assert_eq!(
            Message::parse(&wire).unwrap().address(XOR_MAPPED),
            Some(addr)
        );
        let mut rng = fastrand::Rng::with_seed(19);
        for _ in 0..4096 {
            rng.fill(&mut wire[20..]);
            wire[20..22].copy_from_slice(&XOR_MAPPED.to_be_bytes());
            wire[22..24].copy_from_slice(&rng.u16(..26).to_be_bytes());
            if let Some(m) = Message::parse(&wire) {
                let _ = m.address(XOR_MAPPED);
                let _ = m.get(0xffff);
            }
        }
    }
}
