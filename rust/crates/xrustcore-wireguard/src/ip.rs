use std::{net::IpAddr, str::FromStr};

use crate::{Error, PublicKey, Result};

/// Host bits are retained for local interface addresses and ignored in routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    address: IpAddr,
    bits: u8,
}

impl Prefix {
    pub fn new(address: IpAddr, bits: u8) -> Result<Self> {
        if bits > if address.is_ipv4() { 32 } else { 128 } {
            return Err(Error::Config("invalid prefix length"));
        }
        Ok(Self { address, bits })
    }

    pub fn address(self) -> IpAddr {
        self.address
    }

    pub fn bits(self) -> u8 {
        self.bits
    }

    pub(crate) fn network(self) -> Self {
        let address = match self.address {
            IpAddr::V4(ip) => IpAddr::V4(
                (ip.to_bits() & u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0))
                    .into(),
            ),
            IpAddr::V6(ip) => IpAddr::V6(
                (ip.to_bits()
                    & u128::MAX
                        .checked_shl(128 - u32::from(self.bits))
                        .unwrap_or(0))
                .into(),
            ),
        };
        Self { address, ..self }
    }
}

impl FromStr for Prefix {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let invalid = Error::Config("expected IPv4 or IPv6 CIDR");
        let (ip, bits) = s.split_once('/').ok_or(invalid)?;
        if !bits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid);
        }
        Self::new(
            ip.parse().map_err(|_| invalid)?,
            bits.parse().map_err(|_| invalid)?,
        )
    }
}

/// A compressed binary trie per address family. At most two nodes per route.
/// The last insertion wins on an exact prefix tie, as in wireguard-go.
#[derive(Default)]
pub struct AllowedIps {
    roots: [Option<Box<Node>>; 2],
}

struct Node {
    address: u128,
    bits: u8,
    peer: Option<PublicKey>,
    children: [Option<Box<Node>>; 2],
}

fn address_bits(ip: IpAddr) -> (usize, u128) {
    match ip {
        IpAddr::V4(v4) => (0, u128::from(v4.to_bits()) << 96),
        IpAddr::V6(v6) => (1, v6.to_bits()),
    }
}

fn branch(address: u128, depth: u8) -> usize {
    ((address >> (127 - depth)) & 1) as usize
}

impl AllowedIps {
    pub(crate) fn exact(&self, prefix: Prefix) -> Option<PublicKey> {
        let (family, address) = address_bits(prefix.address);
        let mut current = self.roots[family].as_deref();
        while let Some(node) = current {
            if node.bits > prefix.bits
                || (node.address ^ address).leading_zeros() < u32::from(node.bits)
            {
                break;
            }
            if node.bits == prefix.bits {
                return node.peer;
            }
            current = node.children[branch(address, node.bits)].as_deref();
        }
        None
    }

    pub(crate) fn remove(&mut self, prefix: Prefix, peer: PublicKey) {
        fn remove_at(slot: &mut Option<Box<Node>>, address: u128, bits: u8, peer: PublicKey) {
            let Some(node) = slot else { return };
            if node.bits > bits || (node.address ^ address).leading_zeros() < u32::from(node.bits) {
                return;
            }
            if node.bits == bits {
                if node.peer != Some(peer) {
                    return;
                }
                node.peer = None;
            } else {
                remove_at(
                    &mut node.children[branch(address, node.bits)],
                    address,
                    bits,
                    peer,
                );
            }
            if node.peer.is_none() {
                match &mut node.children {
                    [None, child] | [child, None] => *slot = child.take(),
                    _ => {}
                }
            }
        }

        let (family, address) = address_bits(prefix.address);
        remove_at(&mut self.roots[family], address, prefix.bits, peer);
    }

    pub fn insert(&mut self, prefix: Prefix, peer: PublicKey) {
        let (family, address) = address_bits(prefix.address);
        let mut slot = &mut self.roots[family];
        let bits = prefix.bits;
        while let Some(node) = slot.as_ref() {
            let common = ((node.address ^ address).leading_zeros() as u8).min(bits);
            if common < node.bits {
                let old = branch(node.address, common);
                let mut parent = Node {
                    address,
                    bits: common,
                    peer: None,
                    children: [None, None],
                };
                parent.children[old] = slot.take();
                *slot = Some(Box::new(parent));
            }
            let node = slot.as_mut().expect("occupied trie slot");
            if node.bits == bits {
                node.peer = Some(peer);
                return;
            }
            slot = &mut node.children[branch(address, node.bits)];
        }
        *slot = Some(Box::new(Node {
            address,
            bits,
            peer: Some(peer),
            children: [None, None],
        }));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<PublicKey> {
        let (family, address) = address_bits(ip);
        let mut current = self.roots[family].as_deref();
        let mut best = None;
        while let Some(node) = current {
            if (node.address ^ address).leading_zeros() < u32::from(node.bits) {
                break;
            }
            best = node.peer.or(best);
            if node.bits == 128 {
                break;
            }
            current = node.children[branch(address, node.bits)].as_deref();
        }
        best
    }
}

pub(crate) struct IpPacket {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    pub(crate) len: usize,
}

/// Read the source and destination of an exact, unpadded IP packet.
pub fn packet_addresses(data: &[u8]) -> Result<(IpAddr, IpAddr)> {
    let ip = IpPacket::parse(data)?;
    if ip.len != data.len() {
        return Err(Error::Ip);
    }
    Ok((ip.source, ip.destination))
}

impl IpPacket {
    /// Validate the IP envelope, leaving L4, fragmentation and checksums to TUN.
    pub(crate) fn parse(data: &[u8]) -> Result<Self> {
        let packet = match data.first().map(|b| b >> 4) {
            Some(4) if data.len() >= 20 => {
                let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
                let header = usize::from(data[0] & 15) * 4;
                if header < 20 || header > len {
                    return Err(Error::Ip);
                }
                Self {
                    source: IpAddr::from(*data[12..].first_chunk::<4>().ok_or(Error::Ip)?),
                    destination: IpAddr::from(*data[16..].first_chunk::<4>().ok_or(Error::Ip)?),
                    len,
                }
            }
            Some(6) if data.len() >= 40 => Self {
                source: IpAddr::from(*data[8..].first_chunk::<16>().ok_or(Error::Ip)?),
                destination: IpAddr::from(*data[24..].first_chunk::<16>().ok_or(Error::Ip)?),
                len: 40 + usize::from(u16::from_be_bytes([data[4], data[5]])),
            },
            _ => return Err(Error::Ip),
        };
        if packet.len > data.len() {
            return Err(Error::Ip);
        }
        Ok(packet)
    }
}
