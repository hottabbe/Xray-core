//! Strict, allocation-free WireGuard framing. These views do not authenticate
//! anything. The device applies Xray's reserved-byte mapping outside this codec.

use crate::{Error, PublicKey, Result};

pub const INITIATION: usize = 148;
pub const RESPONSE: usize = 92;
pub const COOKIE_REPLY: usize = 64;
pub const TRANSPORT_OVERHEAD: usize = 32;
pub const MAX_MESSAGE: usize = u16::MAX as usize;
pub const MAX_CONTENT: usize = MAX_MESSAGE - TRANSPORT_OVERHEAD;

#[derive(Debug, PartialEq, Eq)]
pub struct Initiation<'a> {
    pub sender: u32,
    pub ephemeral: PublicKey,
    pub encrypted_static: &'a [u8; 48],
    pub timestamp: &'a [u8; 28],
    pub macs: &'a [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Response<'a> {
    pub sender: u32,
    pub receiver: u32,
    pub ephemeral: PublicKey,
    pub empty: &'a [u8; 16],
    pub macs: &'a [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct CookieReply<'a> {
    pub receiver: u32,
    pub nonce: &'a [u8; 24],
    pub cookie: &'a [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Transport<'a> {
    pub receiver: u32,
    pub counter: u64,
    /// Includes the 16-byte Poly1305 tag.
    pub ciphertext: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message<'a> {
    Initiation(Initiation<'a>),
    Response(Response<'a>),
    CookieReply(CookieReply<'a>),
    Transport(Transport<'a>),
}

fn take<'a, const N: usize>(data: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (field, rest) = data.split_first_chunk().ok_or(Error::Message)?;
    *data = rest;
    Ok(field)
}

impl<'a> Message<'a> {
    pub fn parse(packet: &'a [u8]) -> Result<Self> {
        if packet.get(1..4) != Some(&[0; 3]) {
            return Err(Error::Message);
        }
        Self::parse_from_bind(packet)
    }

    // Xray's bind discards the three reserved bytes. Normalization of MAC
    // inputs is only needed for handshake messages, never for transport.
    pub(crate) fn parse_from_bind(packet: &'a [u8]) -> Result<Self> {
        let mut data = packet;
        let kind = take::<4>(&mut data)?[0];
        let index = u32::from_le_bytes(*take(&mut data)?);
        Ok(match (kind, packet.len()) {
            (1, INITIATION) => Self::Initiation(Initiation {
                sender: index,
                ephemeral: PublicKey(*take(&mut data)?),
                encrypted_static: take(&mut data)?,
                timestamp: take(&mut data)?,
                macs: take(&mut data)?,
            }),
            (2, RESPONSE) => Self::Response(Response {
                sender: index,
                receiver: u32::from_le_bytes(*take(&mut data)?),
                ephemeral: PublicKey(*take(&mut data)?),
                empty: take(&mut data)?,
                macs: take(&mut data)?,
            }),
            (3, COOKIE_REPLY) => Self::CookieReply(CookieReply {
                receiver: index,
                nonce: take(&mut data)?,
                cookie: take(&mut data)?,
            }),
            (4, TRANSPORT_OVERHEAD..=MAX_MESSAGE) => Self::Transport(Transport {
                receiver: index,
                counter: u64::from_le_bytes(*take(&mut data)?),
                ciphertext: data,
            }),
            _ => return Err(Error::Message),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = match self {
            Self::Initiation(m) => header(1, m.sender, INITIATION),
            Self::Response(m) => header(2, m.sender, RESPONSE),
            Self::CookieReply(m) => header(3, m.receiver, COOKIE_REPLY),
            Self::Transport(m) => {
                if !(16..=MAX_MESSAGE - 16).contains(&m.ciphertext.len()) {
                    return Err(Error::Message);
                }
                header(4, m.receiver, 16 + m.ciphertext.len())
            }
        };
        match self {
            Self::Initiation(m) => {
                buf.extend_from_slice(&m.ephemeral.0);
                buf.extend_from_slice(m.encrypted_static);
                buf.extend_from_slice(m.timestamp);
                buf.extend_from_slice(m.macs);
            }
            Self::Response(m) => {
                buf.extend_from_slice(&m.receiver.to_le_bytes());
                buf.extend_from_slice(&m.ephemeral.0);
                buf.extend_from_slice(m.empty);
                buf.extend_from_slice(m.macs);
            }
            Self::CookieReply(m) => {
                buf.extend_from_slice(m.nonce);
                buf.extend_from_slice(m.cookie);
            }
            Self::Transport(m) => {
                buf.extend_from_slice(&m.counter.to_le_bytes());
                buf.extend_from_slice(m.ciphertext);
            }
        }
        Ok(buf)
    }
}

pub(crate) fn header(kind: u32, index: u32, size: usize) -> Vec<u8> {
    let mut packet = Vec::with_capacity(size);
    packet.extend_from_slice(&kind.to_le_bytes());
    packet.extend_from_slice(&index.to_le_bytes());
    packet
}
