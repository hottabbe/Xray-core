//! Xray `transport/internet/kcp/segment.go`. Unlike IKCP, the conversation is
//! 16 bits, all integers are big-endian and one ACK carries a list of numbers.

use bytes::{BufMut, Bytes};

pub(super) const DATA_HEADER: usize = 18;
const ACK_HEADER: usize = 17;
const MAX_ACKS: usize = 128;
const CLOSE: u8 = 1;

pub(super) fn ack_limit(mtu: usize) -> usize {
    ((mtu - ACK_HEADER) / 4).min(MAX_ACKS)
}

#[derive(Debug, PartialEq)]
pub(super) enum Segment {
    Data {
        timestamp: u32,
        number: u32,
        sending_next: u32,
        payload: Bytes,
    },
    Ack {
        window: u32,
        next: u32,
        timestamp: u32,
        numbers: Vec<u32>,
    },
    Command {
        terminate: bool,
        close: bool,
        sending_next: u32,
        next: u32,
        rto: u32,
    },
}

impl Segment {
    pub(super) fn can_open(&self, window: u32) -> bool {
        match self {
            Self::Data {
                sending_next: 0,
                number,
                ..
            } => *number < window,
            Self::Command {
                terminate: false,
                close: false,
                sending_next: 0,
                next: 0,
                ..
            } => true,
            _ => false,
        }
    }

    pub(super) fn encode(&self, conv: u16, dst: &mut Vec<u8>) {
        dst.put_u16(conv);
        match *self {
            Self::Data {
                timestamp,
                number,
                sending_next,
                ref payload,
            } => {
                dst.put_u8(1);
                dst.put_u8(0);
                dst.put_u32(timestamp);
                dst.put_u32(number);
                dst.put_u32(sending_next);
                dst.put_u16(payload.len() as u16);
                dst.extend_from_slice(payload);
            }
            Self::Ack {
                window,
                next,
                timestamp,
                ref numbers,
            } => {
                dst.put_u8(0);
                dst.put_u8(0);
                dst.put_u32(window);
                dst.put_u32(next);
                dst.put_u32(timestamp);
                dst.put_u8(numbers.len() as u8);
                for &number in numbers {
                    dst.put_u32(number);
                }
            }
            Self::Command {
                terminate,
                close,
                sending_next,
                next,
                rto,
            } => {
                dst.put_u8(if terminate { 2 } else { 3 });
                dst.put_u8(u8::from(close));
                dst.put_u32(sending_next);
                dst.put_u32(next);
                dst.put_u32(rto);
            }
        }
    }
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(*bytes)
}

fn word(input: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(take(input)?))
}

/// Validate the whole datagram before admitting a session or acting on an ACK.
/// Go may set CLOSE on DATA/ACK while it still has bytes to retransmit: only
/// TERMINATE is an end-of-stream marker.
pub(super) fn decode(mut input: &[u8]) -> Option<(u16, Vec<Segment>)> {
    let conv = u16::from_be_bytes(*input.first_chunk()?);
    let mut segments = Vec::new();
    while !input.is_empty() {
        let [hi, lo, cmd, option] = take(&mut input)?;
        if u16::from_be_bytes([hi, lo]) != conv || option & !CLOSE != 0 {
            return None;
        }
        let (a, b, c) = (word(&mut input)?, word(&mut input)?, word(&mut input)?);
        segments.push(match cmd {
            0 => {
                let count = usize::from(*input.split_off_first()?);
                if count > MAX_ACKS || input.len() < count * 4 {
                    return None;
                }
                let mut numbers = Vec::with_capacity(count);
                for _ in 0..count {
                    numbers.push(word(&mut input)?);
                }
                Segment::Ack {
                    window: a,
                    next: b,
                    timestamp: c,
                    numbers,
                }
            }
            1 => {
                let len = usize::from(u16::from_be_bytes(take(&mut input)?));
                if len == 0 {
                    return None;
                }
                Segment::Data {
                    timestamp: a,
                    number: b,
                    sending_next: c,
                    payload: Bytes::copy_from_slice(input.split_off(..len)?),
                }
            }
            2 | 3 => Segment::Command {
                terminate: cmd == 2,
                close: option == CLOSE,
                sending_next: a,
                next: b,
                rto: c,
            },
            _ => return None,
        });
    }
    Some((conv, segments))
}
