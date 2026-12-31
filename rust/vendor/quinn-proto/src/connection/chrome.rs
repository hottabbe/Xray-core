//! ChromeParrot Initial framing (apernet/quic-go packet_packer_chaos.go).
//! The recovery queue keeps logical CRYPTO ranges, never the random wire
//! fragments. Every extra header and PING is paid for out of padding.

use std::collections::VecDeque;

use rand::{Rng, RngExt, seq::SliceRandom};

use super::{ConnectionStats, SentFrames};
use crate::{
    VarInt,
    coding::BufMutExt,
    frame::{Crypto, FrameType},
};

fn header(offset: u64, len: usize) -> usize {
    1 + VarInt(offset).size() + VarInt(len as u64).size()
}

enum Item {
    Crypto(Crypto),
    Ping,
    Padding(usize),
}

pub(super) fn write_initial(
    rng: &mut impl Rng,
    pending: &mut VecDeque<Crypto>,
    sent: &mut SentFrames,
    stats: &mut ConnectionStats,
    buf: &mut Vec<u8>,
    max_size: usize,
) -> u16 {
    let available = max_size.saturating_sub(buf.len());
    if pending.is_empty() || available <= Crypto::SIZE_BOUND {
        return 0;
    }
    let single = pending.len() == 1;
    let frame = &mut pending[0];
    let n = frame.data.len();
    if n == 0 {
        return 0;
    }
    let end = frame.offset + n as u64;
    let overhead = header(end - 1, n);
    let mut frames = Vec::with_capacity(12);
    if single && n + 2 * overhead > available && frame.offset == 0 {
        // A multi-Initial ClientHello starts with its head and tail. Balance
        // the remaining middle across subsequent packets.
        let packets = (n + overhead).div_ceil(available - overhead);
        let first = (n + overhead).div_ceil(packets).saturating_sub(overhead);
        let head = rng.random_range(55..87);
        if first <= head || first >= n {
            return 0;
        }
        let tail = n - (first - head);
        frames.push(Crypto {
            offset: 0,
            data: frame.data.split_to(head),
        });
        frames.push(Crypto {
            offset: tail as u64,
            data: frame.data.split_off(tail - head),
        });
        frame.offset = head as u64;
    } else if pending
        .iter()
        .map(|f| f.data.len() + header(f.offset, f.data.len()))
        .sum::<usize>()
        <= available
    {
        // A probe can retransmit both ends of a split ClientHello. Shred
        // those ranges again, retaining their original stream offsets.
        frames.extend(pending.drain(..));
    } else {
        return 0;
    }

    let used: usize = frames
        .iter()
        .map(|f| f.data.len() + header(f.offset, f.data.len()))
        .sum();
    let padding = available - used;
    sent.retransmits
        .get_or_create()
        .crypto
        .extend(frames.iter().cloned());
    let mut budget = padding;
    let lo = frames.iter().map(|f| f.offset).min().unwrap();
    let hi = frames
        .iter()
        .map(|f| f.offset + f.data.len() as u64)
        .max()
        .unwrap();
    let max_overhead = header(hi, (hi - lo) as usize);
    for _ in 0..rng.random_range(2..=10) {
        if budget < max_overhead {
            break;
        }
        let idx = rng.random_range(0..frames.len());
        let f = &mut frames[idx];
        let len = f.data.len();
        if len <= 1 {
            continue;
        }
        let cut = rng.random_range(1..len);
        let offset = f.offset + cut as u64;
        budget += header(f.offset, len);
        budget -= header(f.offset, cut) + header(offset, len - cut);
        let data = f.data.split_off(cut);
        frames.push(Crypto { offset, data });
    }

    stats.frame_tx.crypto += frames.len() as u64;
    let mut items: Vec<_> = frames.into_iter().map(Item::Crypto).collect();
    for _ in 0..budget.min(rng.random_range(2..=10)) {
        items.push(Item::Ping);
        stats.frame_tx.ping += 1;
        budget -= 1;
    }
    for _ in 0..items.len() {
        if budget == 0 {
            break;
        }
        let run = rng.random_range(0..=budget);
        if run > 0 {
            items.push(Item::Padding(run));
            budget -= run;
        }
    }
    if budget > 0 {
        items.push(Item::Padding(budget));
    }
    items.shuffle(rng);
    for item in items {
        match item {
            Item::Crypto(frame) => frame.encode(buf),
            Item::Ping => buf.write(FrameType::PING),
            Item::Padding(n) => buf.resize(buf.len() + n, 0),
        }
    }
    debug_assert_eq!(buf.len(), max_size);
    padding as u16
}
