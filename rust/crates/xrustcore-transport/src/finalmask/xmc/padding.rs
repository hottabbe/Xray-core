//! Lengths are wire lengths including the packet VarInt and channel, not
//! payload sizes. Only the sending side jitters each delay.

use std::io;

use super::super::delay;
use super::{InvalidMask, TransportError, Writer, XmcConfig, bad, custom};

pub(super) fn validate(c: &XmcConfig) -> Result<(), TransportError> {
    if c.paddings.len() > 256 || c.no_padding && !c.paddings.is_empty() {
        return Err(InvalidMask("invalid XMC padding schedule"));
    }
    let (mut length, mut delay) = (0, 0);
    for (i, p) in c.paddings.iter().enumerate() {
        if !(1..=8 << 20).contains(&p.length_max)
            || !(1..=p.length_max).contains(&p.length_min)
            || !(0..=110_000).contains(&p.delay_max)
            || !(0..=p.delay_max).contains(&p.delay_min)
            || !matches!(p.direction, 1 | 2)
            || i == 0 && (p.direction != 1 || p.length_min <= 2)
        {
            return Err(InvalidMask("invalid XMC padding range or direction"));
        }
        length += p.length_max;
        delay += p.delay_max;
    }
    if length > 64 << 20 || delay > 110_000 {
        return Err(InvalidMask("XMC padding exceeds budget"));
    }
    Ok(())
}

fn prefix(n: usize) -> usize {
    if n < 128 {
        1
    } else if n < 16384 {
        2
    } else {
        3
    }
}

// A VarInt boundary can leave an unrepresentable wire size (129 bytes,
// for example). Split it so each remaining piece fits a complete frame.
fn frames(channel: &str, len: usize) -> io::Result<Vec<usize>> {
    let overhead = 1 + prefix(channel.len()) + channel.len();
    let min = overhead + prefix(overhead);
    let max = overhead + 32767 + 3;
    let mut left = len.max(min);
    let mut sizes = Vec::new();
    while left != 0 {
        let mut picked = None;
        for size in (min..=left.min(max)).rev() {
            if left > size && left - size < min {
                continue;
            }
            if let Some(body) = (1..=3).find_map(|n| {
                let body = size.checked_sub(n)?;
                (body >= overhead && prefix(body) == n && body - overhead <= 32767).then_some(body)
            }) {
                picked = Some((size, body - overhead));
                break;
            }
        }
        let (size, payload) = picked.ok_or_else(bad)?;
        sizes.push(payload);
        left -= size;
    }
    Ok(sizes)
}

struct Padding<'a> {
    writer: &'a mut Writer,
    channel: &'a str,
    id: u8,
}

impl Padding<'_> {
    async fn chunk(&mut self, length: usize) -> io::Result<()> {
        for size in frames(self.channel, length)? {
            let mut payload = custom(self.channel, &[]);
            payload.resize(payload.len() + size, 0);
            self.writer.send(self.id, &payload).await?;
        }
        Ok(())
    }

    async fn turn(&mut self, mut length: usize, step: usize, paced: bool) -> io::Result<()> {
        while length > 0 {
            let n = length.min(step);
            self.chunk(n).await?;
            length -= n;
            if length > 0 && paced {
                pause(1, 4).await;
            }
        }
        Ok(())
    }
}

async fn pause(low: u64, high: u64) {
    delay(fastrand::u64(low..=high)).await;
}

pub(super) async fn run(writer: &mut Writer, c: &XmcConfig, client: bool) -> io::Result<()> {
    if c.no_padding {
        return Ok(());
    }
    let mut p = Padding {
        writer,
        channel: &c.padding_channel,
        id: if client { 2 } else { 1 },
    };
    if c.paddings.is_empty() {
        return if client {
            preset_client(&mut p).await
        } else {
            preset_server(&mut p).await
        };
    }
    for (i, turn) in c.paddings.iter().enumerate() {
        if client != (turn.direction == 1) {
            delay(turn.delay_min as u64).await;
            continue;
        }
        pause(turn.delay_min as u64, turn.delay_max as u64).await;
        let len = fastrand::i64(turn.length_min..=turn.length_max) as usize;
        // Login Acknowledged belongs to the first turn.
        p.turn(len - if i == 0 { 2 } else { 0 }, 16384, false)
            .await?;
    }
    Ok(())
}

// The 26.1.2 preset (padding_preset.go). Each side independently selects
// its burst/branch profile. No peer packet is required to advance a turn.
async fn preset_client(p: &mut Padding<'_>) -> io::Result<()> {
    p.chunk(26).await?;
    p.chunk(16).await?;
    pause(2, 22).await;
    p.chunk(25).await?;
    pause(10, 35).await;
    p.chunk(2).await?;
    let burst = match fastrand::u8(..20) {
        0..=16 => 0,
        17..=18 => 1,
        _ => 5,
    };
    let mut ranges = [
        (6, 44),
        (6, 45),
        (2, 50),
        (6, 45),
        (2, 44),
        (2, 19),
        (2, 19),
        (8, 24),
        (2, 19),
        (6, 19),
        (6, 19),
        (2, 19),
        (6, 19),
        (8, 43),
        (2, 19),
        (5, 19),
        (6, 19),
    ];
    ranges[burst] = match burst {
        0 => (877, 883),
        1 => (884, 887),
        _ => (851, 851),
    };
    for (lo, hi) in ranges {
        pause(1, 30).await;
        p.chunk(fastrand::usize(lo..=hi)).await?;
    }
    Ok(())
}

const REGISTRY: &[usize] = &[
    1590, 226, 329, 229, 186, 151, 78, 81, 79, 235, 67, 67, 78, 71, 82, 74, 982, 117, 1118, 1038,
    970, 400, 239, 49, 50, 95, 65, 104, 32320, 2,
];
const START: &[&[usize]] = &[
    &[4941, 252, 259, 267, 268, 251, 303, 259, 264, 54, 346],
    &[
        4941, 262, 284, 272, 260, 260, 313, 264, 151, 224, 207, 215, 224, 390,
    ],
    &[
        4941, 257, 272, 275, 260, 260, 313, 283, 274, 226, 207, 230, 215, 204, 221, 352,
    ],
    &[
        4941, 259, 272, 288, 260, 260, 311, 270, 70, 236, 223, 201, 210, 352,
    ],
    &[4941, 255, 269, 277, 263, 260, 136, 207, 210, 232, 325],
    &[4941, 259, 270, 274, 263, 258, 327, 170, 210, 375],
    &[
        4941, 257, 275, 291, 260, 260, 325, 269, 70, 230, 226, 207, 221, 352,
    ],
    &[4941, 252, 273, 262, 252, 254, 306, 93],
    &[4941, 273, 270, 269, 258, 256, 322, 221, 207, 215, 438],
    &[
        4941, 259, 275, 274, 250, 258, 308, 267, 154, 233, 209, 207, 213, 393,
    ],
    &[
        4941, 254, 267, 272, 260, 253, 311, 167, 204, 232, 207, 481, 8,
    ],
    &[4941, 259, 269, 272, 261, 313, 207, 213, 500, 19],
    &[
        4941, 262, 269, 274, 263, 274, 311, 270, 242, 210, 229, 221, 210, 431,
    ],
    &[
        4941, 259, 265, 277, 263, 277, 316, 269, 156, 204, 210, 226, 207, 413,
    ],
    &[4941, 215, 251, 249, 317, 260, 270, 249, 52],
    &[
        4941, 224, 263, 277, 316, 267, 272, 260, 138, 230, 226, 207, 204, 352,
    ],
    &[
        4941, 221, 258, 263, 319, 269, 288, 263, 136, 204, 210, 220, 207, 378,
    ],
    &[
        4941, 221, 258, 260, 316, 273, 291, 226, 204, 229, 213, 489, 8,
    ],
    &[
        4941, 238, 260, 261, 306, 272, 277, 260, 224, 241, 212, 207, 204, 393,
    ],
    &[
        4941, 224, 260, 260, 309, 272, 277, 277, 138, 207, 207, 212, 241, 352,
    ],
];
const BRANCHES: [(usize, usize, usize, usize); 16] = [
    (346, 18812, 51702, 58638),
    (388, 20689, 51445, 61077),
    (575, 20915, 41428, 65584),
    (86, 2772, 41428, 63563),
    (42, 26813, 51983, 51983),
    (309, 19484, 24837, 25083),
    (74, 40686, 63885, 63885),
    (30, 44114, 66128, 66128),
    (26, 1464, 9941, 35818),
    (35, 42885, 52194, 59407),
    (37, 47553, 61765, 65328),
    (26, 1121, 16162, 60622),
    (11, 45629, 60808, 60808),
    (55, 10035, 30237, 62027),
    (427, 52536, 64014, 65622),
    (35, 22708, 38987, 59401),
];
const MASKS: [u16; 20] = [
    0x011c, 0x090a, 0x0821, 0xe921, 0x2102, 0x0844, 0xa101, 0x1106, 0x2e00, 0xab01, 0xe900, 0xac01,
    0xab01, 0x8b80, 0x0808, 0x2001, 0x0901, 0x000a, 0x2c01, 0x0801,
];

async fn preset_server(p: &mut Padding<'_>) -> io::Result<()> {
    pause(0, 20).await;
    for n in [26, 21, 25] {
        p.chunk(n).await?;
    }
    pause(20, 50).await;
    for (i, &n) in REGISTRY.iter().enumerate() {
        if i == 28 {
            pause(1, 4).await;
        }
        if i == 29 {
            pause(44, 61).await;
        }
        p.chunk(n).await?;
    }
    pause(35, 50).await;
    let start = START[fastrand::usize(..START.len())];
    for (i, &n) in start.iter().enumerate() {
        if i == start.len() / 2 {
            pause(1, 5).await;
        }
        if i == start.len() - 1 {
            pause(9, 20).await;
        }
        p.chunk(n).await?;
    }
    let mask = MASKS[fastrand::usize(..MASKS.len())];
    for (i, (a, b, c, d)) in BRANCHES.into_iter().enumerate() {
        let len = if mask & (1 << i) == 0 { a..=b } else { c..=d };
        pause(1, 45).await;
        p.turn(fastrand::usize(len), fastrand::usize(32768..=49152), true)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_plan_covers_varint_gaps_and_minimum() {
        for n in [1, 10, 26, 128, 129, 130, 16384, 16386, 32780, 49152] {
            let f = frames("xmc:pad", n).unwrap();
            assert!(f.iter().all(|n| *n <= 32767));
            assert_eq!(
                f.iter().map(|n| 9 + n + prefix(9 + n)).sum::<usize>(),
                n.max(10)
            );
        }
    }
}
