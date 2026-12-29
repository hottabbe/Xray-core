use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::time::Instant;
use xrustcore_util::fill_random;

use super::{
    InvalidMask, TransportError, UDP_SIZE, UnsupportedSetting, between,
    proto::noise::{Config, Item, segment::Kind},
    random_bytes, range,
};

pub(super) struct Noise {
    config: Config,
    pub(super) max_size: usize,
    reset: Mutex<HashMap<SocketAddr, Instant>>,
    counter: AtomicU32,
}

impl Noise {
    pub(super) fn new(config: Config) -> Result<Self, TransportError> {
        if !config.script.is_empty() {
            return Err(UnsupportedSetting("finalmask noise Lua script"));
        }
        range(config.reset_min, config.reset_max, 86_400)?;
        if config.items.len() > 32 {
            return Err(InvalidMask("too many noise packets"));
        }
        let mut max_size = 0;
        for item in &config.items {
            range(item.delay_min, item.delay_max, 60_000)?;
            range(item.rand_min, item.rand_max, UDP_SIZE as i64)?;
            range(item.rand_range_min.into(), item.rand_range_max.into(), 255)?;
            if item.segments.len() > 256 || item.rand_max > 0 && !item.packet.is_empty() {
                return Err(InvalidMask("invalid noise item"));
            }
            let mut size = if item.segments.is_empty() {
                item.packet.len().max(item.rand_max as usize)
            } else {
                0
            };
            for seg in &item.segments {
                range(seg.min_size, seg.max_size, UDP_SIZE as i64)?;
                size += match Kind::try_from(seg.kind)
                    .map_err(|_| InvalidMask("unknown noise segment"))?
                {
                    Kind::Bytes => seg.bytes.len(),
                    Kind::Timestamp | Kind::Counter => 4,
                    Kind::Nonce => 8,
                    _ => seg.max_size as usize,
                };
            }
            if size > UDP_SIZE {
                return Err(InvalidMask("noise packet exceeds 4096 bytes"));
            }
            max_size = max_size.max(size);
        }
        Ok(Self {
            config,
            max_size,
            reset: Mutex::default(),
            counter: AtomicU32::new(0),
        })
    }

    pub(super) fn delayed(&self) -> bool {
        self.config.items.iter().any(|i| i.delay_max > 0)
    }

    pub(super) fn before(&self, addr: SocketAddr) -> io::Result<Vec<(Vec<u8>, u64)>> {
        if self
            .reset
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&addr)
            .is_some_and(|t| self.config.reset_max == 0 || Instant::now() <= *t)
        {
            return Ok(Vec::new());
        }
        self.config
            .items
            .iter()
            .map(|item| Ok((self.packet(item)?, between(item.delay_min, item.delay_max))))
            .collect()
    }

    // Reset is measured from the latest application write, not the last
    // burst. Bound the server-side address table even for reset=0 (once).
    pub(super) fn sent(&self, addr: SocketAddr) {
        let mut reset = self.reset.lock().unwrap_or_else(|e| e.into_inner());
        if reset.len() >= 4096
            && !reset.contains_key(&addr)
            && let Some(key) = reset.keys().next().copied()
        {
            reset.remove(&key);
        }
        let secs = between(self.config.reset_min, self.config.reset_max);
        reset.insert(addr, Instant::now() + Duration::from_secs(secs));
    }

    fn packet(&self, item: &Item) -> io::Result<Vec<u8>> {
        if item.segments.is_empty() {
            if item.rand_max > 0 {
                return random_bytes(
                    between(item.rand_min, item.rand_max) as usize,
                    item.rand_range_min,
                    item.rand_range_max,
                );
            }
            return Ok(item.packet.clone());
        }
        let mut out = Vec::new();
        for seg in &item.segments {
            match seg.kind() {
                Kind::Bytes => out.extend_from_slice(&seg.bytes),
                Kind::Timestamp => {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default();
                    out.extend((now.as_secs() as u32).to_be_bytes());
                }
                Kind::Counter => out.extend(
                    self.counter
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_add(1)
                        .to_be_bytes(),
                ),
                kind => {
                    let len = if kind == Kind::Nonce {
                        8
                    } else {
                        between(seg.min_size, seg.max_size + 1) as usize
                    };
                    let start = out.len();
                    out.resize(start + len, 0);
                    fill_random(&mut out[start..])?;
                    let alphabet: &[u8] = match kind {
                        Kind::RandomAscii => {
                            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                        }
                        Kind::RandomDigit => b"0123456789",
                        _ => continue,
                    };
                    for b in &mut out[start..] {
                        *b = alphabet[*b as usize % alphabet.len()];
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::super::proto::noise::Segment;
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn all_segments_and_per_destination_idle_reset() {
        let seg = |kind: Kind| Segment {
            kind: kind.into(),
            min_size: 5,
            max_size: 5,
            ..Default::default()
        };
        let plan = Noise::new(Config {
            reset_min: 5,
            reset_max: 5,
            items: vec![
                Item {
                    segments: vec![
                        Segment {
                            bytes: b"hdr".to_vec(),
                            ..Default::default()
                        },
                        seg(Kind::Counter),
                        seg(Kind::RandomAscii),
                        seg(Kind::RandomDigit),
                        seg(Kind::Timestamp),
                        seg(Kind::Nonce),
                        seg(Kind::Random),
                    ],
                    ..Default::default()
                },
                Item {
                    rand_min: 3,
                    rand_max: 4,
                    rand_range_min: 7,
                    rand_range_max: 7,
                    delay_min: 5,
                    delay_max: 5,
                    ..Default::default()
                },
            ],
            ..Default::default()
        })
        .unwrap();
        let addr = "127.0.0.1:42".parse().unwrap();
        let burst = plan.before(addr).unwrap();
        let pkt = &burst[0].0;
        assert_eq!(&pkt[..7], b"hdr\0\0\0\x01");
        assert!(pkt[7..12].iter().all(u8::is_ascii_alphabetic));
        assert!(pkt[12..17].iter().all(u8::is_ascii_digit));
        assert_eq!(pkt.len(), 17 + 4 + 8 + 5);
        assert_eq!(burst[1], (vec![7; 3], 5));
        plan.sent(addr);
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(plan.before(addr).unwrap().is_empty());
        plan.sent(addr);
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(plan.before(addr).unwrap().is_empty());
        assert_eq!(
            plan.before("127.0.0.1:43".parse().unwrap()).unwrap()[0].0[6],
            2
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(plan.before(addr).unwrap()[0].0[6], 3);
    }
}
