use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::SocketAddr,
    sync::{
        Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use blake2::{Blake2b, Digest, digest::consts::U32};
use tokio::time::Instant;
use xrustcore_util::fill_random;

use super::{InvalidMask, TransportError, UDP_SIZE, proto::salamander::GeckoConfig};

const SALT: usize = 8;
const HEADER: usize = 5;

// Pre-hash the fixed prefix once. Xray uses BLAKE2b with a 32-byte
// digest, not a truncated BLAKE2b-512 digest or a keyed hash.
pub(super) struct Salamander(Blake2b<U32>);

impl Salamander {
    pub(super) fn new(password: &str) -> Result<Self, TransportError> {
        if password.len() < 4 {
            return Err(InvalidMask("Salamander PSK shorter than 4 bytes"));
        }
        Ok(Self(Blake2b::new().chain_update(password.as_bytes())))
    }

    pub(super) fn seal(&self, packet: &mut [u8]) -> io::Result<()> {
        fill_random(packet.get_mut(..SALT).ok_or(io::ErrorKind::InvalidInput)?)?;
        self.open(packet);
        Ok(())
    }

    pub(super) fn open<'a>(&self, packet: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let (salt, data) = packet.split_at_mut_checked(SALT)?;
        let key = self.0.clone().chain_update(salt).finalize();
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= key[i % 32];
        }
        Some(data)
    }
}

pub(super) struct Gecko {
    obfs: Salamander,
    min: usize,
    pub(super) max: usize,
    id: AtomicU8,
    pending: Mutex<Reassembly>,
}

impl Gecko {
    pub(super) fn new(c: GeckoConfig) -> Result<Self, TransportError> {
        let min = if c.min_packet_size == 0 {
            512
        } else {
            c.min_packet_size
        };
        let max = if c.max_packet_size == 0 {
            1200
        } else {
            c.max_packet_size
        };
        if min <= 0 || min > max || max > 2048 {
            return Err(InvalidMask("invalid Gecko packet size"));
        }
        Ok(Self {
            obfs: Salamander::new(&c.password)?,
            min: min as usize,
            max: max as usize,
            id: AtomicU8::new(0),
            pending: Mutex::default(),
        })
    }

    pub(super) fn encode(&self, data: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let Some(first) = data.first() else {
            return Ok(Vec::new());
        };
        if first & 0x80 == 0 {
            let mut out = vec![0; SALT];
            out.extend(data);
            self.obfs.seal(&mut out)?;
            return Ok(vec![out]);
        }
        let total = fastrand::usize(2..=8);
        let id = self.id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let len = data.len() / total;
        let mut frames = Vec::with_capacity(total);
        for i in 0..total {
            let end = if i + 1 == total {
                data.len()
            } else {
                (i + 1) * len
            };
            let part = &data[i * len..end];
            let base = SALT + HEADER + part.len();
            let pad = if base > self.max {
                0
            } else {
                fastrand::usize(self.min.max(base)..=self.max) - base
            };
            let mut frame = vec![0; SALT];
            frame.extend([0x80, id, ((i << 4) | total) as u8]);
            frame.extend((pad as u16).to_be_bytes());
            frame.resize(SALT + HEADER + pad, 0);
            fill_random(&mut frame[SALT + HEADER..])?;
            frame.extend(part);
            self.obfs.seal(&mut frame)?;
            frames.push(frame);
        }
        Ok(frames)
    }

    pub(super) fn decode(
        &self,
        addr: SocketAddr,
        original: Option<SocketAddr>,
        packet: &mut [u8],
        n: usize,
    ) -> Option<usize> {
        let data = self.obfs.open(packet.get_mut(..n)?)?;
        if data.first()? & 0x80 == 0 {
            packet.copy_within(SALT..n, 0);
            return Some(n - SALT);
        }
        let (&[_, id, info, hi, lo], rest) = data.split_first_chunk::<HEADER>()?;
        let payload = rest.get(u16::from_be_bytes([hi, lo]) as usize..)?;
        let complete = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accept(
                (addr, id, original),
                (info >> 4) as usize,
                (info & 15) as usize,
                payload,
            )?;
        packet.get_mut(..complete.len())?.copy_from_slice(&complete);
        Some(complete.len())
    }
}

// A single sender can reuse a fragment id across intercepted destinations.
// Keep the quota per sender even when it targets many different addresses.
type Key = (SocketAddr, u8, Option<SocketAddr>);

struct Entry {
    created: Instant,
    chunks: Vec<Option<Vec<u8>>>,
    len: usize,
}

// Same source/global caps and lifetime as Go, but expire on input rather
// than waking idle sockets. Keep an ordered index to bound eviction cost.
#[derive(Default)]
struct Reassembly {
    by_id: HashMap<Key, Entry>,
    ordered: BTreeSet<(Instant, Key)>,
    counts: HashMap<SocketAddr, usize>,
}

impl Reassembly {
    fn remove(&mut self, key: Key) -> Option<Entry> {
        let entry = self.by_id.remove(&key)?;
        self.ordered.remove(&(entry.created, key));
        if let Some(n) = self.counts.get_mut(&key.0) {
            *n -= 1;
            if *n == 0 {
                self.counts.remove(&key.0);
            }
        }
        Some(entry)
    }

    fn accept(&mut self, key: Key, index: usize, total: usize, data: &[u8]) -> Option<Vec<u8>> {
        if !(2..=8).contains(&total) || index >= total {
            return None;
        }
        let now = Instant::now();
        while let Some(&(t, k)) = self.ordered.first() {
            if now.duration_since(t) < Duration::from_secs(8) {
                break;
            }
            self.remove(k);
        }
        if !self.by_id.contains_key(&key) {
            if self.counts.get(&key.0).copied().unwrap_or(0) >= 8 {
                return None;
            }
            if self.by_id.len() >= 4096 {
                self.remove(self.ordered.first()?.1);
            }
            self.ordered.insert((now, key));
            *self.counts.entry(key.0).or_default() += 1;
            self.by_id.insert(
                key,
                Entry {
                    created: now,
                    chunks: vec![None; total],
                    len: 0,
                },
            );
        }
        let entry = self.by_id.get_mut(&key)?;
        if entry.chunks.len() != total
            || entry.chunks[index].is_some()
            || entry.len + data.len() > UDP_SIZE
        {
            return None;
        }
        entry.len += data.len();
        entry.chunks[index] = Some(data.to_vec());
        if entry.chunks.iter().any(Option::is_none) {
            return None;
        }
        let entry = self.remove(key)?;
        let mut data = Vec::with_capacity(entry.len);
        for chunk in entry.chunks {
            data.extend(chunk?);
        }
        Some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_salamander_obfuscator_vector_and_wrong_password() {
        let s = Salamander::new("test password").unwrap();
        let text = b"0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut wire = [&b"12345678"[..], text].concat();
        let output = s.open(&mut wire).unwrap();
        // Go SalamanderObfuscator.Deobfuscate with a fixed salt.
        assert_eq!(output, b"\x77\xc9\x25\xdb\x81\x8b\xfa\x41\xb3\x40\x95\x47\xee\x38\x6c\x36\x64\x51\xa7\xfd\xa8\xff\x4f\xb5\x8a\x2e\xcb\x9a\xfe\x58\x3a\x71\x77\xc9\x25\xdb\x81\x8b\xfa\x41\xb3\x40\x95\x47\xee\x38\x6c\x36");
        assert_ne!(
            Salamander::new("wrong")
                .unwrap()
                .open(&mut wire.clone())
                .unwrap(),
            text
        );
        assert_eq!(s.open(&mut wire).unwrap(), text);
        assert!(s.open(&mut wire[..7]).is_none());
        assert!(Salamander::new("bad").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn gecko_reordered_duplicate_and_expired() {
        let g = Gecko::new(GeckoConfig {
            password: "test".into(),
            min_packet_size: 512,
            max_packet_size: 512,
        })
        .unwrap();
        let addr = "127.0.0.1:42".parse().unwrap();
        let data = vec![0xc0; 901];
        let frames = g.encode(&data).unwrap();
        assert!((2..=8).contains(&frames.len()));
        let mut buf = vec![0; UDP_SIZE];
        for i in (0..frames.len()).rev() {
            let frame = &frames[i];
            assert_eq!(frame.len(), 512);
            buf[..512].copy_from_slice(frame);
            let n = g.decode(addr, None, &mut buf, 512);
            if i == 0 {
                assert_eq!(n, Some(data.len()));
                assert_eq!(&buf[..data.len()], data);
                break;
            }
            assert!(n.is_none());
            buf[..512].copy_from_slice(frame);
            assert!(g.decode(addr, None, &mut buf, 512).is_none());
        }
        let mut r = Reassembly::default();
        for i in 0..9 {
            assert!(r.accept((addr, i, None), 0, 2, b"a").is_none());
        }
        assert_eq!(r.by_id.len(), 8);
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(r.accept((addr, 1, None), 1, 2, b"b").is_none());
        assert_eq!(r.by_id.len(), 1);
        assert!(r.accept((addr, 1, Some(addr)), 0, 2, b"y").is_none());
        assert_eq!(r.accept((addr, 1, None), 0, 2, b"x").unwrap(), b"xb");
    }
}
