use std::{collections::HashMap, time::Duration};

use chacha20poly1305::AeadInOut;

use crate::{
    Error, PublicKey, Result,
    keys::random,
    noise::SessionKeys,
    wire::{self, Transport},
};

const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
// wireguard-go device/receive.go: RejectAfterTime - KeepaliveTimeout - RekeyTimeout.
const LAST_MINUTE: Duration = Duration::from_secs(165);

/// One namespace for pending initiations and all live keypairs.
#[derive(Default)]
pub(crate) struct Indices(HashMap<u32, PublicKey>);

impl Indices {
    pub(crate) fn fresh(&self) -> Result<u32> {
        for _ in 0..32 {
            let index = u32::from_le_bytes(*random()?);
            if !self.0.contains_key(&index) {
                return Ok(index);
            }
        }
        Err(Error::Random)
    }

    pub(crate) fn insert(&mut self, index: u32, peer: PublicKey) {
        self.0.insert(index, peer);
    }

    pub(crate) fn remove(&mut self, index: u32) {
        self.0.remove(&index);
    }

    pub(crate) fn lookup(&self, index: u32) -> Result<PublicKey> {
        self.0.get(&index).copied().ok_or(Error::UnknownPeer)
    }
}

// RFC 6479. One spare block allows unaligned window edges without shifts.
const BLOCKS: usize = 128;
const WINDOW: u64 = (BLOCKS as u64 - 1) * 64;

struct Replay {
    highest: u64,
    bits: [u64; BLOCKS],
}

impl Replay {
    fn new() -> Self {
        Self {
            highest: 0,
            bits: [0; BLOCKS],
        }
    }

    /// Called only *after* verifying the AEAD tag.
    fn accept(&mut self, counter: u64) -> Result<()> {
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(Error::Expired);
        }
        let block = counter / 64;
        if counter > self.highest {
            let old = self.highest / 64;
            for offset in 1..=(block - old).min(BLOCKS as u64) {
                self.bits[(old + offset) as usize % BLOCKS] = 0;
            }
            self.highest = counter;
        } else if self.highest - counter > WINDOW {
            return Err(Error::Replay);
        }
        let word = &mut self.bits[block as usize % BLOCKS];
        let bit = 1 << (counter % 64);
        if *word & bit != 0 {
            return Err(Error::Replay);
        }
        *word |= bit;
        Ok(())
    }
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Go pads only the last MTU-sized unit and never pads it past MTU.
pub(crate) fn padded_len(len: usize, mtu: usize) -> Result<usize> {
    if len > wire::MAX_CONTENT || mtu == 0 {
        return Err(Error::Message);
    }
    let tail = if len > mtu { len % mtu } else { len };
    let padded = len - tail + tail.next_multiple_of(16).min(mtu);
    if padded > wire::MAX_CONTENT {
        return Err(Error::Message);
    }
    Ok(padded)
}

pub(crate) struct Keypair {
    local: u32,
    remote: u32,
    keys: SessionKeys,
    initiator: bool,
    created: Duration,
    counter: u64,
    replay: Replay,
}

impl Keypair {
    #[cfg(test)]
    pub(crate) fn set_test_counter(&mut self, counter: u64) {
        self.counter = counter;
    }

    pub(crate) fn new(
        local: u32,
        remote: u32,
        keys: SessionKeys,
        initiator: bool,
        created: Duration,
    ) -> Box<Self> {
        Box::new(Self {
            local,
            remote,
            keys,
            initiator,
            created,
            counter: 0,
            replay: Replay::new(),
        })
    }

    fn expires(&self) -> Duration {
        self.created.saturating_add(REJECT_AFTER_TIME)
    }

    pub(crate) fn can_send(&self, now: Duration) -> bool {
        now < self.expires() && self.counter < REJECT_AFTER_MESSAGES
    }

    pub(crate) fn rekey_after_send(&self, now: Duration) -> bool {
        self.counter > REKEY_AFTER_MESSAGES
            || (self.initiator && now.saturating_sub(self.created) >= REKEY_AFTER_TIME)
    }

    pub(crate) fn rekey_after_receive(&self, now: Duration) -> bool {
        self.initiator && now.saturating_sub(self.created) >= LAST_MINUTE
    }

    pub(crate) fn seal(&mut self, data: &[u8], mtu: usize, now: Duration) -> Result<Vec<u8>> {
        if !self.can_send(now) {
            return Err(Error::Expired);
        }
        let padded = padded_len(data.len(), mtu)?;
        let counter = self.counter;
        self.counter += 1;
        let mut buf = wire::header(4, self.remote, padded + wire::TRANSPORT_OVERHEAD);
        buf.extend_from_slice(&counter.to_le_bytes());
        buf.extend_from_slice(data);
        buf.resize(16 + padded, 0);
        let tag = self
            .keys
            .send
            .encrypt_inout_detached((&nonce(counter)).into(), &[], (&mut buf[16..]).into())
            .map_err(|_| Error::Authentication)?;
        buf.extend_from_slice(&tag);
        Ok(buf)
    }

    fn open(&mut self, msg: &Transport<'_>, now: Duration) -> Result<Vec<u8>> {
        if now >= self.expires() || msg.counter >= REJECT_AFTER_MESSAGES {
            return Err(Error::Expired);
        }
        let (data, tag) = msg
            .ciphertext
            .split_last_chunk::<16>()
            .ok_or(Error::Message)?;
        let mut plain = data.to_vec();
        self.keys
            .receive
            .decrypt_inout_detached(
                (&nonce(msg.counter)).into(),
                &[],
                plain.as_mut_slice().into(),
                tag.into(),
            )
            .map_err(|_| Error::Authentication)?;
        self.replay.accept(msg.counter)?;
        Ok(plain)
    }
}

/// A responder's `next` is receive-only until the first authenticated data
/// packet (possibly empty). Previous keys permit reordered UDP across a rekey.
#[derive(Default)]
pub(crate) struct Sessions {
    previous: Option<Box<Keypair>>,
    pub(crate) current: Option<Box<Keypair>>,
    next: Option<Box<Keypair>>,
}

fn discard(slot: &mut Option<Box<Keypair>>, indices: &mut Indices) {
    if let Some(key) = slot.take() {
        indices.remove(key.local);
    }
}

impl Sessions {
    pub(crate) fn clear(&mut self, indices: &mut Indices) {
        for slot in [&mut self.previous, &mut self.current, &mut self.next] {
            discard(slot, indices);
        }
    }

    pub(crate) fn install(&mut self, key: Box<Keypair>, indices: &mut Indices) {
        discard(&mut self.previous, indices);
        if key.initiator {
            if self.next.is_some() {
                discard(&mut self.current, indices);
                self.previous = self.next.take();
            } else {
                self.previous = self.current.take();
            }
            self.current = Some(key);
        } else {
            discard(&mut self.next, indices);
            self.next = Some(key);
        }
    }

    pub(crate) fn open(
        &mut self,
        msg: &Transport<'_>,
        now: Duration,
        indices: &mut Indices,
    ) -> Result<(Vec<u8>, bool)> {
        let key = [&mut self.current, &mut self.previous, &mut self.next]
            .into_iter()
            .flatten()
            .find(|k| k.local == msg.receiver)
            .ok_or(Error::UnknownPeer)?;
        let data = key.open(msg, now)?;
        let confirmed = self.next.as_ref().is_some_and(|k| k.local == msg.receiver);
        if confirmed {
            discard(&mut self.previous, indices);
            self.previous = self.current.take();
            self.current = self.next.take();
        }
        Ok((data, confirmed))
    }

    pub(crate) fn expiry(&self) -> Option<Duration> {
        [&self.previous, &self.current, &self.next]
            .into_iter()
            .flatten()
            .map(|k| k.expires())
            .min()
    }

    pub(crate) fn expire(&mut self, now: Duration, indices: &mut Indices) {
        for slot in [&mut self.previous, &mut self.current, &mut self.next] {
            if slot.as_ref().is_some_and(|key| now >= key.expires()) {
                discard(slot, indices);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_ring_accepts_boundary_reordering_and_large_jumps() {
        let mut replay = Replay::new();
        replay.accept(WINDOW + 20).unwrap();
        replay.accept(20).unwrap();
        assert_eq!(replay.accept(19), Err(Error::Replay));
        assert_eq!(replay.accept(20), Err(Error::Replay));
        for n in [8191, 8192, 8180, 16384, 16383, 1 << 60, (1 << 60) - 1] {
            replay.accept(n).unwrap();
            assert_eq!(replay.accept(n), Err(Error::Replay));
        }
        assert_eq!(replay.accept(8192), Err(Error::Replay));
        replay.accept(REJECT_AFTER_MESSAGES - 1).unwrap();
        assert_eq!(replay.accept(REJECT_AFTER_MESSAGES), Err(Error::Expired));
        assert_eq!(replay.accept(u64::MAX), Err(Error::Expired));
    }

    #[test]
    fn mtu_padding_matches_go_last_unit() {
        for (len, expected) in [
            (0, 0),
            (1, 16),
            (32, 32),
            (1409, 1420),
            (1420, 1420),
            (1421, 1436),
            (2840, 2840),
        ] {
            assert_eq!(padded_len(len, 1420), Ok(expected));
        }
        assert_eq!(padded_len(usize::MAX, 1420), Err(Error::Message));
        assert_eq!(
            padded_len(wire::MAX_CONTENT, wire::MAX_CONTENT),
            Ok(wire::MAX_CONTENT)
        );
        assert_eq!(padded_len(wire::MAX_CONTENT, 1280), Err(Error::Message));
    }

    #[test]
    fn keypair_message_limits_do_not_wrap() {
        use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
        let keys = SessionKeys {
            send: ChaCha20Poly1305::new(&[1; 32].into()),
            receive: ChaCha20Poly1305::new(&[2; 32].into()),
        };
        let at = Duration::ZERO;
        let mut key = Keypair::new(1, 2, keys, false, at);
        key.counter = REKEY_AFTER_MESSAGES;
        assert!(!key.rekey_after_send(at));
        key.seal(&[], 1420, at).unwrap();
        assert!(key.rekey_after_send(at));
        key.counter = REJECT_AFTER_MESSAGES - 1;
        key.seal(&[], 1420, at).unwrap();
        assert_eq!(key.seal(&[], 1420, at), Err(Error::Expired));
        assert_eq!(key.counter, REJECT_AFTER_MESSAGES);
    }
}
