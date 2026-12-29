//! Connection-independent state. No lock is held across I/O or KEM operations.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use super::{
    EncryptionError::{ExpiredTicket, Replay},
    Result,
    crypto::{Secret, between, random},
};

#[derive(Clone, Default)]
pub(super) struct ClientCache(Arc<Mutex<Option<Arc<Ticket>>>>);

pub(super) struct Ticket {
    pub id: Secret<16>,
    pub pfs: Secret<64>,
    expires: SystemTime,
}

pub(super) struct Resumption {
    cache: ClientCache,
    pub ticket: Arc<Ticket>,
}

impl Resumption {
    /// An older connection receiving noise must not discard a newer ticket.
    pub(super) fn invalidate(self) {
        if let Ok(mut cached) = self.cache.0.lock()
            && cached
                .as_ref()
                .is_some_and(|t| Arc::ptr_eq(t, &self.ticket))
        {
            *cached = None;
        }
    }
}

impl ClientCache {
    pub(super) fn save(&self, id: Secret<16>, pfs: Secret<64>) {
        let seconds = u16::from_be_bytes([id[0], id[1]]);
        if seconds != 0
            && let Ok(mut slot) = self.0.lock()
        {
            *slot = Some(Arc::new(Ticket {
                id,
                pfs,
                // Wall time keeps advancing during suspend, as in Go.
                expires: SystemTime::now() + Duration::from_secs(seconds.into()),
            }));
        }
    }

    pub(super) fn current(&self) -> Option<Resumption> {
        let mut slot = self.0.lock().ok()?;
        let ticket = slot.as_ref()?;
        if SystemTime::now() >= ticket.expires {
            *slot = None;
            return None;
        }
        Some(Resumption {
            cache: self.clone(),
            ticket: ticket.clone(),
        })
    }
}

// Bound both the number of sessions and the aggregate replay history. Never
// evict a single replay marker while its ticket can still be accepted.
const MAX_TICKETS: usize = 4096;
const MAX_USES: usize = 65536;
type Digest = [u8; 32];

struct Session {
    pfs: Secret<64>,
    used: HashSet<Digest>,
}

#[derive(Default)]
struct Sessions {
    entries: HashMap<Digest, Session>,
    expiry: VecDeque<(u64, Digest)>,
    uses: usize,
}

impl Sessions {
    fn prune(&mut self, minute: u64) {
        while let Some(&(expires, id)) = self.expiry.front() {
            if expires > minute && self.entries.len() <= MAX_TICKETS && self.uses < MAX_USES {
                break;
            }
            self.expiry.pop_front();
            if let Some(session) = self.entries.remove(&id) {
                self.uses -= session.used.len();
            }
        }
    }
}

pub(super) struct TicketStore {
    from: u64,
    to: u64,
    sessions: Mutex<Sessions>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl TicketStore {
    pub(super) fn new(from: u64, to: u64) -> Self {
        Self {
            from,
            to,
            sessions: Mutex::default(),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.from != 0 || self.to != 0
    }

    pub(super) fn issue(&self, pfs: Secret<64>) -> Result<Secret<16>> {
        let mut ticket = random::<16>()?;
        let seconds = if self.to == 0 {
            (self.from as i64).wrapping_mul(between(50, 100)? as i64) / 100
        } else {
            between(self.from, self.to)? as i64
        };
        ticket[..2].copy_from_slice(&(seconds as u16).to_be_bytes());
        if seconds > 0 {
            let id = *blake3::hash(&*ticket).as_bytes();
            let mut sessions = self.sessions.lock().map_err(|_| ExpiredTicket)?;
            let now = now();
            // Same minute buckets and grace period as ServerInstance.Lasts.
            let expires = now.saturating_add(self.from.max(self.to)) / 60 + 2;
            if sessions.entries.contains_key(&id) {
                return Err(ExpiredTicket);
            }
            sessions.entries.insert(
                id,
                Session {
                    pfs,
                    used: HashSet::new(),
                },
            );
            sessions.expiry.push_back((expires, id));
            sessions.prune(now / 60);
        }
        Ok(ticket)
    }

    pub(super) fn resume(&self, ticket: &[u8; 16], nfs: &[u8; 32]) -> Result<Secret<64>> {
        let id = *blake3::hash(ticket).as_bytes();
        let marker = *blake3::hash(nfs).as_bytes();
        let mut sessions = self.sessions.lock().map_err(|_| ExpiredTicket)?;
        sessions.prune(now() / 60);
        let session = sessions.entries.get_mut(&id).ok_or(ExpiredTicket)?;
        if !session.used.insert(marker) {
            return Err(Replay);
        }
        let key = session.pfs.clone();
        sessions.uses += 1;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn wall_clock_expiry_and_stale_connection_do_not_discard_newer_ticket() {
        let cache = ClientCache::default();
        cache.save([1; 16].into(), [1; 64].into());
        let old = cache.current().unwrap();
        cache.save([2; 16].into(), [2; 64].into());
        old.invalidate();
        assert_eq!(cache.current().unwrap().ticket.id[0], 2);
        let mut slot = cache.0.lock().unwrap();
        Arc::get_mut(slot.as_mut().unwrap()).unwrap().expires = UNIX_EPOCH;
        drop(slot);
        assert!(cache.current().is_none());
    }

    #[test]
    fn concurrent_replay_has_exactly_one_winner() {
        let store = TicketStore::new(600, 0);
        let ticket = store.issue([9; 64].into()).unwrap();
        assert!((300..600).contains(&u16::from_be_bytes([ticket[0], ticket[1]])));
        let accepted = std::thread::scope(|s| {
            let workers: Vec<_> = (0..8)
                .map(|_| s.spawn(|| store.resume(&ticket, &[7; 32])))
                .collect();
            workers
                .into_iter()
                .map(|w| match w.join().unwrap() {
                    Ok(_) => 1,
                    Err(Replay) => 0,
                    _ => panic!("unexpected ticket error"),
                })
                .sum::<u32>()
        });
        assert_eq!(accepted, 1);
        assert_eq!(*store.resume(&ticket, &[8; 32]).unwrap(), [9; 64]);
    }

    #[test]
    fn pruning_evicts_the_ticket_and_all_its_replay_markers() {
        let store = TicketStore::new(20, 20);
        let first = store.issue([0; 64].into()).unwrap();
        store.resume(&first, &[1; 32]).unwrap();
        for _ in 0..MAX_TICKETS {
            store.issue(Zeroizing::new([2; 64])).unwrap();
        }
        assert!(matches!(store.resume(&first, &[1; 32]), Err(ExpiredTicket)));
        let mut sessions = store.sessions.lock().unwrap();
        assert_eq!(sessions.uses, 0);
        assert_eq!(sessions.entries.len(), MAX_TICKETS);
        sessions.prune(u64::MAX);
        assert!(sessions.entries.is_empty() && sessions.expiry.is_empty());
    }
}
