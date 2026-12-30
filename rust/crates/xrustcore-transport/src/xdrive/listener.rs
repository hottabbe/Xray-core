use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Weak},
};

use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, sleep_until},
};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{MAX_ENTRIES, PLACEHOLDER, Params, Result, Store, safe_name, stream};
use crate::{BoxStream, Listener, StreamAddr, TransportError};

const SESSION_LIMIT: usize = 64;

struct Acceptor {
    rx: mpsc::Receiver<Result<BoxStream>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

pub(super) fn start(store: Store, p: Params, cancel: CancellationToken) -> Box<dyn Listener> {
    let (tx, rx) = mpsc::channel(32);
    let mut server = Server {
        store,
        tx,
        p,
        cancel: cancel.clone(),
        live: HashMap::new(),
        handled: HashMap::new(),
        pending: HashMap::new(),
        idle: HashSet::new(),
    };
    let stop = cancel.clone();
    let task = tokio::spawn(async move {
        tokio::select! {
            biased;
            () = stop.cancelled() => (),
            () = server.run() => (),
        }
    });
    Box::new(Acceptor { rx, cancel, task })
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[async_trait]
impl Listener for Acceptor {
    fn local_addr(&self) -> &StreamAddr {
        &PLACEHOLDER
    }

    async fn accept(&mut self) -> Result<BoxStream> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(TransportError::Cancelled),
            item = self.rx.recv() => item.unwrap_or(Err(TransportError::Cancelled)),
        }
    }

    async fn close(mut self: Box<Self>) {
        self.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}

fn announcement(entry: &str) -> Option<&str> {
    let (stamp, id) = entry.split_once('-')?;
    stamp.parse::<i64>().ok()?;
    safe_name(id).then_some(id)
}

// Admission and collection are serialized: a sweep cannot race the creation
// of a session, and a live WAL driver holds its lease through the last PUT.
struct Server {
    store: Store,
    tx: mpsc::Sender<Result<BoxStream>>,
    p: Params,
    cancel: CancellationToken,
    live: HashMap<String, Weak<()>>,
    handled: HashMap<String, Instant>,
    pending: HashMap<String, Instant>,
    idle: HashSet<String>,
}

impl Server {
    async fn run(&mut self) {
        let mut poller = self.p.poller();
        let mut sweep = Instant::now() + self.p.ttl;
        let mut next = Instant::now();
        loop {
            sleep_until(next.min(sweep)).await;
            self.live.retain(|_, lease| lease.strong_count() > 0);
            if next <= Instant::now() {
                let accepted = match self.poll().await {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        let _ = self.tx.try_send(Err(e));
                        false
                    }
                };
                next = Instant::now() + poller.next(accepted);
            }
            if sweep <= Instant::now() {
                self.handled
                    .retain(|_, last| last.elapsed() < self.p.ttl * 2);
                if let Err(e) = self.collect().await {
                    let _ = self.tx.try_send(Err(e));
                }
                sweep = Instant::now() + self.p.ttl;
            }
        }
    }

    async fn poll(&mut self) -> Result<bool> {
        let entries = self.store.list("sessions").await?;
        // Local and template listings have no trusted creation clock. Like
        // Go, measure admission TTL from first sight, not the peer's timestamp.
        let now = Instant::now();
        let mut accepted = false;
        let mut pending = HashMap::new();
        for entry in entries {
            if !safe_name(&entry) {
                continue;
            }
            let first = self.pending.remove(&entry).unwrap_or(now);
            if let Some(id) = announcement(&entry) {
                let known = self.handled.contains_key(id) || self.live.contains_key(id);
                if !known && first.elapsed() < self.p.ttl {
                    if self.live.len() >= SESSION_LIMIT || self.handled.len() >= MAX_ENTRIES {
                        pending.insert(entry, first);
                        continue;
                    }
                    let Ok(permit) = self.tx.try_reserve() else {
                        pending.insert(entry, first);
                        continue;
                    };
                    let lease = Arc::new(());
                    self.live.insert(id.to_owned(), Arc::downgrade(&lease));
                    self.idle.remove(id);
                    let stream = stream::start(
                        self.store.clone(),
                        id,
                        self.p,
                        self.cancel.clone(),
                        Some(lease),
                    );
                    permit.send(Ok(stream));
                    accepted = true;
                    self.handled.insert(id.to_owned(), now);
                } else if let Some(last) = self.handled.get_mut(id) {
                    *last = now;
                }
            }
            // A stale listing or failed cleanup must not cause another accept.
            if self
                .store
                .delete(&format!("sessions/{entry}"))
                .await
                .is_err()
            {
                pending.insert(entry, first);
            }
        }
        self.pending = pending;
        Ok(accepted)
    }

    async fn collect(&mut self) -> Result<()> {
        let mut idle = HashSet::new();
        for id in self.store.list("streams").await? {
            if !safe_name(&id) || self.live.contains_key(&id) {
                continue;
            }
            // Two consecutive TTL-spaced idle observations protect the last
            // downlink segments while the client is still draining them.
            if self.idle.contains(&id) {
                self.store.delete(&format!("streams/{id}")).await?;
            } else {
                idle.insert(id);
            }
        }
        self.idle = idle;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_announcements() {
        assert_eq!(announcement("123-Ab0.1_2-a"), Some("Ab0.1_2-a"));
        for entry in [
            "nan-b",
            "0-",
            "0-.",
            "0-..",
            "0-abc.",
            "0-../x",
            "0-a\\b",
            "0-a~b",
            "0-COn",
            "0-prn.txt",
            "0-Lpt9.bar",
            "0-aux",
            "0-COM1",
            "0-💥",
            "9223372036854775808-x",
        ] {
            assert!(announcement(entry).is_none());
        }
        assert!(announcement(&format!("1-{}", "x".repeat(256))).is_none());
    }
}
