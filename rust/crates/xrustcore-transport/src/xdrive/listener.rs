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

use super::{MAX_ENTRIES, Opened, PLACEHOLDER, Params, Result, drive, safe_name, stream};
use crate::{BoxStream, Listener, StreamAddr, TransportError};

const SESSION_LIMIT: usize = 64;

struct Acceptor {
    rx: mpsc::Receiver<Result<BoxStream>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

enum Cleanup {
    Stream(String),
    Announcement {
        name: String,
        file_id: Option<String>,
    },
}

pub(super) fn start(store: Opened, p: Params, cancel: CancellationToken) -> Box<dyn Listener> {
    let (tx, rx) = mpsc::channel(32);
    let (gc, mut jobs) = mpsc::channel::<(Cleanup, Arc<()>)>(SESSION_LIMIT);
    let mut server = Server {
        store: store.clone(),
        tx: tx.clone(),
        p,
        cancel: cancel.clone(),
        live: HashMap::new(),
        handled: HashMap::new(),
        pending: HashMap::new(),
        idle: HashSet::new(),
        gc,
        cleaning: HashMap::new(),
        deleting: HashMap::new(),
    };
    let stop = cancel.clone();
    let task = tokio::spawn(async move {
        // A Drive ring may require hundreds of individually paced deletes.
        // Do not block unrelated admissions while draining a namespace.
        let cleanup = async {
            while let Some((job, _lease)) = jobs.recv().await {
                let result = match (&store, job) {
                    (Opened::Wal(s), Cleanup::Stream(id)) => {
                        s.delete(&format!("streams/{id}")).await
                    }
                    (Opened::Drive(s), Cleanup::Stream(id)) => s.delete_stream(&id).await,
                    (
                        Opened::Drive(s),
                        Cleanup::Announcement {
                            name,
                            file_id: Some(file_id),
                        },
                    ) => s.delete_announcement(&name, &file_id).await,
                    (Opened::Wal(s), Cleanup::Announcement { name, .. }) => {
                        let _ = s.delete(&format!("sessions/{name}")).await;
                        Ok(())
                    }
                    (Opened::Drive(_), Cleanup::Announcement { file_id: None, .. }) => continue,
                };
                if let Err(e) = result {
                    let _ = tx.try_send(Err(e));
                }
            }
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => (),
            () = server.run() => (),
            () = cleanup => (),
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

// Admission and sweep decisions are serialized. Drivers and the cleanup
// worker retain exclusive leases through their final storage operation.
struct Server {
    store: Opened,
    tx: mpsc::Sender<Result<BoxStream>>,
    p: Params,
    cancel: CancellationToken,
    live: HashMap<String, Weak<()>>,
    handled: HashMap<String, Instant>,
    pending: HashMap<String, Instant>,
    idle: HashSet<String>,
    gc: mpsc::Sender<(Cleanup, Arc<()>)>,
    cleaning: HashMap<String, Weak<()>>,
    deleting: HashMap<String, Weak<()>>,
}

impl Server {
    async fn run(&mut self) {
        let mut poller = self.p.poller();
        let mut sweep = Instant::now() + self.p.ttl;
        let mut next = Instant::now();
        loop {
            sleep_until(next.min(sweep)).await;
            self.live.retain(|_, lease| lease.strong_count() > 0);
            self.cleaning.retain(|_, lease| lease.strong_count() > 0);
            self.deleting.retain(|_, lease| lease.strong_count() > 0);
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
        let entries: Vec<_> = match &self.store {
            Opened::Wal(s) => s
                .list("sessions")
                .await?
                .into_iter()
                .map(|name| (name, None))
                .collect(),
            Opened::Drive(s) => s
                .announcements()
                .await?
                .into_iter()
                .map(|(name, file)| (name, Some(file)))
                .collect(),
        };
        // Drive uses the listing's Date/createdTime. Other stores measure
        // admission TTL from first sight, never from the peer's timestamp.
        let now = Instant::now();
        let mut accepted = false;
        let mut pending = HashMap::new();
        for (entry, file) in entries {
            if !safe_name(&entry) {
                continue;
            }
            let first = self
                .pending
                .remove(&entry)
                .unwrap_or_else(|| file.as_ref().map_or(now, drive::Listed::created));
            if let Some(id) = announcement(&entry) {
                let known = self.handled.contains_key(id) || self.live.contains_key(id);
                if !known && first.elapsed() < self.p.ttl {
                    if self.live.len() >= SESSION_LIMIT
                        || self.handled.len() >= MAX_ENTRIES
                        || self.cleaning.contains_key(id)
                    {
                        pending.insert(entry, first);
                        continue;
                    }
                    let Ok(permit) = self.tx.try_reserve() else {
                        pending.insert(entry, first);
                        continue;
                    };
                    let lease = Arc::new(());
                    let stream = match (&self.store, &file) {
                        (Opened::Wal(s), _) => stream::start(
                            s.clone(),
                            id,
                            self.p,
                            self.cancel.clone(),
                            Some(lease.clone()),
                        ),
                        (Opened::Drive(s), Some(file)) => {
                            let expires = first + self.p.ttl;
                            match tokio::time::timeout_at(expires, s.admit(id, file)).await {
                                Ok(Ok(Some(session))) if Instant::now() < expires => stream::slots(
                                    session,
                                    self.p,
                                    self.cancel.clone(),
                                    Some(lease.clone()),
                                ),
                                Ok(Err(TransportError::HttpStatus(400 | 409 | 413))) => {
                                    self.handled.insert(id.to_owned(), now);
                                    pending.insert(entry, first);
                                    continue;
                                }
                                _ => {
                                    pending.insert(entry, first);
                                    continue;
                                }
                            }
                        }
                        _ => continue,
                    };
                    self.live.insert(id.to_owned(), Arc::downgrade(&lease));
                    self.idle.remove(id);
                    permit.send(Ok(stream));
                    accepted = true;
                    self.handled.insert(id.to_owned(), now);
                } else if let Some(last) = self.handled.get_mut(id) {
                    *last = now;
                }
            }
            // A stale listing or failed cleanup must not cause another accept.
            // A Drive publisher may still be verifying a lost create
            // response. WAL can delete immediately, but never block polling
            // on a slow object service.
            if file.is_none() || first.elapsed() >= drive::RETENTION {
                let key = file.as_ref().map_or(entry.as_str(), drive::Listed::id);
                if !self.deleting.contains_key(key)
                    && let Ok(job) = self.gc.try_reserve()
                {
                    let lease = Arc::new(());
                    self.deleting.insert(key.to_owned(), Arc::downgrade(&lease));
                    job.send((
                        Cleanup::Announcement {
                            name: entry.clone(),
                            file_id: file.as_ref().map(|file| file.id().to_owned()),
                        },
                        lease,
                    ));
                }
            }
            pending.insert(entry, first);
        }
        self.pending = pending;
        Ok(accepted)
    }

    async fn collect(&mut self) -> Result<()> {
        let mut idle = HashSet::new();
        let ids = match &self.store {
            Opened::Wal(s) => s.list("streams").await?,
            Opened::Drive(s) => s.stream_ids().await?,
        };
        for id in ids {
            if !safe_name(&id) || self.live.contains_key(&id) || self.cleaning.contains_key(&id) {
                continue;
            }
            // Two consecutive TTL-spaced idle observations protect the last
            // downlink segments while the client is still draining them.
            if self.idle.contains(&id)
                && let Ok(job) = self.gc.try_reserve()
            {
                let lease = Arc::new(());
                self.cleaning.insert(id.clone(), Arc::downgrade(&lease));
                job.send((Cleanup::Stream(id), lease));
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
