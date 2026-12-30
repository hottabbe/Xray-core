//! Per-direction XDrive WAL. Local PUTs are atomic. Template stores may
//! expose partial writes, so their segments also require a SHA-256 commit.

use std::{collections::HashMap, io, time::Duration};

use bytes::Bytes;
use futures_util::{
    StreamExt,
    stream::{self, FuturesUnordered},
};
use ring::digest::{SHA256, digest};
use tokio::{
    sync::{Notify, mpsc},
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};

use super::{MAX_SEGMENT, Params, Result, Storage, invalid_data, stream::Command};

const COMMIT_BYTES: usize = 48;

fn commit(data: &[u8]) -> [u8; COMMIT_BYTES] {
    let mut record = [0; COMMIT_BYTES];
    record[..8].copy_from_slice(b"XDWALC01");
    record[8..16].copy_from_slice(&(data.len() as u64).to_be_bytes());
    record[16..].copy_from_slice(digest(&SHA256, data).as_ref());
    record
}

fn object(prefix: &str, seq: i64, suffix: &str) -> String {
    format!("{prefix}/{seq:09}.{suffix}")
}

fn parse(name: &str) -> Option<(i64, &str)> {
    let (number, suffix) = name.rsplit_once('.')?;
    if !matches!(suffix, "seg" | "err" | "end" | "commit")
        || !number.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((number.parse().ok()?, suffix))
}

async fn upload(store: &dyn Storage, prefix: &str, seq: i64, data: Bytes) -> Result<()> {
    let result = async {
        store.put(&object(prefix, seq, "seg"), data.clone()).await?;
        if store.needs_commit() {
            store
                .put(
                    &object(prefix, seq, "commit"),
                    Bytes::copy_from_slice(&commit(&data)),
                )
                .await?;
        }
        Ok(())
    }
    .await;
    if result.is_err() {
        let _ = timeout(
            Duration::from_secs(1),
            store.put(&object(prefix, seq, "err"), Bytes::new()),
        )
        .await;
    }
    result
}

pub(super) async fn send(
    store: &dyn Storage,
    prefix: &str,
    p: Params,
    rx: &mut mpsc::Receiver<Command>,
    wake: &Notify,
) -> Result<()> {
    let mut uploads = FuturesUnordered::new();
    let limit = p.concurrency.min((32 << 20) / p.segment);
    let mut seq = 0i64;
    let mut buf = Vec::new();
    let mut tick = Instant::now();
    let mut last_size = 0;
    let mut held = 0;
    loop {
        // Flush when full, when growth stops, or after eight coalesced ticks.
        // No timer runs while the writer is idle.
        let (mut data, flush, closing) = tokio::select! {
            result = uploads.next(), if !uploads.is_empty() => {
                if let Some(result) = result { result?; }
                continue;
            }
            () = sleep_until(tick), if !buf.is_empty() => {
                if buf.len() > last_size && held < 8 {
                    last_size = buf.len();
                    held += 1;
                    tick = Instant::now() + p.flush;
                    continue;
                }
                (Bytes::new(), None, false)
            }
            command = rx.recv() => match command {
                Some(Command::Data(data)) => {
                    wake.notify_one();
                    (data, None, false)
                }
                Some(Command::Flush(done)) => (Bytes::new(), Some(done), false),
                None => (Bytes::new(), None, true),
            }
        };
        loop {
            if buf.is_empty() {
                tick = Instant::now() + p.flush;
            }
            let n = data.len().min(p.segment - buf.len());
            buf.extend_from_slice(&data.split_to(n));
            if buf.is_empty() || (n > 0 && buf.len() < p.segment) {
                break;
            }
            if uploads.len() >= limit
                && let Some(result) = uploads.next().await
            {
                result?;
            }
            uploads.push(upload(store, prefix, seq, std::mem::take(&mut buf).into()));
            seq = seq
                .checked_add(1)
                .ok_or_else(|| invalid_data("XDrive sequence overflow"))?;
            (last_size, held) = (0, 0);
            if data.is_empty() {
                break;
            }
        }
        if flush.is_some() || closing {
            while let Some(result) = uploads.next().await {
                result?;
            }
            if let Some(done) = flush {
                let _ = done.send(());
            }
            if closing {
                return store.put(&object(prefix, seq, "end"), Bytes::new()).await;
            }
        }
    }
}

async fn fetch(store: &dyn Storage, prefix: &str, seq: i64, entry: &str) -> Result<Option<Bytes>> {
    let Some(data) = store.get(&format!("{prefix}/{entry}"), MAX_SEGMENT).await? else {
        return Ok(None);
    };
    if data.is_empty() {
        return Ok(None);
    }
    if store.needs_commit() {
        let record = store
            .get(&object(prefix, seq, "commit"), COMMIT_BYTES)
            .await?;
        if record.as_deref() != Some(&commit(&data)) {
            return Ok(None);
        }
    }
    Ok(Some(data))
}

struct Reader<'a> {
    store: &'a dyn Storage,
    prefix: &'a str,
    p: Params,
    tx: &'a mpsc::Sender<Bytes>,
    discard: Option<mpsc::Sender<String>>,
    seq: i64,
    hole: Option<Instant>,
}

impl Reader<'_> {
    fn hole_error(&self) -> crate::TransportError {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("XDrive segment {} did not complete", self.seq),
        )
        .into()
    }

    fn discard(&self, name: &str) {
        if let Some(tx) = &self.discard {
            // The listener's idle sweep also covers missed deletes.
            let _ = tx.try_send(format!("{}/{name}", self.prefix));
        }
    }

    async fn run(mut self, wake: &Notify) -> Result<()> {
        let mut poller = self.p.poller();
        loop {
            let polled = Instant::now();
            let before = self.seq;
            if self.poll().await? {
                let _ = self.tx.send(Bytes::new()).await;
                return Ok(());
            }
            let mut delay = poller.next(self.seq != before);
            if let Some(deadline) = self.hole {
                if deadline <= Instant::now() {
                    return Err(self.hole_error());
                }
                delay = delay.min(deadline.saturating_duration_since(Instant::now()));
            }
            tokio::select! {
                () = sleep(delay) => (),
                () = wake.notified() => {
                    poller.next(true);
                    sleep_until(polled + self.p.min_poll).await;
                }
            }
        }
    }

    async fn poll(&mut self) -> Result<bool> {
        let list = self.store.list(self.prefix);
        let listed = match self.hole {
            Some(deadline) => timeout_at(deadline, list)
                .await
                .map_err(|_| self.hole_error())??,
            None => list.await?,
        };
        let mut pending = HashMap::new();
        let mut through = -1;
        for name in &listed {
            let Some((seq, suffix)) = parse(name) else {
                continue;
            };
            if seq < self.seq || (suffix == "commit" && !self.store.needs_commit()) {
                continue;
            }
            through = through.max(seq);
            if suffix == "commit" {
                continue;
            }
            let entry = pending.entry(seq).or_insert((name, suffix));
            if suffix == "err" {
                *entry = (name, suffix);
            } else if entry.1 != "err" && entry.0 != name {
                return Err(invalid_data("conflicting XDrive WAL entries"));
            }
        }
        while let Some(&(name, suffix)) = pending.get(&self.seq) {
            if suffix == "err" {
                self.discard(name);
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "peer failed to store XDrive segment",
                )
                .into());
            }
            if suffix == "end" {
                self.discard(name);
                return Ok(true);
            }
            let (store, prefix) = (self.store, self.prefix);
            // A peer may choose a larger segment size than our writer. Bound
            // in-flight downloads using the protocol maximum, not p.segment.
            let batch = (self.seq..=through).map_while(|seq| {
                let &(entry, "seg") = pending.get(&seq)? else {
                    return None;
                };
                Some(async move {
                    Ok::<_, crate::TransportError>((entry, fetch(store, prefix, seq, entry).await?))
                })
            });
            let mut downloads = stream::iter(batch).buffered(self.p.concurrency.min(2));
            loop {
                let next = match self.hole {
                    Some(deadline) => timeout_at(deadline, downloads.next())
                        .await
                        .map_err(|_| self.hole_error())?,
                    None => downloads.next().await,
                };
                let Some(result) = next else { break };
                let (entry, Some(data)) = result? else {
                    self.hole
                        .get_or_insert_with(|| Instant::now() + self.p.hole);
                    return Ok(false);
                };
                if self.tx.send(data).await.is_err() {
                    return Ok(true);
                }
                self.discard(entry);
                if store.needs_commit() {
                    self.discard(&format!("{:09}.commit", self.seq));
                }
                self.seq = self
                    .seq
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("XDrive sequence overflow"))?;
                self.hole = None;
            }
        }
        // Idle sessions never time out just because no bytes were written.
        // Once observed, a gap stays timed even if a stale LIST loses it.
        if through >= self.seq {
            self.hole
                .get_or_insert_with(|| Instant::now() + self.p.hole);
        }
        Ok(false)
    }
}

pub(super) async fn receive(
    store: &dyn Storage,
    prefix: &str,
    p: Params,
    server: bool,
    tx: &mpsc::Sender<Bytes>,
    wake: &Notify,
) -> Result<()> {
    let (discard, mut names) = mpsc::channel::<String>(4 * p.concurrency);
    let reader = Reader {
        store,
        prefix,
        p,
        tx,
        discard: server.then_some(discard),
        seq: 0,
        hole: None,
    };
    let cleanup = async {
        while let Some(name) = names.recv().await {
            let _ = store.delete(&name).await;
        }
        Ok(())
    };
    tokio::try_join!(reader.run(wake), cleanup)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;
    use xrustcore_core::async_trait;
    use xrustcore_session::CancellationToken;

    #[derive(Default)]
    struct Denied(Mutex<Vec<String>>);

    #[async_trait]
    impl Storage for Denied {
        async fn list(&self, _: &str) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        async fn get(&self, _: &str, _: usize) -> Result<Option<Bytes>> {
            Ok(None)
        }
        async fn delete(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn put(&self, name: &str, _: Bytes) -> Result<()> {
            self.0.lock().unwrap().push(name.into());
            if name.ends_with(".seg") {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn failed_put_preserves_cause_and_publishes_err_instead_of_end() {
        let store = Arc::new(Denied::default());
        let mut stream = super::super::stream::start(
            store.clone(),
            "id",
            Params::new(&Default::default()),
            CancellationToken::new(),
            None,
        );
        stream.write_all(b"denied").await.unwrap();
        let error = timeout(Duration::from_secs(2), stream.flush())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            *store.0.lock().unwrap(),
            [
                "streams/id/c2s/000000000.seg",
                "streams/id/c2s/000000000.err"
            ]
        );
        assert_eq!(
            stream.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn object_names_and_go_commit() {
        assert_eq!(object("p", 8, "seg"), "p/000000008.seg");
        assert_eq!(object("p", 1_000_000_000, "end"), "p/1000000000.end");
        assert_eq!(parse("008.err"), Some((8, "err")));
        for name in [
            "-1.end",
            "1.x",
            "1.seg.seg",
            "1.seg/2.seg",
            "9223372036854775808.seg",
        ] {
            assert!(parse(name).is_none());
        }
        assert_eq!(
            data_encoding::HEXLOWER.encode(&commit(b"abc")),
            "584457414c4330310000000000000003ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
