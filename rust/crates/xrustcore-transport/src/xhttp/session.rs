//! A split upload may arrive before its GET. Only the GET claims the queue;
//! dropping its response body retires the ID, including any streaming POST.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use http::StatusCode;
use hyper::body::Incoming;
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use xrustcore_session::CancellationToken;

use super::Mode;

pub(super) struct Packet {
    pub bytes: Bytes,
    pub budget: OwnedSemaphorePermit,
}

pub(super) enum Upload {
    Packet(u64, Packet),
    Stream(Incoming),
}

struct Entry {
    sender: mpsc::Sender<Upload>,
    receiver: Option<mpsc::Receiver<Upload>>,
    mode: Option<Mode>,
    end: CancellationToken,
}

#[derive(Clone)]
pub(super) struct Sessions {
    entries: Arc<Mutex<HashMap<String, Entry>>>,
    limit: usize,
    cancel: CancellationToken,
}

impl Sessions {
    pub(super) fn new(limit: usize, cancel: CancellationToken) -> Self {
        Self {
            entries: Arc::default(),
            limit,
            cancel,
        }
    }

    fn access<T>(
        &self,
        id: &str,
        bind: bool,
        f: impl FnOnce(&mut Entry) -> Result<T, StatusCode>,
    ) -> Result<T, StatusCode> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= 1024 && !entries.contains_key(id) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let entry = entries.entry(id.to_owned()).or_insert_with(|| {
            let (sender, receiver) = mpsc::channel(self.limit);
            let end = self.cancel.child_token();
            if !bind {
                let id = id.to_owned();
                let map = Arc::downgrade(&self.entries);
                let token = end.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = token.cancelled() => return,
                        () = tokio::time::sleep(Duration::from_secs(30)) => {}
                    }
                    if let Some(map) = map.upgrade() {
                        let mut entries = map.lock().unwrap_or_else(|e| e.into_inner());
                        if !token.is_cancelled()
                            && entries.get(&id).is_some_and(|e| e.receiver.is_some())
                        {
                            entries.remove(&id);
                            token.cancel();
                        }
                    }
                });
            }
            Entry {
                sender,
                receiver: Some(receiver),
                mode: None,
                end,
            }
        });
        f(entry)
    }

    pub(super) fn bind(&self, id: String) -> Result<(Binding, Queue), StatusCode> {
        let (receiver, end) = self.access(&id, true, |entry| {
            let receiver = entry.receiver.take().ok_or(StatusCode::FORBIDDEN)?;
            Ok((receiver, entry.end.clone()))
        })?;
        Ok((
            Binding {
                session: Some((self.clone(), id)),
                end,
            },
            Queue {
                receiver,
                pending: BTreeMap::new(),
                next: 0,
                limit: self.limit,
            },
        ))
    }

    pub(super) async fn upload(
        &self,
        id: &str,
        upload: Upload,
    ) -> Result<CancellationToken, StatusCode> {
        let (sender, end) = self.access(id, false, |entry| {
            let mode = match upload {
                Upload::Stream(_) => Mode::Stream,
                Upload::Packet(..) => Mode::Packet,
            };
            if entry.mode == Some(Mode::Stream) || (entry.mode.is_some() && mode == Mode::Stream) {
                return Err(StatusCode::CONFLICT);
            }
            entry.mode = Some(mode);
            Ok((entry.sender.clone(), entry.end.clone()))
        })?;
        tokio::select! {
            biased;
            () = end.cancelled() => Err(StatusCode::CONFLICT),
            sent = sender.send(upload) => sent.map(|()| end.clone()).map_err(|_| StatusCode::CONFLICT),
        }
    }
}

pub(super) struct Binding {
    session: Option<(Sessions, String)>,
    pub end: CancellationToken,
}

impl Binding {
    pub(super) fn single(end: CancellationToken) -> Self {
        Self { session: None, end }
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        self.end.cancel();
        if let Some((sessions, id)) = &self.session {
            sessions
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(id);
        }
    }
}

pub(super) struct Queue {
    receiver: mpsc::Receiver<Upload>,
    pending: BTreeMap<u64, Packet>,
    next: u64,
    limit: usize,
}

impl Queue {
    pub(super) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Upload>> {
        loop {
            if let Some(packet) = self.pending.remove(&self.next) {
                self.next += 1;
                return Poll::Ready(Ok(Upload::Packet(self.next - 1, packet)));
            }
            let item =
                ready!(self.receiver.poll_recv(cx)).ok_or(io::ErrorKind::ConnectionAborted)?;
            match item {
                Upload::Stream(_) => return Poll::Ready(Ok(item)),
                Upload::Packet(seq, _) if seq == self.next => {
                    self.next += 1;
                    return Poll::Ready(Ok(item));
                }
                Upload::Packet(seq, packet) if seq > self.next => {
                    self.pending.entry(seq).or_insert(packet);
                    if self.pending.len() > self.limit {
                        self.receiver.close();
                        self.pending.clear();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "XHTTP reassembly overflow",
                        )));
                    }
                }
                _ => {} // already delivered
            }
        }
    }
}
