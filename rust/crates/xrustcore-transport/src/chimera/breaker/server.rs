use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header};
use tokio::{
    io::{AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, duplex, split},
    sync::{Mutex as AsyncMutex, mpsc, watch},
    time::{Instant, sleep, timeout},
};
use xrustcore_session::CancellationToken;

use super::{BURST, Chunk, EOF, IDLE, Id, MAX_CHUNK, Operation, WAIT, WINDOW, read_chunk};
use crate::{
    chimera::connection::{Outgoing, connection},
    http_common::{Accepted, Metadata},
};

const EXPIRY: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 128;
type Table = Mutex<HashMap<Id, Arc<Session>>>;

pub(in crate::chimera) struct Sessions {
    table: Arc<Table>,
    cancel: CancellationToken,
    streams: mpsc::Sender<Accepted>,
}

#[derive(Default)]
struct Ring {
    ack: u64,
    chunks: VecDeque<Chunk>,
    eof: bool,
}

impl Ring {
    fn next(&self) -> u64 {
        self.ack + self.chunks.len() as u64
    }

    fn acknowledge(&mut self, seq: u64, ack: u64) -> Result<bool, ()> {
        if ack > self.next() || seq < self.ack || ack > seq || seq - ack >= WINDOW as u64 {
            return Err(());
        }
        if ack <= self.ack {
            return Ok(false);
        }
        self.chunks.drain(..(ack - self.ack) as usize);
        self.ack = ack;
        Ok(true)
    }

    fn push(&mut self, chunk: Chunk) -> Result<(), ()> {
        if self.eof || self.chunks.len() == WINDOW || self.next() == u64::MAX {
            return Err(());
        }
        self.eof = chunk.eof;
        self.chunks.push_back(chunk);
        Ok(())
    }

    fn get(&self, seq: u64) -> Result<Option<Chunk>, ()> {
        let i = usize::try_from(seq.checked_sub(self.ack).ok_or(())?).map_err(|_| ())?;
        Ok(self.chunks.get(i).cloned().or_else(|| {
            self.eof.then(|| Chunk {
                eof: true,
                ..Default::default()
            })
        }))
    }
}

struct Session {
    upload: AsyncMutex<(u64, WriteHalf<DuplexStream>)>,
    down: watch::Sender<Ring>,
    touch: Mutex<Instant>,
    end: CancellationToken,
}

impl Sessions {
    pub(in crate::chimera) fn new(
        cancel: CancellationToken,
        streams: mpsc::Sender<Accepted>,
    ) -> Self {
        Self {
            table: Arc::default(),
            cancel,
            streams,
        }
    }

    fn lookup(&self, id: &Id, op: Operation, meta: Arc<Metadata>) -> Result<Arc<Session>, ()> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        if self.cancel.is_cancelled() {
            return Err(());
        }
        if let Some(session) = table.get(id) {
            let session = session.clone();
            if op == Operation::Close {
                table.remove(id);
                session.end.cancel();
            }
            return Ok(session);
        }
        if op != Operation::Open || table.len() >= MAX_SESSIONS {
            return Err(());
        }
        let permit = self.streams.try_reserve().map_err(|_| ())?;
        let (app, worker) = duplex(MAX_CHUNK);
        let (reader, writer) = split(worker);
        let end = self.cancel.child_token();
        let session = Arc::new(Session {
            upload: AsyncMutex::new((0, writer)),
            down: watch::channel(Ring::default()).0,
            touch: Mutex::new(Instant::now()),
            end: end.clone(),
        });
        table.insert(id.clone(), session.clone());
        permit.send(Ok(connection(app, meta, None, end, None)));
        tokio::spawn(
            session
                .clone()
                .run(reader, id.clone(), Arc::downgrade(&self.table)),
        );
        Ok(session)
    }

    pub(in crate::chimera) async fn handle(
        &self,
        id: Id,
        op: Operation,
        body: Bytes,
        meta: Arc<Metadata>,
    ) -> Result<Response<Outgoing>, ()> {
        let s = self.lookup(&id, op, meta)?;
        let mut response = Response::new(Outgoing::Fixed(Bytes::new()));
        *response.status_mut() = StatusCode::NO_CONTENT;
        match op {
            Operation::Open | Operation::Close => {}
            Operation::Up(seq) => s.upload(seq, body).await?,
            Operation::Down { seq, ack, active } => {
                if let Some(chunk) = s.download(seq, ack, active).await? {
                    *response.status_mut() = StatusCode::OK;
                    if chunk.eof {
                        response
                            .headers_mut()
                            .insert(EOF, HeaderValue::from_static("1"));
                    }
                    response
                        .headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    *response.body_mut() = Outgoing::Fixed(chunk.data);
                }
            }
        }
        Ok(response)
    }
}

impl Drop for Sessions {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Session {
    fn touch(&self) {
        *self.touch.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    async fn run(self: Arc<Self>, reader: ReadHalf<DuplexStream>, id: Id, table: Weak<Table>) {
        let expire = async {
            loop {
                sleep(IDLE).await;
                if self
                    .touch
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed()
                    >= EXPIRY
                {
                    break;
                }
            }
        };
        tokio::select! {
            () = self.end.cancelled() => (),
            () = expire => (),
            _ = self.produce(reader) => (),
        }
        self.end.cancel();
        if let Some(table) = table.upgrade() {
            let mut table = table.lock().unwrap_or_else(|e| e.into_inner());
            if table.get(&id).is_some_and(|s| Arc::ptr_eq(s, &self)) {
                table.remove(&id);
            }
        }
    }

    async fn produce(&self, mut reader: ReadHalf<DuplexStream>) -> Result<(), ()> {
        let mut rx = self.down.subscribe();
        loop {
            while rx.borrow_and_update().chunks.len() >= WINDOW {
                rx.changed().await.map_err(|_| ())?;
            }
            let chunk = read_chunk(&mut reader, false).await.map_err(|_| ())?;
            let eof = chunk.eof;
            if !self.down.send_if_modified(|r| r.push(chunk).is_ok()) {
                return Err(());
            }
            // EOF must stay available for retransmission until close/expiry.
            if eof {
                return std::future::pending().await;
            }
        }
    }

    async fn upload(&self, seq: u64, data: Bytes) -> Result<(), ()> {
        if !(1..=MAX_CHUNK).contains(&data.len()) {
            return Err(());
        }
        let mut guard = self.upload.lock().await;
        let (next, writer) = &mut *guard;
        if self.end.is_cancelled() {
            return Err(());
        }
        if seq == *next {
            // A cancellation after a partial pipe write must never make
            // those bytes replayable on the next POST.
            let fail = self.end.clone().drop_guard();
            tokio::select! {
                () = self.end.cancelled() => return Err(()),
                result = timeout(WAIT, writer.write_all(&data)) => result.map_err(|_| ())?.map_err(|_| ())?,
            }
            *next = next.checked_add(1).ok_or(())?;
            fail.disarm();
        } else if next.checked_sub(1) != Some(seq) {
            return Err(());
        }
        self.touch();
        Ok(())
    }

    async fn download(&self, seq: u64, ack: u64, active: bool) -> Result<Option<Chunk>, ()> {
        let mut rx = self.down.subscribe();
        let mut result = Ok(false);
        self.down.send_if_modified(|r| {
            result = r.acknowledge(seq, ack);
            result == Ok(true)
        });
        result?;
        self.touch();
        let wait = if active { BURST } else { IDLE };
        let part = async {
            loop {
                if let Some(chunk) = rx.borrow_and_update().get(seq)? {
                    return Ok(Some(chunk));
                }
                rx.changed().await.map_err(|_| ())?;
            }
        };
        tokio::select! {
            biased;
            () = self.end.cancelled() => Err(()),
            result = timeout(wait, part) => result.unwrap_or(Ok(None)),
        }
    }
}
