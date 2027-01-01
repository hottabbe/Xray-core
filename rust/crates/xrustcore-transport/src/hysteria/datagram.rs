//! InterConn wire contract: one complete UDPMessage per I/O operation.
//! The caller reserves four leading bytes, which Write replaces in place
//! on the wire. Read includes those bytes, just like Xray's InterConn.

use std::{
    collections::HashMap,
    io,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use quinn::Connection;
use tokio::{
    io::ReadBuf,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::Instant,
};
use xrustcore_session::CancellationToken;

use super::stream::Link;
use crate::{TransportError, http_common::Accepted};

const MAX_SESSIONS: usize = 256;
// Go's udpMessageChanSize, distinct from quic-go's 32-frame *send* queue.
// Share the original aggregate receive budget across all sessions so one
// slow consumer can absorb a full fragmented burst without increasing the
// connection's worst-case buffered payload.
const QUEUE: usize = 1024;
const CONNECTION_QUEUE: usize = MAX_SESSIONS * 32;
type Queued = (Bytes, OwnedSemaphorePermit);

/// One `read` or `write` is one datagram. Both sizes include the four-byte
/// session ID. Query the send limit again after a path MTU change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HysteriaDatagram {
    pub session_id: u32,
    pub max_payload: usize,
}

pub(super) struct Session {
    id: u32,
    rx: mpsc::Receiver<Queued>,
    activity: Arc<Mutex<Instant>>,
    pending: Option<PendingDatagram>,
}

struct PendingDatagram {
    data: Bytes,
    send: Pin<Box<dyn Future<Output = Result<(), quinn::SendDatagramError>> + Send>>,
}

impl Session {
    pub(super) fn info(&self, conn: &Connection) -> HysteriaDatagram {
        HysteriaDatagram {
            session_id: self.id,
            max_payload: conn.max_datagram_size().unwrap_or_default(),
        }
    }

    fn touch(&self) {
        *self.activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    pub(super) fn read(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() > 0
            && let Some((data, _permit)) = ready!(self.rx.poll_recv(cx))
        {
            self.touch();
            dst.put_slice(&data[..dst.remaining().min(data.len())]);
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn write(
        &mut self,
        cx: &mut Context<'_>,
        conn: &Connection,
        packet: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.rx.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if packet.len() < 4 || packet.len() > self.info(conn).max_payload {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Hysteria datagram size",
            )));
        }
        // A cancelled poll_write can be followed by a different message.
        // Only resume the pending send if it is still the requested payload.
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.data[4..] != packet[4..])
        {
            self.pending = None;
        }
        if self.pending.is_none() {
            let mut data = BytesMut::with_capacity(packet.len());
            data.put_u32(self.id);
            data.extend_from_slice(&packet[4..]);
            let data = data.freeze();
            // Go blocks at 32 queued frames. Quinn's non-waiting API would
            // silently evict earlier fragments while the pacer is asleep.
            if let Poll::Ready(result) = pin!(conn.send_datagram_wait(data.clone())).poll(cx) {
                result.map_err(io::Error::other)?;
                self.touch();
                return Poll::Ready(Ok(packet.len()));
            }
            let conn = conn.clone();
            self.pending = Some(PendingDatagram {
                data: data.clone(),
                send: Box::pin(async move { conn.send_datagram_wait(data).await }),
            });
        }
        let pending = self.pending.as_mut().unwrap();
        let result = ready!(pending.send.as_mut().poll(cx));
        self.pending = None;
        result.map_err(io::Error::other)?;
        self.touch();
        Poll::Ready(Ok(packet.len()))
    }
}

struct Entry {
    tx: mpsc::Sender<Queued>,
    activity: Arc<Mutex<Instant>>,
}

struct Table {
    sessions: HashMap<u32, Entry>,
    next: u32,
    closed: bool,
}

impl Table {
    fn open(&mut self, id: u32) -> Session {
        let activity = Arc::new(Mutex::new(Instant::now()));
        let (tx, rx) = mpsc::channel(QUEUE);
        self.sessions.insert(
            id,
            Entry {
                tx,
                activity: activity.clone(),
            },
        );
        Session {
            id,
            rx,
            activity,
            pending: None,
        }
    }
}

pub(super) struct Sessions(Mutex<Table>);

fn session_id(packet: &[u8]) -> Option<u32> {
    // ChromeParrot peers advertise a 65536-byte DATAGRAM frame limit, so Go's
    // Hysteria server may send datagrams larger than 1200 bytes (bounded by
    // its packet size). Accept any non-empty session-id-prefixed datagram.
    if packet.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes(packet.first_chunk().copied()?))
}

impl Sessions {
    pub(super) fn new() -> Self {
        Self(Mutex::new(Table {
            sessions: HashMap::new(),
            next: 1,
            closed: false,
        }))
    }

    pub(super) fn client(&self) -> Result<Session, TransportError> {
        let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if table.closed {
            return Err(io::Error::from(io::ErrorKind::NotConnected).into());
        }
        table.sessions.retain(|_, entry| !entry.tx.is_closed());
        if table.sessions.len() >= MAX_SESSIONS {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "too many Hysteria UDP sessions",
            )
            .into());
        }
        loop {
            let id = table.next;
            table.next = id.wrapping_add(1);
            if !table.sessions.contains_key(&id) {
                return Ok(table.open(id));
            }
        }
    }

    pub(super) async fn run(
        &self,
        conn: &Connection,
        server: Option<(
            &Arc<Link>,
            &mpsc::Sender<Accepted>,
            &CancellationToken,
            Duration,
        )>,
    ) {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        let capacity = Arc::new(Semaphore::new(CONNECTION_QUEUE));
        loop {
            tokio::select! {
                packet = conn.read_datagram() => {
                    let Ok(packet) = packet else { break };
                    let Some(id) = session_id(&packet) else { continue };
                    let Ok(slot) = capacity.clone().try_acquire_owned() else { continue };
                    let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = table.sessions.get(&id) && !entry.tx.is_closed() {
                        let _ = entry.tx.try_send((packet, slot));
                        continue;
                    }
                    let Some((link, out, cancel, _)) = server else { continue };
                    if table.sessions.len() >= MAX_SESSIONS {
                        table.sessions.retain(|_, entry| !entry.tx.is_closed());
                        if table.sessions.len() >= MAX_SESSIONS { continue; }
                    }
                    let Ok(permit) = out.try_reserve() else { continue };
                    let session = table.open(id);
                    if let Some(entry) = table.sessions.get(&id) {
                        let _ = entry.tx.try_send((packet, slot));
                    }
                    permit.send(Ok(link.datagram(session, cancel)));
                }
                _ = timer.tick() => {
                    let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
                    table.sessions.retain(|_, entry| !entry.tx.is_closed() && server.is_none_or(|(_,_,_,idle)| {
                        entry.activity.lock().unwrap_or_else(|e| e.into_inner()).elapsed() <= idle
                    }));
                }
            }
        }
        self.close();
    }

    pub(super) fn close(&self) {
        let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
        table.closed = true;
        table.sessions.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagrams_are_bounded_and_big_endian() {
        let bytes = [0x12, 0x34, 0x56, 0x78].repeat(400);
        for n in 0..=bytes.len() {
            assert_eq!(session_id(&bytes[..n]), (n >= 4).then_some(0x12345678));
        }
    }
}
