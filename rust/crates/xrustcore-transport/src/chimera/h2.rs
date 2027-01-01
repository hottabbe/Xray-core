//! Chimera's wire profile. h2 owns receive HPACK, stream state, send
//! backpressure and protocol validation. The adapter owns the browser
//! preface, outbound HPACK/HEADERS, RFC 9218 negotiation and receive credit.
mod body;
mod flow;
#[cfg(test)]
mod fuzz_tests;
mod hpack;
#[cfg(test)]
pub(super) mod tests;
mod wire;

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http::{Request, Response};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{Notify, mpsc, oneshot},
    time::Instant,
};

use super::{activity::Progress, connection::Outgoing};
pub(super) use body::{Incoming, send_body};
use flow::Flow;
use hpack::Block;
pub(super) use wire::Wire;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RESET: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const PRIORITY_UPDATE: u8 = 16;
const ACK: u8 = 1;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
pub(super) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub(super) const MAX_STREAMS: u32 = 250;
pub(super) const MAX_FRAME: u32 = 1 << 20;
const RESPONSE_BUFFER: u64 = 4096; // net/http handlerChunkWriteSize

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Profile {
    Client { route: bool },
    Server,
}

impl Profile {
    pub(super) fn connection(self) -> usize {
        if self == Self::Server {
            2 << 20
        } else {
            15 << 20
        }
    }

    pub(super) fn stream(self) -> usize {
        if self == Self::Server {
            1 << 20
        } else {
            6 << 20
        }
    }

    fn prelude(self, out: &mut Vec<u8>, limit: u32) {
        let settings: &[(u16, u32)] = match self {
            Self::Client { .. } => {
                out.extend(PREFACE);
                &[(1, 65536), (2, 0), (4, 6 << 20), (6, limit)]
            }
            // Go 1.27 net/http.Server, not chimerah2.Transport. The
            // header limit already includes adjustHTTP1MaxHeaderSize.
            Self::Server => &[
                (5, MAX_FRAME),
                (3, MAX_STREAMS),
                (6, limit),
                (1, 4096),
                (4, 1 << 20),
                (9, 1),
            ],
        };
        let mut bytes = Vec::new();
        for &(key, value) in settings {
            bytes.extend(key.to_be_bytes());
            bytes.extend(value.to_be_bytes());
        }
        frame(out, SETTINGS, 0, 0, &bytes);
        update(out, 0, self.connection() as u32 - 65535);
    }
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.extend([kind, flags]);
    out.extend(id.to_be_bytes());
    out.extend_from_slice(payload);
}

fn update(out: &mut Vec<u8>, id: u32, value: u32) {
    frame(out, WINDOW_UPDATE, 0, id, &value.to_be_bytes());
}

struct State {
    flow: Flow,
    headers: HashMap<u32, Block>,
    peer_limit: usize,
    max: usize,
    active: usize,
    pending_resets: usize,
    idle_since: Instant,
    draining: bool,
}

pub(super) struct Shared {
    inner: Mutex<State>,
    pub(super) progress: Progress,
    changed: Notify,
    driver: AtomicWaker,
}

pub(super) struct Slot(Arc<Shared>);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.active -= 1;
        if state.active == 0 {
            state.idle_since = Instant::now();
        }
        drop(state);
        self.0.changed.notify_waiters();
    }
}

// An outer deadline can cancel the wait before the reuse timer (or with
// that timer disabled). Don't leave an idle lane pinned to a zero limit
// or unacknowledged resets. A successful wait already owns an active slot.
struct SlotWait<'a>(&'a Shared);

impl Drop for SlotWait<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        if !state.draining && state.active == 0 && state.pending_resets >= state.max {
            state.draining = true;
            drop(state);
            self.0.changed.notify_waiters();
        }
    }
}

impl Shared {
    pub(super) fn new(profile: Profile) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(State {
                flow: Flow::new(profile),
                headers: HashMap::new(),
                peer_limit: usize::MAX,
                max: 100,
                active: 0,
                pending_resets: 0,
                idle_since: Instant::now(),
                draining: false,
            }),
            progress: Progress::default(),
            changed: Notify::new(),
            driver: AtomicWaker::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn draining(&self) -> bool {
        self.lock().draining
    }

    pub(super) fn drain(&self) {
        self.lock().draining = true;
        self.changed.notify_waiters();
    }

    pub(super) fn idle_since(&self) -> Option<Instant> {
        let state = self.lock();
        (state.active == 0).then_some(state.idle_since)
    }

    pub(super) fn reserve(self: &Arc<Self>) -> Option<Slot> {
        let mut state = self.lock();
        if state.draining || state.active + state.pending_resets >= state.max {
            return None;
        }
        state.active += 1;
        Some(Slot(self.clone()))
    }

    pub(super) async fn wait(self: &Arc<Self>) -> Option<Slot> {
        let _wait = SlotWait(self);
        loop {
            let change = self.changed.notified();
            if let Some(slot) = self.reserve() {
                return Some(slot);
            }
            if self.draining() {
                return None;
            }
            change.await;
        }
    }

    pub(super) fn response(
        &self,
        id: u32,
        res: &Response<Outgoing>,
        length: Option<u64>,
    ) -> io::Result<()> {
        // Only short unflushed bodies receive an implicit Content-Length.
        // Breaker chunks have no configured MIME; apply Go's text/binary
        // check to the same 512-byte prefix as DetectContentType.
        let inferred = match res.body() {
            Outgoing::Fixed(data)
                if !data.is_empty() && !res.headers().contains_key(http::header::CONTENT_TYPE) =>
            {
                let binary = data
                    .iter()
                    .take(512)
                    .any(|&v| matches!(v, 0..=8 | 11 | 14..=26 | 28..=31));
                Some(if binary {
                    "application/octet-stream"
                } else {
                    "text/plain; charset=utf-8"
                })
            }
            _ => None,
        };
        self.register(
            id,
            Block::response(res, length.filter(|&n| n <= RESPONSE_BUFFER), inferred),
        )
    }

    fn register(&self, id: u32, block: Block) -> io::Result<()> {
        let mut state = self.lock();
        if block.size() > state.peer_limit || state.headers.len() >= 512 {
            return Err(io::Error::other("HTTP/2 peer header limit"));
        }
        state.headers.insert(id, block);
        Ok(())
    }
}

type Opened = (h2::client::ResponseFuture, h2::SendStream<Bytes>);
struct Command {
    req: Request<()>,
    end: bool,
    result: oneshot::Sender<io::Result<Opened>>,
}

pub(super) struct Client {
    pub(super) shared: Arc<Shared>,
    commands: mpsc::Sender<Command>,
}

impl Client {
    pub(super) async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        mut socket: S,
        route: bool,
        limit: u32,
    ) -> io::Result<(Self, h2::PingPong)> {
        let profile = Profile::Client { route };
        // The dial owns the socket until the entire preface is flushed.
        // Cancellation here must not leave a blocked background driver.
        let mut prelude = Vec::new();
        profile.prelude(&mut prelude, limit);
        socket.write_all(&prelude).await?;
        socket.flush().await?;
        let shared = Shared::new(profile);
        let wire = Wire::new(socket, profile, limit, shared.clone(), None);
        let (sender, mut driver) = h2::client::Builder::new()
            .enable_push(false)
            .header_table_size(65536)
            // h2 releases internal credit in ~1/3-window batches. Leave
            // headroom; only the smaller wire windows are ever advertised.
            .initial_window_size(2 * profile.stream() as u32)
            .initial_connection_window_size(2 * profile.connection() as u32)
            .initial_max_send_streams(100)
            // h2's decoded-size comparison is >=, xnet's is >.
            .max_header_list_size(limit + 1)
            .max_send_buffer_size(16384)
            .handshake::<_, Bytes>(wire)
            .await
            .map_err(io::Error::other)?;
        let ping = driver.ping_pong().ok_or(io::ErrorKind::Unsupported)?;
        let (commands, mut rx) = mpsc::channel::<Command>(16);
        let state = shared.clone();
        tokio::spawn(async move {
            // Register the original block by the actual assigned ID before
            // polling h2 again. Cancelled requests cannot desynchronise HPACK.
            let requests = async {
                while let Some(mut cmd) = rx.recv().await {
                    if cmd.result.is_closed() {
                        continue;
                    }
                    let result = async {
                        let block = Block::request(&cmd.req)?;
                        // At the last available slot SendRequest retains a
                        // pending stream reference until poll_ready or drop.
                        // Do not wait for the next command to release it:
                        // cancellation must generate RST even at limit 1.
                        let mut request = sender.clone();
                        std::future::poll_fn(|cx| request.poll_ready(cx))
                            .await
                            .map_err(io::Error::other)?;
                        if block.size() > state.lock().peer_limit {
                            return Err(io::Error::other("HTTP/2 peer header limit"));
                        }
                        cmd.req.headers_mut().clear();
                        let opened = request
                            .send_request(cmd.req, cmd.end)
                            .map_err(io::Error::other)?;
                        state.register(opened.0.stream_id().as_u32(), block)?;
                        Ok(opened)
                    }
                    .await;
                    let _ = cmd.result.send(result);
                }
            };
            tokio::select! {
                _ = &mut driver => (),
                () = requests => {
                    drop(sender);
                    let _ = driver.await;
                }
            }
            state.drain();
        });
        Ok((Self { shared, commands }, ping))
    }

    pub(super) async fn send(
        &self,
        request: Request<Outgoing>,
        slot: Option<Slot>,
    ) -> io::Result<Response<Incoming>> {
        use hyper::body::Body;
        let (parts, body) = request.into_parts();
        let end = body.is_end_stream();
        let (result, rx) = oneshot::channel();
        self.commands
            .send(Command {
                req: Request::from_parts(parts, ()),
                end,
                result,
            })
            .await
            .map_err(|_| io::ErrorKind::NotConnected)?;
        let (response, tx) = rx.await.map_err(|_| io::ErrorKind::NotConnected)??;
        let id = response.stream_id().as_u32();
        let mut guard = body::Guard::new(self.shared.clone(), id, slot);
        if !end {
            guard.start(body, tx);
        }
        let response = response.await.map_err(|e| {
            // h2 propagates GOAWAY only above last_stream_id. Like xnet,
            // never retry an error GOAWAY on the first stream.
            if e.is_remote()
                && e.is_go_away()
                && (id > 1 || e.reason() == Some(h2::Reason::NO_ERROR))
            {
                io::Error::new(io::ErrorKind::NotConnected, e)
            } else {
                io::Error::other(e)
            }
        })?;
        Ok(response.map(|rx| Incoming::new(rx, guard)))
    }
}

#[cfg(test)]
mod golden {
    use super::*;

    #[test]
    fn go_transport_and_net_http_preludes() {
        let mut client = Vec::new();
        Profile::Client { route: true }.prelude(&mut client, 262144);
        assert_eq!(&client[..24], PREFACE);
        assert_eq!(
            data_encoding::HEXLOWER.encode(&client[24..]),
            "00001804000000000000010001000000020000000000040060000000060004000000000408000000000000ef0001"
        );
        let mut server = Vec::new();
        Profile::Server.prelude(&mut server, 8192 + 320);
        assert_eq!(
            data_encoding::HEXLOWER.encode(&server),
            "0000240400000000000005001000000003000000fa000600002140000100001000000400100000000900000001000004080000000000001f0001"
        );
    }
}
