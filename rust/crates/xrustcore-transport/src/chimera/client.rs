//! HTTP/2 integration over an injected, already authenticated TLS backend.
//! Hyper implements standard H2. This adapter does not promise a browser's
//! SETTINGS order, PRIORITY behavior or Route12 WINDOW_UPDATE thresholds.

use std::{error::Error, future::poll_fn, io, pin::Pin, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use hyper::{
    body::{Body, Incoming},
    client::conn::http2,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    sync::Mutex,
    time::{Instant, sleep, timeout},
};
use tokio_util::io::InspectReader;
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    ClientPlan,
    activity::{Frames, Progress},
    breaker::{BreakerClient, Exchange, MAX_CHUNK},
    companion::{exchange_on, expect_greeting},
    connection::{self, Outgoing},
    probe::{self, BodyRead, Observation, SIZE, TIMEOUT},
    traffic::{Companion, Control, EXTRA_IDLE, PRIMARY_IDLE, StreamPool},
};
use crate::{AsyncStream, BoxStream, TransportError, http_common::Metadata, stream::with_budget};

/// Keep probe and breaker sockets separate from reusable data lanes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Data,
    Probe,
    Breaker,
    Companion,
}

pub struct Handshake<S> {
    pub socket: S,
    pub extended_master_secret: bool,
    pub leaf_spki: Vec<u8>,
}

/// One implementation per immutable profile + destination. Return a new
/// PKIX-verified socket **before** the tunnel greeting, EMS and verified
/// leaf SPKI DER. A Route12 backend owns its SID-MAC and ticket cache.
#[async_trait]
pub trait VerifiedDial: Send + Sync {
    type Socket: AsyncStream + 'static;
    async fn connect(
        &self,
        plan: &ClientPlan,
        purpose: Purpose,
    ) -> io::Result<Handshake<Self::Socket>>;

    /// TLS 1.3 exporter for a negotiated MAX control socket.
    fn export(
        &self,
        _socket: &Self::Socket,
        _label: &[u8],
        _context: &[u8],
    ) -> io::Result<[u8; 26]> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

struct Channel {
    sender: http2::SendRequest<Outgoing>,
    meta: Arc<Metadata>,
    progress: Arc<Progress>,
    closed: CancellationToken,
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

enum ControlSocket<S: AsyncStream> {
    Exporter(S),
    Ping {
        _sender: h2::client::SendRequest<Bytes>,
        driver: Box<h2::client::Connection<S, Bytes>>,
        ping: h2::PingPong,
    },
}

type Lane = Arc<Mutex<Option<Arc<Channel>>>>;

pub struct HttpClient<D> {
    pub(super) plan: ClientPlan,
    dial: D,
    pool: Option<Arc<StreamPool>>,
    lanes: Vec<Lane>,
}

impl ClientPlan {
    pub(super) fn verify_tls(
        &self,
        tls: crate::tls::TlsInfo<'_>,
        ems: bool,
        spki: &[u8],
        bootstrap: bool,
    ) -> io::Result<()> {
        if tls.resumed && !self.resumption() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if let Some(route) = &self.config.route12 {
            route
                .verify_handshake(tls, ems, Some(spki), bootstrap)
                .map_err(io::Error::other)?;
        } else if tls.alpn != Some(b"h2")
            || (tls.version != self.versions.0 && tls.version != self.versions.1)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

impl<D: VerifiedDial> HttpClient<D> {
    pub fn new(plan: ClientPlan, dial: D) -> Self {
        let pool = StreamPool::new(&plan).map(Arc::new);
        let lanes = (0..plan.config.traffic.lanes())
            .map(|_| Arc::default())
            .collect();
        Self {
            plan,
            dial,
            pool,
            lanes,
        }
    }

    pub fn breaker(&self) -> Result<BreakerClient<'_, Self>, TransportError> {
        BreakerClient::new(&self.plan, self)
    }

    pub(super) async fn socket(&self, purpose: Purpose) -> io::Result<D::Socket> {
        let Handshake {
            mut socket,
            extended_master_secret: ems,
            leaf_spki: spki,
        } = self.dial.connect(&self.plan, purpose).await?;
        let tls = socket.tls_info().ok_or(io::ErrorKind::PermissionDenied)?;
        self.plan.verify_tls(tls, ems, &spki, false)?;
        if self.plan.config.tls13_full() {
            expect_greeting(&mut socket).await?;
        }
        Ok(socket)
    }

    async fn channel(&self, socket: D::Socket) -> io::Result<Arc<Channel>> {
        let meta = Arc::new(Metadata::from_socket(&socket));
        let progress = Arc::new(Progress::default());
        let observer = self.plan.config.reuse_timeout.map(|_| progress.clone());
        let mut frames = Frames::default();
        let socket = InspectReader::new(socket, move |bytes: &[u8]| {
            if let Some(epoch) = &observer {
                frames.inspect(bytes, |h| epoch.received(h));
            }
        });
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder
            .header_table_size(65536)
            .initial_stream_window_size(6 << 20)
            .initial_connection_window_size(15 << 20)
            .max_header_list_size(self.plan.config.client_header_limit)
            .max_send_buf_size(16384);
        let (sender, driver) = builder
            .handshake(TokioIo::new(socket))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = driver.await;
        });
        Ok(Arc::new(Channel {
            sender,
            meta,
            progress,
            closed: CancellationToken::new(),
        }))
    }

    async fn pooled(
        &self,
        index: usize,
        pool: &Arc<StreamPool>,
    ) -> io::Result<(Arc<Channel>, bool)> {
        let lane = &self.lanes[index];
        let mut slot = lane.lock().await;
        if let Some(channel) = slot.as_ref().filter(|c| !c.sender.is_closed()) {
            return Ok((channel.clone(), true));
        }
        let channel = self.channel(self.socket(Purpose::Data).await?).await?;
        *slot = Some(channel.clone());
        let closed = channel.closed.clone();
        let (lane, pool, entry) = (
            Arc::downgrade(lane),
            Arc::downgrade(pool),
            Arc::downgrade(&channel),
        );
        tokio::spawn(async move {
            let idle = if index == 0 { PRIMARY_IDLE } else { EXTRA_IDLE };
            let mut delay = idle;
            loop {
                tokio::select! {
                    () = sleep(delay) => (),
                    () = closed.cancelled() => break,
                }
                let (Some(lane), Some(pool)) = (lane.upgrade(), pool.upgrade()) else {
                    break;
                };
                let mut slot = lane.lock().await;
                if !slot
                    .as_ref()
                    .is_some_and(|c| Arc::downgrade(c).ptr_eq(&entry))
                {
                    break;
                }
                delay = pool
                    .idle_since(index)
                    .map_or(idle, |t| idle.saturating_sub(t.elapsed()));
                if delay.is_zero() {
                    *slot = None;
                    break;
                }
            }
        });
        Ok((channel, false))
    }

    /// Only the first successful MAX POST yields a companion lease. The
    /// application owns the returned stream independently of `cancel`.
    pub async fn open(
        &self,
        cancel: &CancellationToken,
        budget: Duration,
    ) -> Result<(BoxStream, Option<Companion>), TransportError> {
        let budget = self
            .plan
            .config
            .open_timeout
            .map_or(budget, |d| d.min(budget));
        with_budget(cancel, budget, async {
            let pool = self
                .pool
                .as_ref()
                .ok_or(TransportError::Chimera("not in stream-one mode"))?;
            let mut reservation = pool.reserve()?;
            let index = reservation.lane();
            let request = self.plan.stream_request()?;
            loop {
                let (channel, reused) = self.pooled(index, pool).await?;
                let end = CancellationToken::new();
                let abort = end.clone().drop_guard();
                let (writer, frames) = connection::pipe(true, end.clone());
                let post = request.clone().map(|_| Outgoing::Stream(frames));
                let send = channel.sender.clone().send_request(post);
                let reply = if let Some(delay) = self.plan.config.reuse_timeout.filter(|_| reused) {
                    channel.progress.wait(delay, send).await
                } else {
                    Some(send.await)
                };
                let response = match reply {
                    Some(Ok(response)) => response,
                    result => {
                        let retry = match result.and_then(Result::err) {
                            None => Retry::Fresh, // no inbound progress on a reused socket
                            Some(error) => match retry(&error) {
                                Some(retry) => retry,
                                None if reused && (error.is_canceled() || error.is_closed()) => {
                                    Retry::Fresh
                                }
                                None => return Err(TransportError::Io(io::Error::other(error))),
                            },
                        };
                        if matches!(retry, Retry::Fresh) {
                            let mut slot = self.lanes[index].lock().await;
                            if slot.as_ref().is_some_and(|c| Arc::ptr_eq(c, &channel)) {
                                *slot = None;
                            }
                        }
                        if !reservation.retry_unsent() {
                            return Err(TransportError::Chimera("unsent POST retry exhausted"));
                        }
                        continue;
                    }
                };
                // Dropping a rejection resets the stream, without draining
                // a potentially unbounded body or following a Location.
                let companion = reservation.response(&response)?;
                abort.disarm();
                return Ok((
                    connection::client_stream(
                        response.into_body(),
                        writer,
                        channel.meta.clone(),
                        end,
                        reservation,
                    ),
                    companion,
                ));
            }
        })
        .await
    }

    /// Stop control activity and reject new reservations without closing
    /// existing application streams.
    pub fn retire(&self) {
        if let Some(pool) = &self.pool {
            pool.retire();
        }
        for lane in &self.lanes {
            if let Ok(mut slot) = lane.try_lock() {
                *slot = None;
            }
        }
    }

    async fn control_socket(&self, mode: Control) -> io::Result<ControlSocket<D::Socket>> {
        let socket = self.socket(Purpose::Companion).await?;
        if mode == Control::Exporter {
            return Ok(ControlSocket::Exporter(socket));
        }
        let (sender, mut driver) = h2::client::Builder::new()
            .enable_push(false)
            .header_table_size(65536)
            .initial_window_size(6 << 20)
            .initial_connection_window_size(15 << 20)
            .max_header_list_size(self.plan.config.client_header_limit)
            .handshake(socket)
            .await
            .map_err(io::Error::other)?;
        let ping = driver.ping_pong().ok_or(io::ErrorKind::Unsupported)?;
        Ok(ControlSocket::Ping {
            _sender: sender,
            driver: Box::new(driver),
            ping,
        })
    }

    /// Drive the lease returned by `open` on an independent connection.
    /// The legacy path only issues PINGs and never creates an HTTP stream.
    pub async fn run_companion(self: Arc<Self>, lease: Companion) {
        if !self.pool.as_ref().is_some_and(|p| p.owns(&lease)) {
            return;
        }
        let client = self.clone();
        lease.run(|mode| client.control_socket(mode), async move |socket, round| {
            match socket {
                ControlSocket::Exporter(io) => {
                    exchange_on(io, &self.plan.config.token, round, |io, label, context| {
                        self.dial.export(io, label, context)
                    }).await
                }
                ControlSocket::Ping { driver, ping, .. } => tokio::select! {
                    _ = driver => Err(io::ErrorKind::ConnectionAborted.into()),
                    reply = ping.ping(h2::Ping::opaque()) => reply.map(|_| ()).map_err(io::Error::other),
                },
            }
        }).await;
    }

    pub async fn probe_route12(&self, cancel: &CancellationToken) -> bool {
        probe::probe_route12(&self.plan, cancel, async |kind, req| {
            let Ok(Ok(socket)) = timeout(TIMEOUT, self.socket(Purpose::Probe)).await else {
                return Observation::Failed;
            };
            let deadline = Instant::now() + TIMEOUT;
            let Ok(Ok(channel)) = tokio::time::timeout_at(deadline, self.channel(socket)).await
            else {
                return Observation::Failed;
            };
            let req = req.map(|_| Outgoing::Fixed(Bytes::new()));
            let mut response =
                match tokio::time::timeout_at(deadline, channel.sender.clone().send_request(req))
                    .await
                {
                    Err(_) => return Observation::HeaderDeadline,
                    Ok(Err(_)) => return Observation::Failed,
                    Ok(Ok(r)) => r,
                };
            let mut bytes = 0;
            // A wrong status, length or encoding is immediately negative.
            // Never wait on an unrelated (possibly unending) cover response.
            let timed_out = kind == probe::Probe::Payload
                && probe::valid_payload(&response)
                && tokio::time::timeout_at(deadline, async {
                    while bytes < SIZE {
                        let Some(Ok(data)) = next(response.body_mut()).await else {
                            break;
                        };
                        bytes += data.len();
                    }
                })
                .await
                .is_err();
            Observation::Response(response.map(|_| BodyRead { bytes, timed_out }))
        })
        .await
    }
}

enum Retry {
    Same,
    Fresh,
}

/// Only a refused stream can be reopened on the same connection. h2
/// reports a remote GOAWAY to streams above the last accepted stream ID.
fn retry(error: &hyper::Error) -> Option<Retry> {
    let mut cause = error.source();
    while let Some(e) = cause {
        if let Some(e) = e.downcast_ref::<h2::Error>() {
            return match e.reason() {
                Some(h2::Reason::REFUSED_STREAM) if e.is_reset() => Some(Retry::Same),
                Some(h2::Reason::NO_ERROR | h2::Reason::REFUSED_STREAM)
                    if e.is_go_away() && e.is_remote() =>
                {
                    Some(Retry::Fresh)
                }
                _ => None,
            };
        }
        cause = e.source();
    }
    None
}

async fn next(body: &mut Incoming) -> Option<io::Result<Bytes>> {
    poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx))
        .await
        .map(|frame| {
            frame
                .map(|f| f.into_data().unwrap_or_default())
                .map_err(io::Error::other)
        })
}

#[async_trait]
impl<D: VerifiedDial> Exchange for HttpClient<D> {
    type Socket = D::Socket;
    async fn dial(&self) -> io::Result<D::Socket> {
        self.socket(Purpose::Breaker).await
    }

    async fn send(
        &self,
        socket: D::Socket,
        request: Request<Bytes>,
    ) -> io::Result<Response<Bytes>> {
        let channel = self.channel(socket).await?;
        let response = channel
            .sender
            .clone()
            .send_request(request.map(Outgoing::Fixed))
            .await
            .map_err(io::Error::other)?;
        let (parts, mut body) = response.into_parts();
        let mut data = Vec::new();
        if matches!(parts.status, StatusCode::OK | StatusCode::NO_CONTENT) {
            while let Some(frame) = next(&mut body).await {
                let bytes = frame?;
                data.extend_from_slice(&bytes[..bytes.len().min(MAX_CHUNK + 1 - data.len())]);
                if data.len() > MAX_CHUNK {
                    break;
                }
            }
        }
        Ok(Response::from_parts(parts, data.into()))
    }
}
