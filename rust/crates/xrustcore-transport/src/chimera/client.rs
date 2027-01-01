//! HTTP/2 integration over an injected, already authenticated TLS backend.

use std::{io, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use tokio::{
    sync::Mutex,
    time::{Instant, sleep, timeout},
};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{
    ClientPlan,
    breaker::{BreakerClient, Exchange, MAX_CHUNK},
    companion::{exchange_on, expect_greeting},
    connection::{self, Outgoing},
    h2::{Client as H2, Slot},
    probe::{self, BodyRead, Observation, SIZE, TIMEOUT},
    traffic::{Companion, Control, EXTRA_IDLE, LANE_LIMIT, PRIMARY_IDLE, StreamPool},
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
    sender: H2,
    meta: Arc<Metadata>,
    closed: CancellationToken,
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

enum ControlSocket<S: AsyncStream> {
    Exporter(S),
    Ping { _sender: H2, ping: h2::PingPong },
}

type Lane = Arc<Mutex<Vec<Arc<Channel>>>>;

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

    async fn h2(&self, socket: D::Socket) -> io::Result<(H2, h2::PingPong)> {
        H2::connect(
            socket,
            self.plan.config.route12.is_some(),
            self.plan.config.client_header_limit,
        )
        .await
    }

    async fn channel(&self, socket: D::Socket) -> io::Result<Arc<Channel>> {
        let meta = Arc::new(Metadata::from_socket(&socket));
        let (sender, _) = self.h2(socket).await?;
        Ok(Arc::new(Channel {
            sender,
            meta,
            closed: CancellationToken::new(),
        }))
    }

    async fn pooled(&self, index: usize) -> io::Result<(Arc<Channel>, bool, Option<Slot>)> {
        let mut channels = self.lanes[index].lock().await;
        channels.retain(|c| !c.sender.shared.draining());
        for channel in channels.iter() {
            if let Some(slot) = channel.sender.shared.reserve() {
                return Ok((channel.clone(), true, Some(slot)));
            }
        }
        // MAX queues on the existing socket. Return it before waiting so
        // the same reuse timer covers both slot contention and the POST.
        if (self.plan.config.traffic.strict_max_concurrent_streams()
            || channels.len() >= LANE_LIMIT)
            && let Some(channel) = channels.first()
        {
            return Ok((channel.clone(), true, None));
        }
        let channel = self.channel(self.socket(Purpose::Data).await?).await?;
        let slot = channel.sender.shared.reserve();
        channels.push(channel.clone());
        self.expire(index, &channel);
        Ok((channel, false, slot))
    }

    fn expire(&self, index: usize, channel: &Arc<Channel>) {
        let closed = channel.closed.clone();
        let lane = Arc::downgrade(&self.lanes[index]);
        let entry = Arc::downgrade(channel);
        tokio::spawn(async move {
            let idle = if index == 0 { PRIMARY_IDLE } else { EXTRA_IDLE };
            let mut delay = idle;
            loop {
                tokio::select! {
                    () = sleep(delay) => (),
                    () = closed.cancelled() => break,
                }
                let (Some(lane), Some(channel)) = (lane.upgrade(), entry.upgrade()) else {
                    break;
                };
                let mut channels = lane.lock().await;
                delay = channel
                    .sender
                    .shared
                    .idle_since()
                    .map_or(idle, |t| idle.saturating_sub(t.elapsed()));
                if delay.is_zero() || channel.sender.shared.draining() {
                    // A queued opener can still hold an Arc after eviction.
                    channel.sender.shared.drain();
                    channels.retain(|c| !Arc::ptr_eq(c, &channel));
                    break;
                }
            }
        });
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
            let mut reuse_timeout = self.plan.config.reuse_timeout;
            loop {
                let (channel, reused, slot) = self.pooled(index).await?;
                let shared = &channel.sender.shared;
                let end = CancellationToken::new();
                let abort = end.clone().drop_guard();
                let (writer, frames) = connection::pipe(true, end.clone());
                let post = request.clone().map(|_| Outgoing::Stream(frames));
                let send = async {
                    let slot = match slot {
                        Some(slot) => slot,
                        None => {
                            tracing::debug!(lane = index, profile = ?self.plan.config.traffic,
                                "Chimera waiting for HTTP/2 stream slot");
                            shared.wait().await.ok_or(io::ErrorKind::NotConnected)?
                        }
                    };
                    channel.sender.send(post, Some(slot)).await
                };
                // Like Go's RoundTripOpt, only time reuse on the first attempt.
                let reply = if let Some(delay) = reuse_timeout.take().filter(|_| reused) {
                    shared.progress.wait(delay, send).await
                } else {
                    Some(send.await)
                };
                let response = match reply {
                    Some(Ok(response)) => response,
                    result => {
                        let retry = match result.and_then(Result::err) {
                            None => {
                                tracing::debug!(
                                    lane = index,
                                    "Chimera retiring silent reused HTTP/2 socket"
                                );
                                Retry::Fresh
                            }
                            Some(error) => match retry(&error) {
                                Some(retry) => retry,
                                None if reused && error.kind() == io::ErrorKind::NotConnected => {
                                    Retry::Fresh
                                }
                                None => return Err(TransportError::Io(error)),
                            },
                        };
                        if matches!(retry, Retry::Fresh) {
                            shared.drain();
                            self.lanes[index]
                                .lock()
                                .await
                                .retain(|c| !Arc::ptr_eq(c, &channel));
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
            if let Ok(mut channels) = lane.try_lock() {
                for channel in channels.drain(..) {
                    channel.sender.shared.drain();
                }
            }
        }
    }

    async fn control_socket(&self, mode: Control) -> io::Result<ControlSocket<D::Socket>> {
        let socket = self.socket(Purpose::Companion).await?;
        if mode == Control::Exporter {
            return Ok(ControlSocket::Exporter(socket));
        }
        let (sender, ping) = self.h2(socket).await?;
        Ok(ControlSocket::Ping {
            _sender: sender,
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
        lease
            .run(
                |mode| client.control_socket(mode),
                async move |socket, round| match socket {
                    ControlSocket::Exporter(io) => {
                        exchange_on(io, &self.plan.config.token, round, |io, label, context| {
                            self.dial.export(io, label, context)
                        })
                        .await
                    }
                    ControlSocket::Ping { ping, .. } => ping
                        .ping(h2::Ping::opaque())
                        .await
                        .map(|_| ())
                        .map_err(io::Error::other),
                },
            )
            .await;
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
                match tokio::time::timeout_at(deadline, channel.sender.send(req, None)).await {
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
                        let Ok(Some(data)) = response.body_mut().next().await else {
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
fn retry(error: &io::Error) -> Option<Retry> {
    let e = error.get_ref()?.downcast_ref::<h2::Error>()?;
    match e.reason() {
        Some(h2::Reason::REFUSED_STREAM) if e.is_reset() => Some(Retry::Same),
        _ if e.is_go_away() && e.is_remote() && error.kind() == io::ErrorKind::NotConnected => {
            Some(Retry::Fresh)
        }
        _ => None,
    }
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
            .send(request.map(Outgoing::Fixed), None)
            .await?;
        let (parts, mut body) = response.into_parts();
        let mut data = Vec::new();
        if matches!(parts.status, StatusCode::OK | StatusCode::NO_CONTENT) {
            while let Some(bytes) = body.next().await? {
                data.extend_from_slice(&bytes[..bytes.len().min(MAX_CHUNK + 1 - data.len())]);
                if data.len() > MAX_CHUNK {
                    break;
                }
            }
        }
        Ok(Response::from_parts(parts, data.into()))
    }
}
