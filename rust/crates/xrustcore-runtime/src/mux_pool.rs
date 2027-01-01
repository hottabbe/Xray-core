use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::timeout,
};
use xrustcore_core::CancellationToken;
use xrustcore_mux::{
    MuxClient, MuxOptions, MuxSessionError, MuxStream, MuxUdpSocket, XudpProxyUdp443,
};
use xrustcore_net::{Destination, DialOptions};
use xrustcore_proxy::{AsyncStream, BoxStream, ProxyError};
use xrustcore_transport::StreamAddr;

struct Carrier<S> {
    client: Arc<MuxClient<S>>,
    admitted: u32,
    opening: bool,
}

struct PoolState<S> {
    carriers: Vec<Carrier<S>>,
    dialing: bool,
    stopping: bool,
}

/// Exclusive permission to open on one carrier, or to dial if `client` is None.
/// The synchronous release also runs if the admission future is dropped.
struct Reservation<'a, S> {
    pool: &'a MuxPool<S>,
    client: Option<Arc<MuxClient<S>>>,
    admitted: bool,
}

impl<S> Drop for Reservation<'_, S> {
    fn drop(&mut self) {
        let mut state = self.pool.state();
        if let Some(client) = &self.client {
            let entry = state
                .carriers
                .iter_mut()
                .find(|entry| Arc::ptr_eq(&entry.client, client))
                .expect("reserved carrier cannot be removed");
            entry.admitted += u32::from(self.admitted);
            entry.opening = false;
        } else {
            state.dialing = false;
        }
        let stopping = state.stopping;
        drop(state);
        if stopping {
            self.pool.changed.notify_waiters();
        } else {
            self.pool.changed.notify_one();
        }
    }
}

type Admission<'a, T> = Pin<Box<dyn Future<Output = Result<T, MuxSessionError>> + Send + 'a>>;

/// One pool per outbound. Serialize opens per carrier and allow one dial
/// alongside admissions on the existing carriers.
pub(crate) struct MuxPool<S> {
    options: MuxOptions,
    max_reuse: u32,
    state: Mutex<PoolState<S>>,
    changed: Arc<Notify>,
    stop: CancellationToken,
}

fn cancelled() -> ProxyError {
    io::Error::new(io::ErrorKind::Interrupted, "mux dial cancelled").into()
}

impl<S> MuxPool<S> {
    pub(crate) fn new(max_streams: u32, max_reuse: u32, options: &MuxOptions) -> Self {
        Self {
            options: MuxOptions {
                max_streams: max_streams.min(u32::from(u16::MAX)) as usize,
                ..options.clone()
            },
            max_reuse: if max_reuse == 0 {
                u32::from(u16::MAX)
            } else {
                max_reuse.min(u32::from(u16::MAX))
            },
            state: Mutex::new(PoolState {
                carriers: Vec::new(),
                dialing: false,
                stopping: false,
            }),
            changed: Arc::default(),
            stop: CancellationToken::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, PoolState<S>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn reserve(&self, cancel: &CancellationToken) -> Result<Reservation<'_, S>, ProxyError> {
        loop {
            // Register before inspecting active_streams: sessions are released
            // by mux itself, without taking the pool lock.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = self.state();
                if state.stopping {
                    return Err(cancelled());
                }
                if cancel.is_cancelled() {
                    // Cancellation can race consumption of a notify_one permit.
                    drop(state);
                    self.changed.notify_one();
                    return Err(cancelled());
                }
                state.carriers.retain(|entry| {
                    entry.opening
                        || (!entry.client.is_closed()
                            && (entry.admitted < self.max_reuse
                                || entry.client.active_streams() != 0))
                });
                let mut wait = state.dialing;
                for entry in &mut state.carriers {
                    if entry.admitted >= self.max_reuse
                        || entry.client.active_streams() >= entry.client.max_streams()
                    {
                        continue;
                    }
                    // A pending open may already be registered in active_streams.
                    // Never add it twice or dial just to race it for a spare slot.
                    if entry.opening {
                        if entry.admitted + 1 < self.max_reuse && !entry.client.is_closed() {
                            wait = true;
                        }
                        continue;
                    }
                    entry.opening = true;
                    return Ok(Reservation {
                        pool: self,
                        client: Some(entry.client.clone()),
                        admitted: false,
                    });
                }
                if !wait {
                    state.dialing = true;
                    return Ok(Reservation {
                        pool: self,
                        client: None,
                        admitted: false,
                    });
                }
            }
            changed.await;
        }
    }

    pub(crate) async fn open_tcp<F>(
        &self,
        target: Destination,
        cancel: &CancellationToken,
        dial: impl FnOnce(MuxOptions) -> F,
    ) -> Result<BoxStream, ProxyError>
    where
        F: Future<Output = Result<MuxClient<S>, ProxyError>>,
    {
        let stream = self
            .open(target, cancel, dial, |client, target| {
                Box::pin(client.open_stream(target))
            })
            .await?;
        Ok(Box::new(LogicalStream(stream)))
    }

    pub(crate) async fn open_udp<F>(
        &self,
        target: Destination,
        global_id: [u8; 8],
        cancel: &CancellationToken,
        dial: impl FnOnce(MuxOptions) -> F,
    ) -> Result<MuxUdpSocket, ProxyError>
    where
        F: Future<Output = Result<MuxClient<S>, ProxyError>>,
    {
        self.open(target, cancel, dial, |client, target| {
            Box::pin(client.open_udp_session_with_global_id(target, global_id))
        })
        .await
    }

    async fn open<T, F>(
        &self,
        target: Destination,
        cancel: &CancellationToken,
        dial: impl FnOnce(MuxOptions) -> F,
        open: impl for<'a> Fn(&'a MuxClient<S>, Destination) -> Admission<'a, T>,
    ) -> Result<T, ProxyError>
    where
        F: Future<Output = Result<MuxClient<S>, ProxyError>>,
    {
        let admission = async {
            loop {
                let mut reservation = self.reserve(cancel).await?;
                let Some(client) = &reservation.client else {
                    let options = self.options.clone().with_cancel(cancel.clone());
                    let client = dial(options).await?;
                    if cancel.is_cancelled() || self.stop.is_cancelled() {
                        return Err(cancelled());
                    }
                    client.set_stream_release_notify(self.changed.clone());
                    let stream = open(&client, target).await?;
                    let mut state = self.state();
                    if state.stopping || cancel.is_cancelled() {
                        return Err(cancelled());
                    }
                    state.carriers.push(Carrier {
                        client: Arc::new(client),
                        admitted: 1,
                        opening: false,
                    });
                    return Ok(stream);
                };
                match open(client, target.clone()).await {
                    Ok(stream) => {
                        // No await between TCP enqueue / UDP registration and
                        // committing reuse, even if cancellation races success.
                        reservation.admitted = true;
                        if cancel.is_cancelled() || self.stop.is_cancelled() {
                            return Err(cancelled());
                        }
                        return Ok(stream);
                    }
                    // Only Err proves no New was enqueued (UDP sends it lazily).
                    // Closure decides whether to replace, never whether to replay.
                    Err(_) if client.is_closed() => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(cancelled()),
            () = self.stop.cancelled() => Err(cancelled()),
            result = timeout(DialOptions::default().connect_timeout, admission) => {
                result.map_err(|_| ProxyError::Timeout("mux admission"))?
            }
        }
    }

    pub(crate) async fn shutdown(&self) {
        self.state().stopping = true;
        self.stop.cancel();
        let carriers = loop {
            let changed = self.changed.notified();
            {
                let mut state = self.state();
                if !state.dialing && !state.carriers.iter().any(|entry| entry.opening) {
                    break std::mem::take(&mut state.carriers);
                }
            }
            changed.await;
        };
        for entry in &carriers {
            entry.client.close();
        }
        for entry in carriers {
            entry.client.shutdown().await;
        }
    }
}

pub(crate) struct Multiplex<S> {
    pub(crate) tcp: Option<MuxPool<S>>,
    pub(crate) xudp: Option<MuxPool<S>>,
    pub(crate) options: MuxOptions,
}

impl<S> Multiplex<S> {
    pub(crate) fn udp_pool(
        &self,
        target: &Destination,
    ) -> Result<Option<&MuxPool<S>>, MuxSessionError> {
        let pool = self.xudp.as_ref().or(self.tcp.as_ref());
        if pool.is_none() && !self.options.hray_no_udp_mux {
            return Ok(None);
        }
        if target.port.get() == 443 {
            match self.options.xudp_proxy_udp_443 {
                XudpProxyUdp443::Reject => return Err(MuxSessionError::Udp443Rejected),
                XudpProxyUdp443::Skip => return Ok(None),
                XudpProxyUdp443::Allow => {}
            }
        }
        if self.options.hray_no_udp_mux {
            return Ok(None);
        }
        Ok(pool)
    }

    pub(crate) async fn shutdown(&self) {
        for pool in self.tcp.iter().chain(&self.xudp) {
            pool.shutdown().await;
        }
    }
}

struct LogicalStream(MuxStream);

impl AsyncRead for LogicalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for LogicalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl AsyncStream for LogicalStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{future::try_join_all, poll};
    use std::{future::pending, pin::pin, time::Duration};
    use tokio::{
        io::{AsyncReadExt, DuplexStream, duplex},
        sync::{Barrier, oneshot},
        task::JoinSet,
        time::{Instant, sleep},
    };

    fn tcp() -> Destination {
        "127.0.0.1:80".parse().unwrap()
    }

    fn udp() -> Destination {
        "udp:127.0.0.1:53".parse().unwrap()
    }

    async fn unexpected_dial(_: MuxOptions) -> Result<MuxClient<DuplexStream>, ProxyError> {
        panic!("expected to reuse an existing carrier")
    }

    fn assert_cancelled<T>(result: Result<T, ProxyError>) {
        assert!(matches!(result, Err(ProxyError::Io(e)) if e.kind() == io::ErrorKind::Interrupted));
    }

    /// Keep peers alive without draining the wire. Counting peers counts dials.
    #[derive(Default)]
    struct Peers(Mutex<Vec<DuplexStream>>);

    impl Peers {
        async fn dial(&self, options: MuxOptions) -> Result<MuxClient<DuplexStream>, ProxyError> {
            let (stream, peer) = duplex(16384);
            self.0.lock().unwrap().push(peer);
            Ok(MuxClient::new(stream, options))
        }

        fn count(&self) -> usize {
            self.0.lock().unwrap().len()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_opens_take_released_udp_and_tcp_slots_during_slow_dial() {
        let pool = MuxPool::new(1, 0, &MuxOptions::default());
        let cancel = CancellationToken::new();
        let peers = Peers::default();
        let socket = pool
            .open_udp(udp(), [0; 8], &cancel, |o| peers.dial(o))
            .await
            .unwrap();

        let started = Instant::now();
        let mut slow = pin!(pool.open_tcp(tcp(), &cancel, |o| async {
            sleep(Duration::from_secs(1)).await;
            peers.dial(o).await
        }));
        assert!(poll!(&mut slow).is_pending());
        let mut first = pin!(pool.open_tcp(tcp(), &cancel, unexpected_dial));
        let mut second = pin!(pool.open_tcp(tcp(), &cancel, unexpected_dial));
        assert!(poll!(&mut first).is_pending());
        assert!(poll!(&mut second).is_pending());
        drop(socket);
        drop(first.await.unwrap());
        let _stream = second.await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(peers.count(), 1);
        let _other = slow.await.unwrap();
        assert_eq!(peers.count(), 2);
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn negotiated_stream_limit_drives_additional_carriers() {
        use xrustcore_mux::StreamLimit;

        let pool = MuxPool::new(4, 10, &MuxOptions::default());
        let cancel = CancellationToken::new();
        let peers = Peers::default();
        let dial = |options: MuxOptions| async {
            let (stream, peer) = duplex(16384);
            peers.0.lock().unwrap().push(peer);
            Ok(MuxClient::new_with_limit(
                stream,
                options,
                StreamLimit::new(1),
            ))
        };
        let _first = pool.open_tcp(tcp(), &cancel, dial).await.unwrap();
        let _second = pool.open_tcp(tcp(), &cancel, dial).await.unwrap();
        assert_eq!(peers.count(), 2);
        assert_eq!(pool.state().carriers.len(), 2);
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn empty_pool_burst_shares_one_dial() {
        for n in [1, 8, 64, 256] {
            let pool = MuxPool::new(n, 0, &MuxOptions::default());
            let cancel = CancellationToken::new();
            let peers = Peers::default();
            let streams = try_join_all((0..n).map(|_| {
                pool.open_tcp(tcp(), &cancel, |o| async {
                    sleep(Duration::from_millis(10)).await;
                    peers.dial(o).await
                })
            }))
            .await
            .unwrap();
            assert_eq!(peers.count(), 1);
            assert_eq!(streams.len(), n as usize);
            assert_eq!(pool.state().carriers[0].client.active_streams(), n as usize);
            pool.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_opens_obey_stream_and_lifetime_limits() {
        let pool = Arc::new(MuxPool::new(3, 5, &MuxOptions::default()));
        let cancel = CancellationToken::new();
        let peers = Arc::new(Peers::default());
        // Fill eight carriers, drain the streams, then exhaust all reuse budgets.
        for (n, active, admitted) in [(24, 3, 3), (16, 2, 5)] {
            let barrier = Arc::new(Barrier::new(n));
            let mut tasks = JoinSet::new();
            for _ in 0..n {
                let (pool, peers, cancel, barrier) =
                    (pool.clone(), peers.clone(), cancel.clone(), barrier.clone());
                tasks.spawn(async move {
                    barrier.wait().await;
                    pool.open_tcp(tcp(), &cancel, |o| peers.dial(o))
                        .await
                        .unwrap()
                });
            }
            let streams = tasks.join_all().await;
            assert_eq!(streams.len(), n);
            assert_eq!(peers.count(), 8);
            for entry in &pool.state().carriers {
                assert_eq!(entry.client.active_streams(), active);
                assert_eq!(entry.admitted, admitted);
            }
        }
        let _stream = pool
            .open_tcp(tcp(), &cancel, |o| peers.dial(o))
            .await
            .unwrap();
        assert_eq!(peers.count(), 9);
        assert_eq!(pool.state().carriers.len(), 1);
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_writer_does_not_block_another_carrier_or_leak_cancelled_open() {
        let options = MuxOptions {
            write_queue_capacity: 1,
            ..MuxOptions::default()
        };
        let pool = MuxPool::new(2, 3, &options);
        let cancel = CancellationToken::new();
        let peers = Peers::default();
        // The first New blocks in the one-byte pipe; the second fills the queue.
        let (writer, _peer) = duplex(1);
        let one = pool
            .open_tcp(tcp(), &cancel, |o| async { Ok(MuxClient::new(writer, o)) })
            .await
            .unwrap();
        let _two = pool
            .open_tcp(tcp(), &cancel, unexpected_dial)
            .await
            .unwrap();
        let _three = pool
            .open_tcp(tcp(), &cancel, |o| peers.dial(o))
            .await
            .unwrap();
        drop(one);
        let request = CancellationToken::new();
        let mut blocked = pin!(pool.open_tcp(tcp(), &request, unexpected_dial));
        assert!(poll!(&mut blocked).is_pending());
        let _four = pool
            .open_tcp(tcp(), &cancel, unexpected_dial)
            .await
            .unwrap();
        assert_eq!(pool.state().carriers[1].client.active_streams(), 2);
        request.cancel();
        assert_cancelled(blocked.await);
        assert_eq!(pool.state().carriers[0].client.active_streams(), 1);
        // A cancelled, unqueued New did not spend the last reuse.
        let _socket = pool
            .open_udp(udp(), [0; 8], &cancel, unexpected_dial)
            .await
            .unwrap();
        assert_eq!(pool.state().carriers[0].admitted, 3);
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_and_timed_out_dials_pass_leadership_to_a_waiter() {
        let pool = MuxPool::new(2, 0, &MuxOptions::default());
        let cancel = CancellationToken::new();
        let peers = Peers::default();
        let mut leader = Box::pin(pool.open_tcp(tcp(), &cancel, |_| pending()));
        assert!(poll!(&mut leader).is_pending());
        let mut next = pin!(pool.open_tcp(tcp(), &cancel, |_| pending()));
        assert!(poll!(&mut next).is_pending());
        drop(leader);
        assert!(poll!(&mut next).is_pending());
        assert!(pool.state().dialing);
        sleep(DialOptions::default().connect_timeout / 2).await;
        let mut waiter = pin!(pool.open_tcp(tcp(), &cancel, |o| peers.dial(o)));
        assert!(poll!(&mut waiter).is_pending());
        assert!(matches!(
            next.await,
            Err(ProxyError::Timeout("mux admission"))
        ));
        let _stream = waiter.await.unwrap();
        assert_eq!(peers.count(), 1);
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_after_dial_drops_unpublished_client() {
        let pool = MuxPool::new(2, 0, &MuxOptions::default());
        let cancel = CancellationToken::new();
        let (stream, mut peer) = duplex(64);
        let mut opening = pin!(pool.open(
            tcp(),
            &cancel,
            |o| async { Ok(MuxClient::new(stream, o)) },
            |_, _| Box::pin(pending::<Result<MuxStream, MuxSessionError>>()),
        ));
        assert!(poll!(&mut opening).is_pending());
        cancel.cancel();
        assert_cancelled(opening.await);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(pool.state().carriers.is_empty());
        assert!(!pool.state().dialing);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_dial_wakes_a_successor() {
        let pool = MuxPool::new(2, 0, &MuxOptions::default());
        let cancel = CancellationToken::new();
        let peers = Peers::default();
        let (fail, failed) = oneshot::channel();
        let mut leader = pin!(pool.open_tcp(tcp(), &cancel, |_| async {
            failed.await.unwrap();
            Err(ProxyError::Authentication)
        }));
        assert!(poll!(&mut leader).is_pending());
        let request = CancellationToken::new();
        let mut cancelled = pin!(pool.open_tcp(tcp(), &request, unexpected_dial));
        assert!(poll!(&mut cancelled).is_pending());
        let mut waiter = pin!(pool.open_tcp(tcp(), &cancel, |o| peers.dial(o)));
        assert!(poll!(&mut waiter).is_pending());
        fail.send(()).unwrap();
        assert!(matches!(leader.await, Err(ProxyError::Authentication)));
        request.cancel();
        assert_cancelled(cancelled.await);
        let _stream = waiter.await.unwrap();
        assert_eq!(peers.count(), 1);
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_racing_enqueue_spends_reuse_and_closes_only_that_stream() {
        let pool = MuxPool::new(2, 2, &MuxOptions::default());
        let cancel = CancellationToken::new();
        let peers = Peers::default();
        let _first = pool
            .open_tcp(tcp(), &cancel, |o| peers.dial(o))
            .await
            .unwrap();
        let request = CancellationToken::new();
        let result = pool
            .open(tcp(), &request, unexpected_dial, |client, target| {
                let request = request.clone();
                Box::pin(async move {
                    let stream = client.open_stream(target).await?;
                    request.cancel();
                    Ok(stream)
                })
            })
            .await;
        assert_cancelled(result);
        assert_eq!(pool.state().carriers[0].client.active_streams(), 1);
        let _next = pool
            .open_tcp(tcp(), &cancel, |o| peers.dial(o))
            .await
            .unwrap();
        assert_eq!(peers.count(), 2);
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn only_failed_opens_on_closed_carriers_retry() {
        let pool = MuxPool::new(4, 0, &MuxOptions::default());
        let cancel = CancellationToken::new();
        let peers = Peers::default();
        let _first = pool
            .open_tcp(tcp(), &cancel, |o| peers.dial(o))
            .await
            .unwrap();
        let error = pool.open_tcp(udp(), &cancel, unexpected_dial).await;
        assert!(matches!(
            error,
            Err(ProxyError::Mux(MuxSessionError::UnsupportedNetwork(_)))
        ));
        assert_eq!(pool.state().carriers[0].admitted, 1);
        let _replacement = pool
            .open(
                tcp(),
                &cancel,
                |o| peers.dial(o),
                |client, target| {
                    if client.active_streams() != 0 {
                        client.close();
                    }
                    Box::pin(client.open_stream(target))
                },
            )
            .await
            .unwrap();
        assert_eq!(peers.count(), 2);
        let _success = pool
            .open(tcp(), &cancel, unexpected_dial, |client, target| {
                Box::pin(async move {
                    let stream = client.open_stream(target).await?;
                    client.close();
                    Ok(stream)
                })
            })
            .await
            .unwrap();
        assert_eq!(pool.state().carriers[0].admitted, 2);
        pool.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_cancels_and_joins_owners_and_rejects_late_dials() {
        let pool = MuxPool::new(1, 0, &MuxOptions::default());
        let cancel = CancellationToken::new();
        let peers = Peers::default();
        let mut stream = pool
            .open_tcp(tcp(), &cancel, |o| peers.dial(o))
            .await
            .unwrap();
        let (resume, resumed) = oneshot::channel();
        let mut leader = pin!(pool.open_tcp(tcp(), &cancel, |o| async {
            resumed.await.unwrap();
            peers.dial(o).await
        }));
        assert!(poll!(&mut leader).is_pending());
        let mut waiter = pin!(pool.open_tcp(tcp(), &cancel, unexpected_dial));
        assert!(poll!(&mut waiter).is_pending());
        let mut shutdown = pin!(pool.shutdown());
        assert!(poll!(&mut shutdown).is_pending());
        resume.send(()).unwrap();
        assert_cancelled(leader.await);
        assert_cancelled(waiter.await);
        shutdown.await;
        assert!(stream.read(&mut [0]).await.is_err());
        assert_cancelled(pool.open_tcp(tcp(), &cancel, unexpected_dial).await);
        assert_eq!(peers.count(), 1);
        assert!(pool.state().carriers.is_empty());
    }
}
