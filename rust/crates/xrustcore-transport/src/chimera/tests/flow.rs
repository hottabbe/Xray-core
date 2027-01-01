use std::{
    cell::Cell,
    future::{pending, poll_fn},
    io,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, Version};
use hyper::body::Body;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    sync::Notify,
    time::{advance, sleep, timeout},
};
use xrustcore_core::async_trait;

use super::{
    CancellationToken, Config, Route12, Route12Config, client, config, route, tls, tunnel,
};
use crate::{
    TransportError,
    chimera::{
        breaker::{BreakerClient, Exchange, MAX_CHUNK, Operation},
        companion::{HEADER, INTERVAL, expect_greeting},
        connection::{Outgoing, pipe},
        session::{ResumeError, SessionCache, TicketPool},
        traffic::{Control, PRIMARY_IDLE, StreamPool},
    },
};

#[test]
fn ordinary_sessions_are_opt_in_bounded_and_profile_local() {
    let settings = super::tls::Config {
        enable_session_resumption: true,
        ..tls()
    };
    let p = client(config(), settings.clone()).unwrap();
    let cache = SessionCache::new(&p).unwrap();
    for i in 0..8 {
        cache.put(i.to_string(), Some(i));
    }
    assert_eq!(cache.get("0").as_deref(), Some(&0));
    cache.put("8".into(), Some(8));
    assert!(cache.get("1").is_none());
    assert!(SessionCache::<u8>::new(&p).unwrap().get("0").is_none());
    let late = cache.offer("0").unwrap();
    cache.put("0".into(), Some(9));
    drop(late);
    assert_eq!(cache.get("0").as_deref(), Some(&9));
    cache.put("0".into(), None);
    assert!(cache.get("0").is_none());
    let disabled = client(config(), tls()).unwrap();
    assert!(SessionCache::<u8>::new(&disabled).is_none());
    let private = client(
        Config {
            route12: Some(route("resume-only")),
            ..config()
        },
        settings,
    )
    .unwrap();
    assert!(SessionCache::<u8>::new(&private).is_none());
}

fn pool(uses: u32, age: u32) -> TicketPool<usize> {
    let r = Route12Config::try_from(Route12 {
        ticket_max_uses: uses,
        ticket_max_age_seconds: age,
        ..route("resume-only")
    })
    .unwrap();
    TicketPool::new(&r).unwrap()
}

#[tokio::test]
async fn ticket_fetch_cohort_and_use_budget() {
    for (limit, expected) in [(0, 1), (1, 12), (3, 4)] {
        let pool = pool(limit, 0);
        let fetches = Cell::new(0);
        let connections = (0..12).map(|_| {
            pool.connect(
                || async {
                    let ticket = fetches.get() + 1;
                    fetches.set(ticket);
                    tokio::task::yield_now().await;
                    Ok(ticket)
                },
                || async { Ok(()) },
                |(), ticket| async move { Ok((*ticket, None)) },
            )
        });
        let tickets = futures_util::future::try_join_all(connections)
            .await
            .unwrap();
        assert_eq!(fetches.get(), expected);
        for ticket in 1..=expected {
            assert_eq!(
                tickets.iter().filter(|v| **v == ticket).count(),
                12 / expected
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn expiry_during_dial_consumes_the_only_refresh() {
    let pool = pool(0, 1);
    let fetches = Cell::new(0);
    let result = pool
        .connect(
            || async {
                fetches.set(fetches.get() + 1);
                Ok(1)
            },
            || async {
                sleep(Duration::from_secs(1)).await;
                Ok(())
            },
            |(), _| async { panic!("stale ticket used for a handshake") },
        )
        .await;
    assert_eq!(result, Err::<(), _>(ResumeError::NoSession));
    assert_eq!(fetches.get(), 2);
}

#[tokio::test]
async fn ticket_failure_refresh_and_replacement() {
    let pool = pool(0, 0);
    let count = Cell::new(0);
    let fetch = || async {
        count.set(count.get() + 1);
        Ok(count.get())
    };
    let dial = || async { Ok(()) };
    let result = pool
        .connect(fetch, dial, |(), ticket| async move {
            if *ticket == 1 {
                Err(ResumeError::Eof)
            } else {
                Ok((*ticket, Some(3)))
            }
        })
        .await;
    assert_eq!(result, Ok(2));
    for e in [ResumeError::Authentication, ResumeError::Cancelled] {
        assert_eq!(
            pool.connect(fetch, dial, |(), ticket| async move {
                assert_eq!(*ticket, 3);
                Err::<((), _), _>(e)
            })
            .await,
            Err(e)
        );
        assert!(e.no_retry());
    }
    assert_eq!(count.get(), 2);
    assert!(!ResumeError::Dial.no_retry());
}

#[tokio::test]
async fn late_ticket_replacement_cannot_overwrite_a_new_generation() {
    let pool = pool(0, 0);
    let connect = |next, slow| {
        pool.connect(
            || async { Ok(1) },
            || async { Ok(()) },
            move |(), ticket| async move {
                if slow {
                    tokio::task::yield_now().await;
                }
                Ok((*ticket, next))
            },
        )
    };
    let (a, b) = tokio::join!(biased; connect(Some(2),true),connect(Some(3),false));
    assert_eq!((a, b), (Ok(1), Ok(1)));
    assert_eq!(connect(None, false).await, Ok(3));
}

#[tokio::test(start_paused = true)]
async fn cancelled_initializer_does_not_strand_waiters() {
    let pool = pool(0, 0);
    let connect = |stuck| {
        pool.connect(
            move || async move { if stuck { pending().await } else { Ok(42) } },
            || async { Ok(()) },
            |(), ticket| async move { Ok((*ticket, None)) },
        )
    };
    let (a, b) = tokio::join!(biased; timeout(Duration::from_secs(1),connect(true)),connect(false));
    assert!(a.is_err());
    assert_eq!(b, Ok(42));
}

fn accepted(ack: bool) -> Response<()> {
    let mut r = Response::builder().version(Version::HTTP_2);
    if ack {
        r = r.header(HEADER, "1");
    }
    r.body(()).unwrap()
}

#[tokio::test(start_paused = true)]
async fn max_feed_least_busy_lanes_single_renewable_lease_and_retirement() {
    let p = client(
        Config {
            traffic_profile: "max-feed".into(),
            route12: Some(route("tls13-full")),
            ..config()
        },
        tunnel(),
    )
    .unwrap();
    assert_eq!(p.stream_request().unwrap().headers()[HEADER], "1");
    let pool = StreamPool::new(&p).unwrap();
    let mut res: Vec<_> = (0..6).map(|_| pool.reserve().unwrap()).collect();
    assert_eq!(
        res.iter().map(|r| r.lane()).collect::<Vec<_>>(),
        [0, 1, 2, 3, 0, 1]
    );
    assert!(res[0].retry_unsent());
    assert!(!res[0].retry_unsent());
    let mut lease = res[0].response(&accepted(true)).unwrap().unwrap();
    assert_eq!(lease.mode, Control::Exporter);
    assert!(!res[0].retry_unsent());
    assert!(res[1].response(&accepted(true)).unwrap().is_none());
    drop(res);
    assert_eq!(pool.active(), [0; 4]);
    assert!(
        timeout(PRIMARY_IDLE - Duration::from_secs(1), lease.cancelled())
            .await
            .is_err()
    );
    let live = pool.reserve().unwrap();
    assert!(timeout(PRIMARY_IDLE, lease.cancelled()).await.is_err());
    drop(live);
    timeout(PRIMARY_IDLE + Duration::from_secs(1), lease.cancelled())
        .await
        .unwrap();
    let mut live = pool.reserve().unwrap();
    let mut next = live.response(&accepted(false)).unwrap().unwrap();
    assert_eq!(next.mode, Control::H2Ping);
    pool.retire();
    next.cancelled().await;
    assert!(pool.reserve().is_err());
    assert_eq!(pool.active(), [1, 0, 0, 0]);
}

#[test]
fn rejected_or_non_max_post_never_yields_control() {
    let p = client(config(), tls()).unwrap();
    let pool = StreamPool::new(&p).unwrap();
    assert!(
        pool.reserve()
            .unwrap()
            .response(&accepted(true))
            .unwrap()
            .is_none()
    );
    let p = client(
        Config {
            traffic_profile: "max-chat".into(),
            ..config()
        },
        tls(),
    )
    .unwrap();
    let pool = StreamPool::new(&p).unwrap();
    assert!(!p.offers_companion());
    assert!(
        pool.reserve()
            .unwrap()
            .response(&Response::new(()))
            .is_err()
    );
    let denied = Response::builder()
        .version(Version::HTTP_2)
        .status(302)
        .body(())
        .unwrap();
    assert!(matches!(
        pool.reserve().unwrap().response(&denied),
        Err(TransportError::HttpStatus(302))
    ));
    let lease = pool
        .reserve()
        .unwrap()
        .response(&accepted(true))
        .unwrap()
        .unwrap();
    assert_eq!(lease.mode, Control::H2Ping);
    let b = client(
        Config {
            traffic_profile: "max-feed".into(),
            mode: "chimera-16kb".into(),
            ..config()
        },
        tls(),
    )
    .unwrap();
    assert!(StreamPool::new(&b).is_none());
}

#[tokio::test(start_paused = true)]
async fn companion_reconnect_waits_a_full_interval_and_resets_round() {
    let p = client(
        Config {
            traffic_profile: "max-chat".into(),
            ..config()
        },
        tls(),
    )
    .unwrap();
    let pool = StreamPool::new(&p).unwrap();
    let mut live = pool.reserve().unwrap();
    let lease = live.response(&accepted(false)).unwrap().unwrap();
    let rounds = Cell::new(Vec::new());
    let run = lease.run(
        |mode| async move { Ok(mode) },
        async |mode, round| {
            assert_eq!(*mode, Control::H2Ping);
            let mut v = rounds.take();
            v.push(round);
            rounds.set(v);
            if round == 2 {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(())
            }
        },
    );
    tokio::join!(run, async {
        sleep(2 * INTERVAL + Duration::from_secs(1)).await;
        pool.retire();
    });
    assert_eq!(rounds.into_inner(), [1, 2, 1]);
}

#[tokio::test(start_paused = true)]
async fn tunnel_greeting_consumes_ten_bytes_and_rejects_stalls() {
    let mut bytes = &b"Chimera/1\nrest"[..];
    expect_greeting(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"rest");
    assert!(expect_greeting(&mut &b"HTTP/1.1 2"[..]).await.is_err());
    let (mut reader, _peer) = duplex(8);
    assert_eq!(
        expect_greeting(&mut reader).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[tokio::test(start_paused = true)]
async fn reuse_requires_silence_on_all_streams_and_ignores_ping() {
    use crate::chimera::activity::{Frames, Progress};
    let progress = Progress::default();
    let delay = Duration::from_millis(500);
    // One byte at a time: HEADERS and DATA on another stream, then
    // connection WINDOW_UPDATE. Each completed frame renews one interval.
    let incoming = async {
        let mut frames = Frames::default();
        for wire in [
            &[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88][..],
            &[0, 0, 2, 0, 0, 0, 0, 0, 1, 8, 6],
            &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            &[0, 0, 8, 6, 1, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7],
        ] {
            sleep(Duration::from_millis(420)).await;
            for byte in wire.chunks(1) {
                frames.inspect(byte, |h| progress.received(h[3]));
            }
        }
    };
    let start = tokio::time::Instant::now();
    let (result, ()) = tokio::join!(progress.wait(delay, pending::<()>()), incoming);
    assert!(result.is_none());
    assert_eq!(start.elapsed(), 4 * delay);
}

async fn frame(b: &mut Outgoing) -> Option<Bytes> {
    poll_fn(|cx| Pin::new(&mut *b).poll_frame(cx))
        .await
        .map(|f| f.unwrap().into_data().unwrap())
}

#[tokio::test(start_paused = true)]
async fn bounded_frames_interactive_bulk_tail_and_close() {
    for upload in [true, false] {
        let (mut tx, rx) = pipe(upload, CancellationToken::new());
        let mut rx = Outgoing::Stream(rx);
        tx.write_all(b"hello").await.unwrap();
        assert_eq!(frame(&mut rx).await.unwrap(), "hello");
        let send = async {
            tx.write_all(&[1; 8192]).await.unwrap();
            tx.write_all(&[2; 8183]).await.unwrap();
            tx.write_all(b"x").await.unwrap();
        };
        let (_, data) = tokio::join!(send, frame(&mut rx));
        let data = data.unwrap();
        assert_eq!(data.len(), 16375);
        assert_eq!(&data[8191..8193], &[1, 2]);
        let start = tokio::time::Instant::now();
        assert_eq!(frame(&mut rx).await.unwrap(), "x");
        assert_eq!(start.elapsed(), Duration::from_millis(u64::from(upload)));
        tx.write_all(&[3; 4096]).await.unwrap();
        let (result, data) = tokio::join!(tx.shutdown(), frame(&mut rx));
        result.unwrap();
        assert_eq!(data.unwrap().len(), 4096);
        assert!(frame(&mut rx).await.is_none());
        assert!(tx.write_all(b"x").await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn single_partial_frame_acks_on_dequeue_and_emits_on_timeout_or_close() {
    let payload = [42; 8192];
    for (upload, close) in [(true, false), (true, true), (false, false), (false, true)] {
        let (mut writer, frames) = pipe(upload, CancellationToken::new());
        let mut body = Outgoing::Stream(frames);
        writer.write_all(&payload).await.unwrap();
        let start = tokio::time::Instant::now();
        let next = frame(&mut body);
        tokio::pin!(next);
        tokio::select! {
            biased;
            _ = &mut next => panic!("a partial frame bypassed its timer"),
            () = std::future::ready(()) => (),
        }
        writer.flush().await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        if close {
            writer.shutdown().await.unwrap();
        }
        assert_eq!(next.await.unwrap().as_ref(), payload);
        assert_eq!(start.elapsed(), Duration::from_millis(u64::from(!close)));
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_writer_and_body_drop_release_the_other_half() {
    let end = CancellationToken::new();
    let (mut tx, _rx) = pipe(false, end.clone());
    tx.write_all(b"x").await.unwrap();
    assert!(
        timeout(Duration::from_secs(1), tx.write_all(b"y"))
            .await
            .is_err()
    );
    let start = tokio::time::Instant::now();
    assert_eq!(
        tx.shutdown().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(start.elapsed(), Duration::from_millis(250));
    assert!(end.is_cancelled());
    let end = CancellationToken::new();
    let (mut tx, rx) = pipe(true, end.clone());
    tx.write_all(b"x").await.unwrap();
    drop(rx);
    assert!(tx.flush().await.is_err());
    assert!(end.is_cancelled());
}

#[derive(Default)]
struct Pipeline {
    dials: AtomicUsize,
    requests: Mutex<Vec<u64>>,
    next_socket: Notify,
}

#[async_trait]
impl Exchange for Pipeline {
    type Socket = ();
    async fn dial(&self) -> io::Result<()> {
        // Two upload sockets in addition to the blocked download.
        if self.dials.fetch_add(1, SeqCst) == 2 {
            self.next_socket.notify_one();
        }
        Ok(())
    }
    async fn send(&self, (): (), req: Request<Bytes>) -> io::Result<Response<Bytes>> {
        let (_, op) = Operation::parse(req.method(), req.uri().query().unwrap())
            .unwrap()
            .unwrap();
        match op {
            Operation::Down { .. } => return pending().await,
            Operation::Up(seq) => {
                assert_eq!(req.body().len(), MAX_CHUNK);
                let first = {
                    let mut sends = self.requests.lock().unwrap();
                    sends.push(seq);
                    sends.len() == 1
                };
                if first {
                    self.next_socket.notified().await;
                    assert_eq!(*self.requests.lock().unwrap(), [0]);
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            _ => {}
        }
        Ok(Response::builder().status(204).body(Bytes::new()).unwrap())
    }
}

#[tokio::test(start_paused = true)]
async fn breaker_pipeline_overlaps_dials_but_retries_before_next_post() {
    let p = client(
        Config {
            mode: "chimera-16kb".into(),
            breaker_pipeline: true,
            ..config()
        },
        tls(),
    )
    .unwrap();
    let exchange = Pipeline::default();
    let b = BreakerClient::new(&p, &exchange).unwrap();
    let (mut app, worker) = duplex(MAX_CHUNK * 2);
    app.write_all(&[1; MAX_CHUNK * 2]).await.unwrap();
    app.shutdown().await.unwrap();
    b.run(worker, CancellationToken::new()).await.unwrap();
    assert_eq!(*exchange.requests.lock().unwrap(), [0, 0, 1]);
    assert_eq!(exchange.dials.load(SeqCst), 5);
}

struct Failure(AtomicUsize);
#[async_trait]
impl Exchange for Failure {
    type Socket = ();
    async fn dial(&self) -> io::Result<()> {
        self.0.fetch_add(1, SeqCst);
        Err(io::ErrorKind::ConnectionRefused.into())
    }
    async fn send(&self, (): (), _: Request<Bytes>) -> io::Result<Response<Bytes>> {
        unreachable!()
    }
}

#[tokio::test]
async fn breaker_resume_dial_does_not_multiply_refresh_budget() {
    for (route12, expected) in [(None, 3), (Some(route("resume-only")), 1)] {
        let p = client(
            Config {
                mode: "chimera-16kb".into(),
                route12,
                ..config()
            },
            super::tls::Config {
                enable_session_resumption: true,
                ..tls()
            },
        )
        .unwrap();
        let exchange = Failure(AtomicUsize::new(0));
        assert!(
            BreakerClient::new(&p, &exchange)
                .unwrap()
                .open()
                .await
                .is_err()
        );
        assert_eq!(exchange.0.load(SeqCst), expected);
    }
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn breaker_only_delivers_once_retransmits_until_ack_and_expires() {
    use crate::{
        chimera::breaker::{Id, Sessions},
        http_common::Metadata,
    };
    use std::sync::Arc;
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let sessions = Sessions::new(CancellationToken::new(), tx);
    let (socket, _) = tokio::net::UnixStream::pair().unwrap();
    let meta = Arc::new(Metadata::from_socket(&socket));
    let id = Id::generate().unwrap();
    let call = |op, data| sessions.handle(id.clone(), op, data, meta.clone());
    for _ in 0..2 {
        call(Operation::Open, Bytes::new()).await.unwrap();
    }
    let mut app = rx.recv().await.unwrap().unwrap();
    assert!(rx.try_recv().is_err());
    for _ in 0..2 {
        call(Operation::Up(0), Bytes::from_static(b"one"))
            .await
            .unwrap();
    }
    assert!(
        call(Operation::Up(2), Bytes::from_static(b"two"))
            .await
            .is_err()
    );
    call(Operation::Up(1), Bytes::from_static(b"two"))
        .await
        .unwrap();
    let mut b = [0; 6];
    app.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"onetwo");
    let down = |seq, ack| {
        call(
            Operation::Down {
                seq,
                ack,
                active: true,
            },
            Bytes::new(),
        )
    };
    assert!(down(1, 1).await.is_err());
    app.write_all(b"part").await.unwrap();
    for _ in 0..2 {
        let mut body = down(0, 0).await.unwrap().into_body();
        assert_eq!(frame(&mut body).await.unwrap(), "part");
    }
    assert_eq!(down(1, 1).await.unwrap().status(), 204);
    assert!(down(0, 0).await.is_err());
    app.shutdown().await.unwrap();
    assert_eq!(down(1, 1).await.unwrap().headers()["x-chimera-eof"], "1");
    advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    assert!(app.read_u8().await.is_err());
    assert!(down(1, 1).await.is_err());
}
