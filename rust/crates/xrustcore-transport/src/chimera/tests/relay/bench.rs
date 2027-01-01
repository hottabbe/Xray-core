//! `cargo test --locked --release -p xrustcore-transport --lib chimera_bench -- --ignored --nocapture --test-threads=1`
//! Rust Chimera at both ends, with TLS 1.2 over a local Unix socket.
//! `CHIMERA_BENCH_ONLY=bulk` or `CHIMERA_BENCH_ONLY=burst` isolates each workload.

use std::time::Instant;

use futures_util::future::join_all;

use super::*;

const CHUNK: [u8; 16375] = [1; 16375];
const ROUNDS: usize = 4096;
const COALESCE_CHUNK: [u8; 8192] = [1; 8192];

#[tokio::test]
#[ignore = "release-mode benchmark"]
async fn chimera_bench() {
    let cancel = CancellationToken::new();
    let only = std::env::var("CHIMERA_BENCH_ONLY").unwrap_or_default();
    for profile in ["standard", "max-chat", "max-feed"] {
        let tmp = tempdir().unwrap();
        let cfg = Config {
            traffic_profile: profile.into(),
            ..config()
        };
        let (mut listener, dial) = secured(tmp.path(), cfg.clone()).await;
        let plan = || client(cfg.clone(), super::super::tls()).unwrap();
        let server = tokio::spawn(async move {
            loop {
                let mut stream = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    // Send one byte immediately for TTFB, then drain the upload.
                    stream.write_all(&[1]).await.unwrap();
                    stream.flush().await.unwrap();
                    match stream.read_u8().await {
                        Ok(command @ (1 | 3)) => {
                            let received = tokio::io::copy(&mut stream, &mut tokio::io::sink())
                                .await
                                .unwrap();
                            let expected = if command == 1 {
                                CHUNK.len() * ROUNDS
                            } else {
                                COALESCE_CHUNK.len() * 2 * ROUNDS
                            };
                            assert_eq!(received, expected as u64);
                        }
                        Ok(2) => {
                            for _ in 0..ROUNDS {
                                stream.write_all(&CHUNK).await.unwrap();
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => (),
                        result => panic!("unexpected benchmark command: {result:?}"),
                    }
                    stream.shutdown().await.unwrap();
                });
            }
        });

        for warm in [false, true].into_iter().filter(|_| only != "bulk") {
            for burst in [1, 8, 64, 256] {
                let mut latency = Vec::new();
                let trials = (200 / burst).max(20);
                let dials_before = dial.calls.load(SeqCst);
                for _ in 0..trials {
                    let http = HttpClient::new(plan(), dial.clone());
                    let http_ref = &http;
                    let cancel_ref = &cancel;
                    let run = |start: Instant| async move {
                        let mut stream = match http_ref.open(cancel_ref, LIMIT).await {
                            Ok((stream, _)) => stream,
                            // Under a burst the listener's application queue can fill.
                            Err(TransportError::HttpStatus(503)) => return None,
                            Err(error) => panic!("benchmark open failed: {error}"),
                        };
                        assert_eq!(stream.read_u8().await.unwrap(), 1);
                        let ttfb = start.elapsed().as_micros();
                        stream.shutdown().await.unwrap();
                        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                        Some(ttfb)
                    };
                    if warm {
                        let start = Instant::now();
                        join_all((0..burst).map(|_| run(start))).await;
                    }
                    let start = Instant::now();
                    latency.extend(
                        join_all((0..burst).map(|_| run(start)))
                            .await
                            .into_iter()
                            .flatten(),
                    );
                    http.retire();
                }
                latency.sort_unstable();
                let quantile = |p: usize| latency[(p * latency.len()).div_ceil(100) - 1];
                println!(
                    "{profile} warm={warm} burst={burst}: p50/p95/p99={}/{}/{} us; rejected={}; total dials={}",
                    quantile(50),
                    quantile(95),
                    quantile(99),
                    trials * burst - latency.len(),
                    dial.calls.load(SeqCst) - dials_before,
                );
            }
        }

        if only != "burst" {
            let http = HttpClient::new(plan(), dial);
            for (command, direction, chunk, rounds) in [
                (1, "upload", CHUNK.as_slice(), ROUNDS),
                (2, "download", CHUNK.as_slice(), ROUNDS),
                (3, "upload-8k", COALESCE_CHUNK.as_slice(), 2 * ROUNDS),
            ] {
                let len = (chunk.len() * rounds) as u64;
                let gib = len as f64 / (1_u64 << 30) as f64;
                let (mut stream, _) = http.open(&cancel, LIMIT).await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), 1);
                stream.write_u8(command).await.unwrap();
                let start = Instant::now();
                if command != 2 {
                    for _ in 0..rounds {
                        stream.write_all(chunk).await.unwrap();
                    }
                    stream.shutdown().await.unwrap();
                    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                } else {
                    stream.shutdown().await.unwrap();
                    let received = tokio::io::copy(&mut stream, &mut tokio::io::sink())
                        .await
                        .unwrap();
                    assert_eq!(received, len);
                }
                println!(
                    "{profile} {direction}: {:.3} GiB/s",
                    gib / start.elapsed().as_secs_f64()
                );
            }
            http.retire();
        }
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }
}

#[tokio::test]
#[ignore = "release-mode lane contention benchmark"]
async fn chimera_lane_bench() {
    use tokio::{sync::Notify, time::sleep};

    let delay = Duration::from_millis(
        std::env::var("CHIMERA_LANE_DIAL_MS").map_or(100, |ms| ms.parse().unwrap()),
    );
    let tmp = tempdir().unwrap();
    let (peer, dial) = Peer::new(tmp.path());
    let http = HttpClient::new(client(config(), super::super::tls()).unwrap(), dial.clone());
    let dialing = Notify::new();
    let first_ended = Notify::new();
    let continue_tls = Notify::new();
    let serve = async {
        let (socket, _) = peer.listener.accept().await.unwrap();
        let tls = peer.acceptor.accept(socket).await.unwrap();
        let mut existing = h2::server::Builder::new()
            .max_concurrent_streams(1)
            .handshake::<_, Bytes>(tls)
            .await
            .unwrap();
        let reuse = async {
            let (mut request, mut respond) = existing.accept().await.unwrap().unwrap();
            respond.send_response(Response::new(()), true).unwrap();
            let end_request = async {
                while let Some(data) = request.body_mut().data().await {
                    assert!(data.unwrap().is_empty());
                }
            };
            tokio::select! {
                _ = existing.accept() => panic!("a second POST on a busy socket"),
                () = end_request => (),
            }
            first_ended.notify_one();
            let (_, mut respond) = existing.accept().await.unwrap().unwrap();
            let mut reply = respond.send_response(Response::new(()), false).unwrap();
            reply.send_data(Bytes::from_static(&[1]), true).unwrap();
            let _ = existing.accept().await;
        };
        let expand = async {
            let (socket, _) = peer.listener.accept().await.unwrap();
            dialing.notify_one();
            continue_tls.notified().await;
            let tls = peer.acceptor.accept(socket).await.unwrap();
            let mut fresh = h2::server::handshake(tls).await.unwrap();
            let (_, mut respond) = fresh.accept().await.unwrap().unwrap();
            let mut reply = respond.send_response(Response::new(()), false).unwrap();
            reply.send_data(Bytes::from_static(&[2]), true).unwrap();
            let _ = fresh.accept().await;
        };
        tokio::join!(reuse, expand);
    };
    let run = async {
        let cancel = CancellationToken::new();
        let (mut first, _) = http.open(&cancel, LIMIT).await.unwrap();
        let expansion = http.open(&cancel, LIMIT);
        tokio::pin!(expansion);
        tokio::select! {
            _ = &mut expansion => panic!("opener finished before the new TLS handshake"),
            () = dialing.notified() => (),
        }
        first.shutdown().await.unwrap();
        first_ended.notified().await;
        drop(first);

        let reuse = async {
            let start = Instant::now();
            let (mut stream, _) = http.open(&cancel, LIMIT).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 1);
            start.elapsed()
        };
        let release = async {
            sleep(delay).await;
            continue_tls.notify_one();
        };
        let (fresh, reuse_ttfb, ()) = tokio::join!(expansion, reuse, release);
        assert_eq!(fresh.unwrap().0.read_u8().await.unwrap(), 2);
        assert_eq!(dial.calls.load(SeqCst), 2);
        println!(
            "released-slot TTFB with a {delay:?} gated dial: {reuse_ttfb:?}; physical dials: 2"
        );
    };
    tokio::select! {
        result = timeout(LIMIT, run) => result.unwrap(),
        () = serve => panic!("early peer close"),
    }
}
