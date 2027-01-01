//! Drive the real adapter from a byte-level peer. Do not use the same
//! codec to decide what the peer should see.
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use super::*;
use futures_util::FutureExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(10);

pub(in crate::chimera) async fn packet(
    io: &mut (impl AsyncRead + Unpin),
) -> (u8, u8, u32, Vec<u8>) {
    let mut h = [0; 9];
    timeout(LIMIT, io.read_exact(&mut h))
        .await
        .unwrap()
        .unwrap();
    let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
    let mut payload = vec![0; len];
    io.read_exact(&mut payload).await.unwrap();
    (
        h[3],
        h[4],
        u32::from_be_bytes(h[5..].try_into().unwrap()),
        payload,
    )
}

async fn peer(route: bool, settings: &[u8]) -> (Client, h2::PingPong, DuplexStream) {
    let (a, mut b) = duplex(256);
    let (client, ping) = Client::connect(a, route, 262144).await.unwrap();
    let mut prelude = [0; 70];
    b.read_exact(&mut prelude).await.unwrap();
    assert_eq!(&prelude[..24], PREFACE);
    assert_eq!(
        data_encoding::HEXLOWER.encode(&prelude[24..]),
        "00001804000000000000010001000000020000000000040060000000060004000000000408000000000000ef0001"
    );
    let mut reply = Vec::new();
    frame(&mut reply, SETTINGS, 0, 0, settings);
    frame(&mut reply, SETTINGS, ACK, 0, &[]);
    for chunk in reply.chunks(3) {
        b.write_all(chunk).await.unwrap();
        tokio::task::yield_now().await;
    }
    assert_eq!(packet(&mut b).await, (4, 1, 0, vec![]));
    (client, ping, b)
}

fn get() -> Request<Outgoing> {
    Request::get("https://entry.test/")
        .version(http::Version::HTTP_2)
        .body(Outgoing::Fixed(Bytes::new()))
        .unwrap()
}

#[derive(Default)]
struct RecordedWrites(Vec<Option<Vec<u8>>>);

impl AsyncWrite for RecordedWrites {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.push(Some(bytes.to_vec()));
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.push(None);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn outgoing_data_keeps_write_and_flush_boundaries_at_every_header_split() {
    let profile = Profile::Client { route: false };
    let mut data = Vec::new();
    frame(&mut data, DATA, END_STREAM, 1, &[42; 16375]);
    let mut ack = Vec::new();
    frame(&mut ack, SETTINGS, ACK, 0, &[]);
    let mut rest = Vec::new();
    update(&mut rest, 1, 16375); // h2's private WINDOW_UPDATE is suppressed
    rest.extend_from_slice(&ack);

    for split in (0..=10).chain([data.len() - 1, data.len()]) {
        let mut io = RecordedWrites::default();
        let mut wire = Wire::new(&mut io, profile, 262144, Shared::new(profile), None);
        wire.write_all(&PREFACE[..3]).await.unwrap();
        let first = [&PREFACE[3..], &data[..split]].concat();
        wire.write_all(&first).await.unwrap();
        wire.flush().await.unwrap();
        let second = [&data[split..], &rest].concat();
        wire.write_all(&second).await.unwrap();
        wire.flush().await.unwrap();
        let expected = if split == data.len() {
            vec![Some(data.clone()), None, Some(ack.clone()), None]
        } else {
            vec![None, Some([data.as_slice(), &ack].concat()), None]
        };
        assert_eq!(io.0, expected, "split at {split}");
    }
}

#[tokio::test]
async fn priority_opt_out_unknown_settings_and_continuation() {
    for (route, opt_out, value, priority) in [
        (true, false, "u=1, i", true),
        (true, true, "u=1, i", false),
        (true, false, "u=4", false),
        (false, false, "u=1, i", false),
    ] {
        let (c, _, mut io) = peer(
            route,
            &[0xfa, 0xfa, 0, 0, 0, 7, 0, 9, 0, 0, 0, opt_out.into()],
        )
        .await;
        let mut req = get();
        req.headers_mut().insert("priority", value.parse().unwrap());
        req.headers_mut()
            .insert("x-large", "Z".repeat(16500).parse().unwrap());
        let run = async {
            let (kind, flags, id, first) = packet(&mut io).await;
            assert_eq!(
                (kind, flags, id, first.len()),
                (1, if priority { 33 } else { 1 }, 1, 16384)
            );
            if priority {
                assert_eq!(&first[..5], &[128, 0, 0, 0, 219]);
            }
            let (kind, flags, id, rest) = packet(&mut io).await;
            assert_eq!((kind, flags, id), (9, 4, 1));
            assert!(!rest.is_empty());
            io.write_all(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88])
                .await
                .unwrap();
        };
        let (reply, ()) = timeout(LIMIT, async { tokio::join!(c.send(req, None), run) })
            .await
            .unwrap();
        assert_eq!(reply.unwrap().status(), 200);
    }
}

#[tokio::test]
async fn negotiation_errors_send_protocol_goaway() {
    for (kind, id, payload) in [
        (SETTINGS, 0, &[0, 9, 0, 0, 0, 2][..]),
        (SETTINGS, 0, &[0, 9, 0, 0, 0, 1]),
        (PRIORITY_UPDATE, 0, &[0, 0, 0, 1, b'u', b'=', b'1']),
        (HEADERS, 2, &[0x88]),
        (RESET, 1, &[0, 0, 0, 8]),
        (WINDOW_UPDATE, 3, &[0, 0, 0, 1]),
    ] {
        let (client, _, mut io) = peer(false, &[]).await;
        let mut invalid = Vec::new();
        frame(&mut invalid, kind, 0, id, payload);
        io.write_all(&invalid).await.unwrap();
        assert_eq!(
            packet(&mut io).await,
            (7, 0, 0, vec![0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert!(client.shared.draining());
    }
}

#[tokio::test]
async fn settings_wake_waiters_and_only_matching_ping_ack_completes() {
    let (client, mut ping, mut io) = peer(false, &[0, 3, 0, 0, 0, 0]).await;
    assert!(client.shared.reserve().is_none());
    let wait = client.shared.wait();
    tokio::pin!(wait);
    assert!((&mut wait).now_or_never().is_none());
    io.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
        .await
        .unwrap();
    assert_eq!(packet(&mut io).await, (4, 1, 0, vec![]));
    let _slot = timeout(LIMIT, wait).await.unwrap().unwrap();
    assert!(client.shared.reserve().is_none());
    let round = ping.ping(h2::Ping::opaque());
    tokio::pin!(round);
    assert!((&mut round).now_or_never().is_none());
    let (kind, flags, id, opaque) = packet(&mut io).await;
    assert_eq!((kind, flags, id, opaque.len()), (6, 0, 0, 8));
    let mut wrong = opaque.clone();
    wrong[3] ^= 1;
    let mut data = Vec::new();
    frame(&mut data, PING, 1, 0, &wrong);
    frame(&mut data, PING, 0, 0, b"question");
    io.write_all(&data).await.unwrap();
    assert_eq!(packet(&mut io).await, (6, 1, 0, b"question".to_vec()));
    assert!((&mut round).now_or_never().is_none());
    data.clear();
    frame(&mut data, PING, 1, 0, &opaque);
    io.write_all(&data).await.unwrap();
    timeout(LIMIT, round).await.unwrap().unwrap();
}

#[tokio::test]
async fn blocked_preface_has_no_detached_socket() {
    let (client, mut io) = duplex(1);
    {
        let dial = Client::connect(client, false, 262144);
        tokio::pin!(dial);
        assert!((&mut dial).now_or_never().is_none());
    }
    let mut data = Vec::new();
    timeout(LIMIT, io.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"P");
}

async fn response(c: &Client, io: &mut DuplexStream, id: u32) -> Incoming {
    let (reply, ()) = tokio::join!(c.send(get(), None), async {
        let (kind, flags, stream, _) = packet(io).await;
        assert_eq!((kind, flags, stream), (1, 5, id));
        let mut data = Vec::new();
        frame(&mut data, HEADERS, END_HEADERS, id, &[0x88]);
        io.write_all(&data).await.unwrap();
    });
    reply.unwrap().into_body()
}

#[tokio::test]
async fn idle_goaway_closes_without_sending_an_extra_frame() {
    let (client, _, mut io) = peer(false, &[]).await;
    let mut goaway = Vec::new();
    frame(&mut goaway, GOAWAY, 0, 0, &[0; 8]);
    io.write_all(&goaway).await.unwrap();
    assert_eq!(timeout(LIMIT, io.read(&mut [0])).await.unwrap().unwrap(), 0);
    assert!(client.shared.draining());
}

#[tokio::test]
async fn goaway_cutoff_keeps_prior_response_readable() {
    timeout(LIMIT, async {
        let (c, _, mut io) = peer(false, &[]).await;
        let mut first = response(&c, &mut io, 1).await;
        let (second, ()) = tokio::join!(c.send(get(), None), async {
            assert_eq!(packet(&mut io).await.2, 3);
            let mut data = Vec::new();
            frame(&mut data, GOAWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]);
            frame(&mut data, DATA, 1, 1, b"reply");
            io.write_all(&data).await.unwrap();
        });
        assert_eq!(second.err().unwrap().kind(), io::ErrorKind::NotConnected);
        assert!(c.shared.wait().await.is_none());
        let mut text = String::new();
        first.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, "reply");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn malformed_and_oversize_trailers_keep_neighbor_table() {
    timeout(LIMIT, async {
        let (c, _, mut io) = peer(false, &[]).await;
        let mut first = response(&c, &mut io, 1).await;
        // One 1024-byte field, then 256 indexed repeats. It is the
        // decoded list, not the small compressed block, that is over limit.
        let mut block = vec![0x40, 7];
        block.extend(b"x-final");
        block.extend([127, 218, 6]); // 127 + 90 + 6*128 = 985
        block.extend([b'X'; 985]);
        block.extend([0xbe; 256]);
        let mut data = Vec::new();
        frame(&mut data, HEADERS, END_STREAM, 1, &block[..64]);
        frame(&mut data, 9, END_HEADERS, 1, &block[64..]);
        io.write_all(&data).await.unwrap();
        assert!(first.next().await.is_err());
        assert_eq!(packet(&mut io).await, (3, 0, 1, vec![0, 0, 0, 1]));
        let mut second = response(&c, &mut io, 3).await;
        data.clear();
        frame(&mut data, HEADERS, 5, 3, &[0x88]); // :status is not a trailer
        io.write_all(&data).await.unwrap();
        assert!(second.next().await.is_err());
        assert_eq!(packet(&mut io).await, (3, 0, 3, vec![0, 0, 0, 1]));
        let mut third = response(&c, &mut io, 5).await;
        data.clear();
        frame(&mut data, HEADERS, 5, 5, &[0xbe; 256]); // exactly 256 KiB
        io.write_all(&data).await.unwrap();
        assert!(third.next().await.unwrap().is_none());
        for (id, flags, block) in [
            (7, 5, &b"\x00\x02te\x08trailers"[..]),
            (9, 5, &b"\x00\x0aconnection\x05close"[..]),
            (11, 4, &b"\x00\x08x-result\x02ok"[..]),
        ] {
            let mut rx = response(&c, &mut io, id).await;
            data.clear();
            frame(&mut data, HEADERS, flags, id, block);
            io.write_all(&data).await.unwrap();
            assert!(rx.next().await.is_err());
            assert_eq!(packet(&mut io).await, (3, 0, id, vec![0, 0, 0, 1]));
        }
        let _still_open = response(&c, &mut io, 13).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn data_before_headers_is_a_local_reset() {
    timeout(LIMIT, async {
        let (c, _, mut io) = peer(false, &[]).await;
        let (reply, ()) = tokio::join!(c.send(get(), None), async {
            assert_eq!(packet(&mut io).await.2, 1);
            io.write_all(&[0, 0, 3, 0, 8, 0, 0, 0, 1, 1, 42, 0])
                .await
                .unwrap();
        });
        assert!(reply.is_err());
        assert_eq!(packet(&mut io).await, (3, 0, 1, vec![0, 0, 0, 1]));
        let mut neighbor = response(&c, &mut io, 3).await;
        io.write_all(&[0, 0, 1, 0, 1, 0, 0, 0, 3, 42])
            .await
            .unwrap();
        assert_eq!(neighbor.read_u8().await.unwrap(), 42);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancel_before_response_counts_until_ping_ack() {
    timeout(LIMIT, async {
        let (c, _, mut io) = peer(false, &[0, 3, 0, 0, 0, 1]).await;
        {
            let send = c.send(get(), c.shared.reserve());
            tokio::pin!(send);
            tokio::select! {
                _ = &mut send => panic!("unexpected response"),
                frame = packet(&mut io) => assert_eq!(frame.2,1),
            }
            // Neither keepalive nor connection-level credit acknowledges
            // request progress for the purposes of pendingResets.
            let mut unrelated = Vec::new();
            update(&mut unrelated, 0, 1);
            frame(&mut unrelated, PING, 0, 0, b"still-up");
            io.write_all(&unrelated).await.unwrap();
            assert_eq!(packet(&mut io).await, (6, 1, 0, b"still-up".to_vec()));
        }
        assert_eq!(packet(&mut io).await, (3, 0, 1, vec![0, 0, 0, 8]));
        let (kind, flags, stream, opaque) = packet(&mut io).await;
        assert_eq!((kind, flags, stream), (6, 0, 0));
        assert!(c.shared.reserve().is_none());
        let mut data = Vec::new();
        frame(&mut data, PING, 1, 0, &opaque);
        io.write_all(&data).await.unwrap();
        assert!(c.shared.wait().await.is_some());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn zero_send_window_cannot_strand_a_timed_out_writer() {
    use crate::chimera::connection::pipe;
    use xrustcore_session::CancellationToken;

    timeout(LIMIT, async {
        let (c, _, mut io) = peer(false, &[0, 4, 0, 0, 0, 0]).await;
        let (mut writer, frames) = pipe(true, CancellationToken::new());
        let mut req = get().map(|_| Outgoing::Stream(frames));
        *req.method_mut() = http::Method::POST;
        let (reply, ()) = tokio::join!(c.send(req, None), async {
            let (kind, flags, id, _) = packet(&mut io).await;
            assert_eq!((kind, flags, id), (1, 4, 1));
            io.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
                .await
                .unwrap();
        });
        let mut rx = reply.unwrap().into_body();
        writer
            .write_all(b"waiting for stream credit")
            .await
            .unwrap();
        writer.flush().await.unwrap();
        writer.write_all(b"pending").await.unwrap();
        assert_eq!(
            writer.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(packet(&mut io).await, (3, 0, 1, vec![0, 0, 0, 8]));
        assert!(rx.next().await.is_err());
        let _still_open = response(&c, &mut io, 3).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn partial_reads_drive_credit_and_no_update_after_end() {
    timeout(LIMIT, async {
        for route in [false, true] {
            let (c, _, mut io) = peer(route, &[]).await;
            let mut rx = response(&c, &mut io, 1).await;
            let threshold = if route { 3 << 20 } else { 2 << 20 };
            let mut payload = Vec::new();
            frame(&mut payload, DATA, 0, 1, &[0x42; 16384]);
            for _ in 0..threshold / 16384 {
                io.write_all(&payload).await.unwrap();
            }
            let mut received = vec![0; threshold - 1];
            rx.read_exact(&mut received).await.unwrap();
            assert!(received.iter().all(|&b| b == 0x42));
            assert!(io.read_u8().now_or_never().is_none());
            assert_eq!(rx.read_u8().await.unwrap(), 0x42);
            let increment = (threshold as u32).to_be_bytes().to_vec();
            if !route {
                assert_eq!(packet(&mut io).await, (8, 0, 0, increment.clone()));
            }
            assert_eq!(packet(&mut io).await, (8, 0, 1, increment));
            payload.clear();
            frame(&mut payload, DATA, END_STREAM | PADDED, 1, &[2, 77, 0, 0]);
            frame(&mut payload, PING, 0, 0, b"finished");
            io.write_all(&payload).await.unwrap();
            assert_eq!(rx.read_u8().await.unwrap(), 77);
            assert_eq!(rx.read(&mut received).await.unwrap(), 0);
            drop(rx);
            assert_eq!(packet(&mut io).await, (6, 1, 0, b"finished".to_vec()));
        }
    })
    .await
    .unwrap();
}
