use super::*;
use crate::direct;
use crate::{CipherSuite, Peer, X25519, crypto::Handshake};
use std::task::Waker;
use tokio::io::{AsyncReadExt, duplex};

#[tokio::test]
async fn vision_drains_plaintext_before_raw_and_keeps_reverse_records() {
    let (a, b) = duplex(256);
    let mut client = stream(a, true).with_vision_direct(true);
    let mut server = stream(b, false).with_vision_direct(true);
    client.write_all(b"Direct:residual").await.unwrap();
    std::future::poll_fn(|cx| direct::poll_flush(&mut client, cx))
        .await
        .unwrap();
    assert!(client.key_update(true).await.is_err());
    assert!(client.direct_io_mut().is_none());
    client.write_all(b"raw").await.unwrap();
    client.shutdown().await.unwrap();
    let mut head = [0; 7];
    server.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"Direct:");
    let mut dst = [0; 3];
    let mut buf = ReadBuf::new(&mut dst);
    std::future::poll_fn(|cx| direct::poll_read(&mut server, cx, &mut buf))
        .await
        .unwrap();
    let mut tail = buf.filled().to_vec();
    assert!(!server.is_raw_reader());
    assert!(server.direct_io_mut().is_none());
    server.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"residualraw");
    // KeyUpdate in the protected direction cannot inject a reply into raw.
    server.key_update(true).await.unwrap();
    server.write_all(b"still protected").await.unwrap();
    server.flush().await.unwrap();
    let mut data = [0; 15];
    client.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"still protected");
    assert!(!client.output.reply);
}

#[tokio::test]
async fn full_carrier_requires_two_handoffs_and_no_plaintext() {
    let (a, b) = duplex(256);
    let mut client = stream(a, true).with_vision_direct(true);
    let mut server = stream(b, false).with_vision_direct(true);
    client.write_all(b"payload").await.unwrap();
    std::future::poll_fn(|cx| direct::poll_flush(&mut client, cx))
        .await
        .unwrap();
    std::future::poll_fn(|cx| direct::poll_flush(&mut server, cx))
        .await
        .unwrap();
    assert_eq!(server.read_u8().await.unwrap(), b'p');
    let mut dst = [0; 1];
    let mut buf = ReadBuf::new(&mut dst);
    std::future::poll_fn(|cx| direct::poll_read(&mut server, cx, &mut buf))
        .await
        .unwrap();
    assert_eq!(buf.filled(), b"a");
    assert!(server.direct_io_mut().is_none());
    let mut tail = [0; 5];
    server.read_exact(&mut tail).await.unwrap();
    assert_eq!(&tail, b"yload");
    assert!(server.direct_io_mut().is_some());
    server.shutdown().await.unwrap();
    assert!(server.direct_io_mut().is_none());
}

#[tokio::test]
async fn vision_does_not_abandon_an_incomplete_record() {
    let (mut peer, socket) = duplex(256);
    let mut server = stream(socket, false).with_vision_direct(true);
    peer.write_all(&[APP, 3, 3, 0, 20, 42]).await.unwrap();
    let mut dst = [0; 5];
    let mut buf = ReadBuf::new(&mut dst);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut server)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    );
    let err = std::future::poll_fn(|cx| direct::poll_read(&mut server, cx, &mut buf))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(buf.filled().is_empty());
}

fn keys() -> (Traffic, Traffic) {
    Handshake::new(CipherSuite::Aes128GcmSha256, &[0; 32], b"client", b"server")
        .unwrap()
        .application()
        .unwrap()
}

fn stream<S>(io: S, client: bool) -> RealityStream<S> {
    let (a, b) = keys();
    let (tx, rx) = if client { (a, b) } else { (b, a) };
    RealityStream::new(
        io,
        Negotiated {
            suite: CipherSuite::Aes128GcmSha256,
            group: X25519,
            server_name: None,
            alpn: None,
            peer: Peer::Server {
                ed25519: [0; 32],
                mldsa65_verified: false,
            },
        },
        tx,
        rx,
    )
}

#[tokio::test]
async fn padded_target_records_and_key_updates_share_the_non_advancing_budget() {
    let mut tx = keys().0;
    let mut wire = vec![];
    for (count, body) in [(32, b"one"), (32, b"two"), (33, b"bad")] {
        for i in 0..count {
            if i % 2 == 0 {
                let before = wire.len();
                record::empty(&mut tx, 22 + i, &mut wire).unwrap();
                assert_eq!(wire.len() - before, 22 + i);
            } else {
                record::seal(&mut tx, HANDSHAKE, &[24, 0, 0, 1, 0], &mut wire).unwrap();
                tx.update().unwrap();
            }
        }
        record::seal(&mut tx, APP, body, &mut wire).unwrap();
    }
    let mut io = stream(tokio::io::join(&wire[..], tokio::io::sink()), false);
    let mut plain = Vec::new();
    let error = io.read_to_end(&mut plain).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(plain, b"onetwo");
    assert_eq!(
        io.key_update(true).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn empty_records_fragmented_update_and_authenticated_eof() {
    let (mut tx, mut rx) = keys();
    let mut wire = vec![];
    record::seal(&mut tx, APP, &[], &mut wire).unwrap();
    record::seal(&mut tx, HANDSHAKE, &[24, 0], &mut wire).unwrap();
    record::seal(&mut tx, HANDSHAKE, &[0, 1, 1], &mut wire).unwrap();
    tx.update().unwrap();
    record::seal(&mut tx, APP, b"data", &mut wire).unwrap();
    record::seal(&mut tx, ALERT, &[1, 0], &mut wire).unwrap();
    let mut output = vec![];
    let mut server = stream(tokio::io::join(&wire[..], &mut output), false);
    let mut data = vec![];
    server.read_to_end(&mut data).await.unwrap();
    assert_eq!(&data, b"data");
    server.write_all(b"reply").await.unwrap();
    server.shutdown().await.unwrap();
    drop(server);
    let mut input = &output[..];
    let mut incoming = Incoming::default();
    for (kind, body) in [
        (HANDSHAKE, &[24, 0, 0, 1, 0][..]),
        (APP, &b"reply"[..]),
        (ALERT, &[1, 0][..]),
    ] {
        let result =
            std::future::poll_fn(|cx| incoming.poll_record(&mut input, cx, Some(&mut rx), false))
                .await;
        if kind == ALERT {
            assert!(matches!(result, Err(Error::Alert(0))));
        } else {
            assert_eq!(result.unwrap(), kind);
        }
        assert_eq!(incoming.payload, body);
        if kind == HANDSHAKE {
            rx.update().unwrap();
        }
    }
    assert!(input.is_empty());
}

#[tokio::test]
async fn bad_mac_replay_alert_and_invalid_records_poison_the_stream() {
    let mut good = vec![];
    record::seal(&mut keys().0, APP, b"authenticated", &mut good).unwrap();
    let mut bad = good.clone();
    bad[6] ^= 0x80;
    let mut alert = vec![];
    record::seal(&mut keys().0, ALERT, &[2, 20], &mut alert).unwrap();
    let mut invalid_update = vec![];
    record::seal(
        &mut keys().0,
        HANDSHAKE,
        &[24, 0, 0, 1, 2],
        &mut invalid_update,
    )
    .unwrap();
    let mut empty_flood = vec![];
    let mut tx = keys().0;
    for _ in 0..65 {
        record::seal(&mut tx, APP, &[], &mut empty_flood).unwrap();
    }
    for wire in [
        vec![23, 3, 3, 0xff, 0xff],
        vec![23, 3, 3, 0, 0],
        record::DUMMY_CCS.to_vec(),
        vec![21, 3, 3, 0, 2, 1, 0],
        invalid_update,
        empty_flood,
        bad,
        alert,
        good.repeat(2),
    ] {
        let mut io = stream(tokio::io::join(&wire[..], tokio::io::sink()), false);
        let mut received = vec![];
        assert_eq!(
            io.read_to_end(&mut received).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        if wire.starts_with(&good) {
            assert_eq!(received, b"authenticated");
        } else {
            assert!(received.is_empty());
        }
        assert_eq!(
            io.read(&mut [0]).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(io.write(b"more").await.is_err());
    }
    for n in 0..=good.len() {
        let mut io = stream(tokio::io::join(&good[..n], tokio::io::sink()), false);
        assert_eq!(
            io.read_to_end(&mut vec![]).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}

#[tokio::test]
async fn cancelling_partial_read_write_flush_and_shutdown_preserves_records() {
    let (a, b) = duplex(3);
    let mut client = stream(a, true);
    let mut server = stream(b, false);
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(client.write(b"first").await.unwrap(), 5);
    assert!(
        Pin::new(&mut client)
            .poll_write(&mut cx, b"cancelled")
            .is_pending()
    );
    let mut buf = [0; 32];
    let mut read = ReadBuf::new(&mut buf);
    assert!(
        Pin::new(&mut server)
            .poll_read(&mut cx, &mut read)
            .is_pending()
    );
    assert!(read.filled().is_empty());
    assert!(Pin::new(&mut client).poll_flush(&mut cx).is_pending());
    assert!(
        Pin::new(&mut server)
            .poll_read(&mut cx, &mut read)
            .is_pending()
    );
    let (res, read) = tokio::join!(client.flush(), server.read(&mut buf));
    res.unwrap();
    assert_eq!(&buf[..read.unwrap()], b"first");
    client.write_all(b"second").await.unwrap();
    assert!(Pin::new(&mut client).poll_shutdown(&mut cx).is_pending());
    let mut output = vec![];
    let (res, read) = tokio::join!(client.shutdown(), server.read_to_end(&mut output));
    res.unwrap();
    read.unwrap();
    assert_eq!(&output, b"second");
}
