use std::{
    future::{Future, poll_fn},
    io::{ErrorKind, IoSlice},
    num::NonZeroUsize,
    pin::pin,
    task::Poll,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{advance, timeout},
};
use xrustcore_buf::{ByteCounters, Counted, IdleTimeout, Link, MultiBuf, Pool, copy};

#[tokio::test]
async fn bounded_link_drains_on_shutdown_and_supports_reverse_io() {
    let (mut left, mut right) = Link::pair(NonZeroUsize::new(2).unwrap());
    assert_eq!(left.write(b"abc").await.unwrap(), 2);
    {
        let mut write = pin!(left.write(b"c"));
        poll_fn(|cx| {
            assert!(write.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(right.read_u8().await.unwrap(), b'a');
        assert_eq!(write.await.unwrap(), 1);
    }
    left.shutdown().await.unwrap();
    left.shutdown().await.unwrap();
    assert_eq!(
        left.write(b"!").await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    let mut drained = Vec::new();
    right.read_to_end(&mut drained).await.unwrap();
    assert_eq!(drained, b"bc");
    right.write_all(b"ok").await.unwrap();
    let mut response = [0; 2];
    left.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"ok");
    right.close();
    right.close();
    assert_eq!(
        right.read_u8().await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(left.read(&mut response).await.unwrap(), 0);
}

#[tokio::test]
async fn closing_peer_releases_a_blocked_write() {
    let (mut left, mut right) = Link::pair(NonZeroUsize::MIN);
    left.write_all(b"a").await.unwrap();
    let mut pending = pin!(left.write(b"b"));
    poll_fn(|cx| {
        assert!(pending.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    right.close();
    assert_eq!(pending.await.unwrap_err().kind(), ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn copy_handles_eof_and_io_errors() {
    let pool = Pool::new(NonZeroUsize::new(3).unwrap(), 1);
    let (mut source, mut input) = Link::pair(NonZeroUsize::new(2).unwrap());
    let (mut output, mut sink) = Link::pair(NonZeroUsize::new(2).unwrap());
    let payload = b"across buffers";
    let (_, copied, received) = tokio::join!(
        async {
            source.write_all(payload).await.unwrap();
            source.shutdown().await.unwrap();
        },
        async {
            let copied = copy(&mut input, &mut output, &pool).await.unwrap();
            output.shutdown().await.unwrap();
            copied
        },
        async {
            let mut bytes = Vec::new();
            sink.read_to_end(&mut bytes).await.unwrap();
            bytes
        }
    );
    assert_eq!(copied, payload.len() as u64);
    assert_eq!(received, payload);
    input.close();
    assert_eq!(
        copy(&mut input, &mut output, &pool)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        copy(&mut payload.as_slice(), &mut output, &pool)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn writing_multi_consumes_only_the_accepted_prefix() {
    let pool = Pool::new(NonZeroUsize::new(2).unwrap(), 2);
    let mut multi = MultiBuf::new();
    let mut input = b"abcde".as_slice();
    for n in [2, 2, 1, 0] {
        assert_eq!(multi.read_buf(&mut input, &pool).await.unwrap(), n);
    }
    let (mut left, mut right) = Link::pair(NonZeroUsize::new(3).unwrap());
    assert_eq!(multi.write_vectored(&mut left).await.unwrap(), 3);
    assert_eq!(multi.len(), 2);
    assert_eq!(multi.iter().flatten().copied().collect::<Vec<_>>(), b"de");
    let mut head = [0; 3];
    right.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"abc");
    multi.write_all(&mut left).await.unwrap();
    assert!(multi.is_empty());
    let mut tail = [0; 2];
    right.read_exact(&mut tail).await.unwrap();
    assert_eq!(&tail, b"de");
}

#[tokio::test]
async fn byte_counters_skip_eof_and_write_failure() {
    let stats = ByteCounters::default();
    let (left, mut right) = Link::pair(NonZeroUsize::new(4).unwrap());
    let mut counted = Counted::new(left, stats.clone());
    right.write_all(b"read").await.unwrap();
    right.shutdown().await.unwrap();
    let mut read = Vec::new();
    counted.read_to_end(&mut read).await.unwrap();
    assert_eq!(stats.read(), 4);
    assert_eq!(
        counted
            .write_vectored(&[IoSlice::new(b"12"), IoSlice::new(b"345")])
            .await
            .unwrap(),
        4
    );
    drop(right);
    assert!(counted.write(b"bad").await.is_err());
    assert_eq!(stats.written(), 4);
}

#[tokio::test(start_paused = true)]
async fn write_activity_extends_the_read_deadline() {
    let (left, _right) = Link::pair(NonZeroUsize::MIN);
    let five = Duration::from_secs(5);
    let mut io = IdleTimeout::new(left, five);
    advance(Duration::from_secs(4)).await;
    io.write_all(b"x").await.unwrap();
    assert!(timeout(Duration::from_secs(2), io.read_u8()).await.is_err());
    assert_eq!(io.read_u8().await.unwrap_err().kind(), ErrorKind::TimedOut);
    assert_eq!(
        io.write(b"x").await.unwrap_err().kind(),
        ErrorKind::TimedOut
    );
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_wakes_both_split_tasks() {
    let (left, _right) = Link::pair(NonZeroUsize::MIN);
    let (mut read, mut write) = tokio::io::split(IdleTimeout::new(left, Duration::from_secs(2)));
    write.write_all(b"f").await.unwrap();
    let reader = tokio::spawn(async move { read.read_u8().await });
    let writer = tokio::spawn(async move { write.write(b"g").await });
    let (read, write) = timeout(Duration::from_secs(3), async {
        tokio::join!(reader, writer)
    })
    .await
    .unwrap();
    assert_eq!(read.unwrap().unwrap_err().kind(), ErrorKind::TimedOut);
    assert_eq!(write.unwrap().unwrap_err().kind(), ErrorKind::TimedOut);
}
