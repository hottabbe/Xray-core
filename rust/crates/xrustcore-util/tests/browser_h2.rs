use std::{fmt::Write as _, time::Duration};

use http::{Request, Version};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use xrustcore_util::http::h2::{Browser, Config};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

async fn frame(peer: &mut DuplexStream) -> (u8, u8, u32, Vec<u8>) {
    let mut head = [0; 9];
    peer.read_exact(&mut head).await.unwrap();
    let mut body = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
    peer.read_exact(&mut body).await.unwrap();
    (
        head[3],
        head[4],
        u32::from_be_bytes(head[5..].try_into().unwrap()),
        body,
    )
}

fn request() -> Request<()> {
    Request::post("https://example.test/hello?x=1")
        .version(Version::HTTP_2)
        .header("accept", "text/plain")
        .header("authorization", "Basic abc")
        .header("content-type", "text/plain")
        .header("content-length", "3")
        .header("cookie", "a=1; b=123456789012345678901234")
        .header("priority", "u=0, i")
        .header("user-agent", "fixture")
        .header("x-test", "~AA")
        .body(())
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut output, byte| {
        write!(&mut output, "{byte:02x}").unwrap();
        output
    })
}

#[tokio::test]
async fn stock_rust_capture() {
    let (client, mut peer) = tokio::io::duplex(16 * 1024);
    let (sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .initial_connection_window_size(2 << 20)
        .initial_window_size(256 << 10)
        .max_header_list_size(128 << 10)
        .handshake::<_, Bytes>(client)
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, PREFACE);
    assert_eq!(
        frame(&mut peer).await,
        (
            4,
            0,
            0,
            vec![0, 2, 0, 0, 0, 0, 0, 4, 0, 4, 0, 0, 0, 6, 0, 2, 0, 0]
        ),
    );
    assert_eq!(frame(&mut peer).await, (8, 0, 0, vec![0, 31, 0, 1]));
    peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 1, 0, 0, 32, 0])
        .await
        .unwrap();
    assert_eq!(frame(&mut peer).await, (4, 1, 0, vec![]));
    let mut sender = sender.ready().await.unwrap();
    let (_response, mut body) = sender.send_request(request(), false).unwrap();
    let (kind, flags, stream, block) = frame(&mut peer).await;
    assert_eq!((kind, flags, stream), (1, 4, 1));
    assert_eq!(block[0..3], [0x83, 0x87, 0x41]);
    body.send_data(Bytes::from_static(b"abc"), true).unwrap();
    driver.abort();
}

async fn preface(peer: &mut DuplexStream) -> [u8; 24] {
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, PREFACE);
    preface
}

async fn settings_ack(peer: &mut DuplexStream) {
    peer.write_all(&[
        0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 1, 0, 0, 32, 0, 0xf0, 0x0d, 0, 0, 0, 42, 0, 0, 0, 4, 1, 0,
        0, 0, 0,
    ])
    .await
    .unwrap();
    assert_eq!(frame(peer).await, (4, 1, 0, vec![]));
}

fn window(output: &mut String, name: &str, frame: (u8, u8, u32, Vec<u8>)) {
    let (kind, flags, stream, bytes) = frame;
    assert_eq!((kind, flags), (8, 0));
    let increment = u32::from_be_bytes(bytes.try_into().unwrap());
    writeln!(output, "{name} window {stream} {increment}").unwrap();
}

async fn capture(output: &mut String, name: &str, config: Config) {
    let (client, mut peer) = tokio::io::duplex(16 * 1024);
    let sender = config.handshake(client).await.unwrap();
    writeln!(output, "{name} preface {}", hex(&preface(&mut peer).await)).unwrap();
    let (kind, flags, stream, settings) = frame(&mut peer).await;
    assert_eq!((kind, flags, stream), (4, 0, 0));
    write!(output, "{name} settings").unwrap();
    let (pairs, rest) = settings.as_chunks::<6>();
    assert!(rest.is_empty());
    for pair in pairs {
        let id = u16::from_be_bytes(pair[..2].try_into().unwrap());
        let val = u32::from_be_bytes(pair[2..].try_into().unwrap());
        write!(output, " {id}={val}").unwrap();
    }
    writeln!(output).unwrap();
    window(output, name, frame(&mut peer).await);
    settings_ack(&mut peer).await;
    writeln!(output, "{name} settings-ack true").unwrap();
    for _ in 0..2 {
        let reply = sender
            .start(request().map(|()| Full::new(Bytes::from_static(b"abc"))))
            .await
            .unwrap();
        let (kind, flags, stream, headers) = frame(&mut peer).await;
        assert_eq!(kind, 1);
        assert_ne!(flags & 4, 0);
        let priority = flags & 0x20 != 0;
        let (exclusive, dependency, weight, block) = if priority {
            let dep = u32::from_be_bytes(headers[..4].try_into().unwrap());
            (dep >> 31 == 1, dep & 0x7fff_ffff, headers[4], &headers[5..])
        } else {
            (false, 0, 0, &headers[..])
        };
        writeln!(
            output,
            "{name} headers {stream} {priority} {exclusive} {dependency} {weight} {}",
            hex(block)
        )
        .unwrap();
        if name == "firefox" {
            window(output, name, frame(&mut peer).await);
        }
        assert_eq!(frame(&mut peer).await, (0, 1, stream, b"abc".to_vec()));
        peer.write_all(&[0, 0, 1, 1, 5, 0, 0, 0, stream as u8, 0x88])
            .await
            .unwrap();
        assert_eq!(reply.await.unwrap().status(), 200);
    }
    peer.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    writeln!(output, "{name} duplicate-ack eof").unwrap();
}

#[tokio::test]
async fn browser_frames_and_hpack_match_go() {
    let mut output = String::new();
    for (name, browser) in [
        ("chromium", Browser::Chromium),
        ("firefox", Browser::Firefox),
        ("safari", Browser::Safari),
    ] {
        capture(&mut output, name, Config::new(browser)).await;
    }
    let mut custom = Config::new(Browser::Chromium);
    custom
        .builder()
        .encoder_header_table_size(16384)
        .header_table_size(2048)
        .max_frame_size(32768)
        .initial_connection_window_size(1 << 20)
        .initial_window_size(128 << 10);
    capture(&mut output, "custom", custom).await;
    assert_eq!(output, include_str!("fixtures/browser_h2.txt"));
}

#[tokio::test(start_paused = true)]
async fn read_idle_ping_and_connection_idle_timeout() {
    let (client, mut peer) = tokio::io::duplex(16 * 1024);
    let mut config = Config::new(Browser::Chromium);
    config.read_idle_timeout = Some(Duration::from_secs(5));
    config.idle_timeout = Duration::from_secs(12);
    let sender = config.handshake(client).await.unwrap();
    preface(&mut peer).await;
    frame(&mut peer).await;
    frame(&mut peer).await;
    settings_ack(&mut peer).await;
    let start = tokio::time::Instant::now();
    for seconds in [5, 10] {
        let (kind, flags, stream, payload) = frame(&mut peer).await;
        assert_eq!((kind, flags, stream, payload.len()), (6, 0, 0, 8));
        assert_eq!(start.elapsed(), Duration::from_secs(seconds));
        peer.write_all(&[0, 0, 8, 6, 1, 0, 0, 0, 0]).await.unwrap();
        peer.write_all(&payload).await.unwrap();
    }
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(start.elapsed(), Duration::from_secs(12));
    assert!(sender.is_closed());
}

#[tokio::test]
async fn goaway_keeps_an_accepted_stream_and_retires_the_connection() {
    let (client, mut peer) = tokio::io::duplex(16 * 1024);
    let sender = Config::new(Browser::Chromium)
        .handshake(client)
        .await
        .unwrap();
    preface(&mut peer).await;
    frame(&mut peer).await;
    frame(&mut peer).await;
    settings_ack(&mut peer).await;
    let first = sender
        .start(request().map(|()| Full::new(Bytes::new())))
        .await
        .unwrap();
    let (_, _, id, headers) = frame(&mut peer).await;
    assert_eq!(id, 1);
    assert_eq!(headers[0], 0x80);
    let second = sender
        .start(request().map(|()| Full::new(Bytes::new())))
        .await
        .unwrap();
    let (_, _, id, headers) = frame(&mut peer).await;
    assert_eq!(id, 3);
    assert_eq!(headers[0], 0);
    peer.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
        .await
        .unwrap();
    let error = second.await.err().expect("unprocessed stream");
    assert!(error.is_go_away() && error.is_remote());
    assert!(sender.is_closed());
    peer.write_all(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88])
        .await
        .unwrap();
    assert_eq!(first.await.unwrap().status(), 200);
}

#[tokio::test]
async fn firefox_refunds_connection_window_before_the_response_is_read() {
    let (client, mut peer) = tokio::io::duplex(16 * 1024);
    let sender = Config::new(Browser::Firefox)
        .handshake(client)
        .await
        .unwrap();
    preface(&mut peer).await;
    frame(&mut peer).await;
    frame(&mut peer).await;
    settings_ack(&mut peer).await;
    let reply = sender
        .start(request().map(|()| Full::new(Bytes::new())))
        .await
        .unwrap();
    let (kind, _, stream, _) = frame(&mut peer).await;
    assert_eq!((kind, stream), (1, 3));
    assert_eq!(
        frame(&mut peer).await,
        (8, 0, stream, 12_451_840_u32.to_be_bytes().to_vec())
    );
    peer.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 3, 0x88])
        .await
        .unwrap();
    let response = reply.await.unwrap();
    let block = [0; 16 << 10];
    for _ in 0..256 {
        peer.write_all(&[0, 64, 0, 0, 0, 0, 0, 0, 3]).await.unwrap();
        peer.write_all(&block).await.unwrap();
    }
    assert_eq!(
        frame(&mut peer).await,
        (8, 0, 0, (4_u32 << 20).to_be_bytes().to_vec())
    );
    peer.write_all(&[0, 0, 0, 0, 1, 0, 0, 0, 3]).await.unwrap();
    assert_eq!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .len(),
        4 << 20
    );
}
