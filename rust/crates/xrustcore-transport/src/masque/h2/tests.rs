//! Raw peers for the Go http2_test.go and http2_server_test.go wire contracts.

use super::*;
use crate::{AsyncStream, MemoryStreamConfig, SecurityType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    task::yield_now,
    time::{Instant, advance},
};
use xrustcore_proto::{TypedMessage, xray::transport::internet::tls};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const ACK: &[u8] = &[0, 0, 0, 4, 1, 0, 0, 0, 0];
const PING: &[u8] = &[0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const PONG: &[u8] = &[0, 0, 8, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

impl AsyncStream for DuplexStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}

fn settings(period: Option<u64>) -> Settings {
    let mut settings = Settings::parse(&MemoryStreamConfig {
        protocol_name: "masque".into(),
        security_type: SecurityType::Tls,
        security_settings: Some(TypedMessage::pack(&tls::Config {
            next_protocol: vec!["h2".into()],
            ..Default::default()
        })),
        ..Default::default()
    })
    .unwrap();
    settings.h2_keep_alive = period.map(Duration::from_secs);
    settings
}

fn settings_frame(settings: &[(u16, u32)]) -> Vec<u8> {
    let mut frame = vec![0, 0, (settings.len() * 6) as u8, 4, 0, 0, 0, 0, 0];
    for (id, value) in settings {
        frame.extend(id.to_be_bytes());
        frame.extend(value.to_be_bytes());
    }
    frame
}

async fn frame(peer: &mut DuplexStream) -> Vec<u8> {
    let mut frame = vec![0; 9];
    peer.read_exact(&mut frame).await.unwrap();
    let length = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
    frame.resize(9 + length, 0);
    peer.read_exact(&mut frame[9..]).await.unwrap();
    frame
}

async fn initial(peer: &mut DuplexStream, expected: &[(u16, u32)]) {
    assert_eq!(frame(peer).await, settings_frame(expected));
    let mut update = vec![0, 0, 4, 8, 0, 0, 0, 0, 0];
    update.extend(((15u32 << 20) - 65_535).to_be_bytes());
    assert_eq!(frame(peer).await, update);
}

async fn client(settings: &Settings) -> (H2Client, DuplexStream, CancellationToken) {
    let (stream, mut peer) = duplex(4096);
    let cancel = CancellationToken::new();
    let client = H2Client::handshake(stream, None, None, settings, cancel.clone())
        .await
        .unwrap();
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(preface, PREFACE);
    initial(
        &mut peer,
        &[(1, 65_536), (2, 0), (4, 6 << 20), (6, 256 << 10)],
    )
    .await;
    (client, peer, cancel)
}

async fn server() -> (JoinHandle<()>, DuplexStream, CancellationToken) {
    let (stream, mut peer) = duplex(4096);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(serve_connection(
        Box::new(stream),
        Arc::new(settings(None)),
        mpsc::channel(1).0,
        cancel.clone(),
        Duration::from_secs(10),
        None,
    ));
    peer.write_all(PREFACE).await.unwrap();
    peer.write_all(&settings_frame(&[])).await.unwrap();
    initial(&mut peer, &[(3, 100), (4, 6 << 20), (6, 256 << 10), (8, 1)]).await;
    assert_eq!(frame(&mut peer).await, ACK);
    (task, peer, cancel)
}

async fn elapse(seconds: u64) {
    advance(Duration::from_secs(seconds)).await;
    yield_now().await;
}

#[tokio::test(start_paused = true)]
async fn client_applies_initial_and_updated_peer_stream_credit() {
    let (mut client, mut peer, _) = client(&settings(None)).await;
    timeout(Duration::from_secs(1), async {
        peer.write_all(&settings_frame(&[(8, 1), (4, 10)]))
            .await
            .unwrap();
        let (mut sender, enabled) = client.ready.take().unwrap().await.unwrap();
        assert!(enabled);
        assert_eq!(frame(&mut peer).await, ACK);
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri("https://example.org/connect-ip")
            .extension(Protocol::from("connect-ip"))
            .body(())
            .unwrap();
        let (_response, stream) = sender.send_request(request, false).unwrap();
        assert_eq!(frame(&mut peer).await[3], 1);
        let writer = tokio::spawn(async move {
            H2Write { stream }
                .write_all(b"0123456789abcdef")
                .await
                .unwrap();
        });
        assert_eq!(&frame(&mut peer).await[9..], b"0123456789");
        peer.write_all(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 4])
            .await
            .unwrap();
        assert_eq!(&frame(&mut peer).await[9..], b"abcd");
        peer.write_all(&settings_frame(&[(4, 12)])).await.unwrap();
        assert_eq!(frame(&mut peer).await, ACK);
        assert_eq!(&frame(&mut peer).await[9..], b"ef");
        writer.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn empty_data_is_not_eof_and_close_interrupts_zero_window() {
    let settings = settings(None);
    let (mut client, mut peer, cancel) = client(&settings).await;
    let connect =
        tokio::spawn(async move { client.connect(&settings, "example.org", 443, cancel).await });
    peer.write_all(&settings_frame(&[(8, 1), (4, 0)]))
        .await
        .unwrap();
    assert_eq!(frame(&mut peer).await, ACK);
    assert_eq!(frame(&mut peer).await[3], 1);
    peer.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
        .await
        .unwrap();
    let tunnel = connect.await.unwrap().unwrap();
    // Split a ROUTE_ADVERTISEMENT across two DATA frames with an empty
    // non-final frame between them.
    for data in [&[3u8][..], &[], &[0]] {
        peer.write_all(&[0, 0, data.len() as u8, 0, 0, 0, 0, 0, 1])
            .await
            .unwrap();
        peer.write_all(data).await.unwrap();
    }
    let ip = tunnel.connectip();
    assert!(
        timeout(Duration::from_secs(1), ip.routes())
            .await
            .unwrap()
            .unwrap()
            .is_empty()
    );
    ip.advertise_route(&[]).unwrap();
    yield_now().await;
    timeout(Duration::from_secs(1), tunnel.close())
        .await
        .expect("close blocked on peer window");
    // The driver can flush RST_STREAM before it is stopped.
    let mut tail = Vec::new();
    timeout(Duration::from_secs(1), peer.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert!(
        tail.is_empty() || tail.get(3) == Some(&3),
        "unexpected DATA after zero window: {tail:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn client_keepalive_times_out_silent_tunnel_after_one_ping() {
    let settings = settings(Some(60));
    let (mut client, mut peer, cancel) = client(&settings).await;
    let start = Instant::now();
    let connect =
        tokio::spawn(async move { client.connect(&settings, "example.org", 443, cancel).await });
    // As in TestHTTP2ClientKeepAlive, SETTINGS arrive two seconds late.
    elapse(2).await;
    assert!(!connect.is_finished());
    peer.write_all(&settings_frame(&[(8, 1)])).await.unwrap();
    assert_eq!(frame(&mut peer).await, ACK);
    assert_eq!(frame(&mut peer).await[3], 1); // CONNECT HEADERS
    // HPACK static :status 200, END_HEADERS but no END_STREAM.
    peer.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
        .await
        .unwrap();
    let tunnel = connect.await.unwrap().unwrap();
    assert_eq!(frame(&mut peer).await, PING);
    assert_eq!(start.elapsed(), Duration::from_secs(65));
    elapse(14).await;
    assert!(!tunnel.connectip().is_closed());
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(start.elapsed(), Duration::from_secs(80));
    timeout(Duration::from_secs(1), tunnel.connectip().closed())
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn client_keepalive_resets_on_any_frame_and_repeats() {
    let (client, mut peer, _) = client(&settings(Some(60))).await;
    let start = Instant::now();
    elapse(2).await;
    peer.write_all(&settings_frame(&[])).await.unwrap();
    assert_eq!(frame(&mut peer).await, ACK);
    for (at, reply) in [(65, PONG), (125, ACK), (185, PONG)] {
        assert_eq!(frame(&mut peer).await, PING);
        assert_eq!(start.elapsed(), Duration::from_secs(at));
        peer.write_all(reply).await.unwrap();
        yield_now().await;
    }
    elapse(16).await;
    assert!(!client.driver.as_ref().unwrap().is_finished());
}

#[tokio::test(start_paused = true)]
async fn first_settings_decide_extended_connect_and_wait_is_cancellable() {
    let settings = settings(None);
    for case in ["closed", "cancelled", "disabled"] {
        let (mut client, mut peer, cancel) = client(&settings).await;
        let token = cancel.clone();
        let connect = client.connect(&settings, "example.org", 443, token);
        tokio::pin!(connect);
        assert!(
            timeout(Duration::from_secs(90), &mut connect)
                .await
                .is_err()
        );
        match case {
            "closed" => drop(peer),
            "cancelled" => cancel.cancel(),
            _ => {
                let mut both = settings_frame(&[]);
                both.extend(settings_frame(&[(8, 1)]));
                peer.write_all(&both).await.unwrap();
            }
        }
        let result = timeout(Duration::from_millis(10), connect).await.unwrap();
        assert!(matches!(
            (case, result),
            ("closed", Err(TransportError::Io(_)))
                | ("cancelled", Err(TransportError::Cancelled))
                | (
                    "disabled",
                    Err(TransportError::InvalidConfig(
                        "HTTP/2 server did not enable extended CONNECT"
                    ))
                )
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn server_repeats_pings_and_expires_after_thirty_seconds() {
    let (task, mut peer, cancel) = server().await;
    let start = Instant::now();
    for at in [10, 20] {
        assert_eq!(frame(&mut peer).await, PING);
        assert_eq!(start.elapsed(), Duration::from_secs(at));
        // An incomplete frame must not keep an idle connection alive.
        if at == 10 {
            peer.write_all(&PONG[..12]).await.unwrap();
        }
    }
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    task.await.unwrap();
    assert!(!cancel.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn server_resets_idle_on_peer_frames_and_obeys_cancellation() {
    let (task, mut peer, cancel) = server().await;
    let start = Instant::now();
    elapse(8).await;
    peer.write_all(ACK).await.unwrap();
    yield_now().await;
    for at in [20, 30, 40] {
        assert_eq!(frame(&mut peer).await, PING);
        assert_eq!(start.elapsed(), Duration::from_secs(at));
        peer.write_all(PONG).await.unwrap();
        yield_now().await;
    }
    cancel.cancel();
    task.await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(40));
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}
