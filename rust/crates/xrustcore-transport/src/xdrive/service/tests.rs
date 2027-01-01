use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use futures_util::stream;
use http::Version;
use http_body_util::StreamBody;
use hyper::body::Frame;
use tokio::time::sleep;
use xrustcore_proto::xray::transport::internet::splithttp::{RangeConfig, XmuxConfig};

use super::*;
use crate::xdrive::tests::cloud::{Reply, assert_chrome_fetch, mock, mock_h3, reply};

fn storage_config() -> xrustcore_proto::xray::transport::internet::xdrive::Config {
    xrustcore_proto::xray::transport::internet::xdrive::Config {
        service: "google-drive".into(),
        remote_folder: "folder".into(),
        secrets: vec!["client".into(), "secret".into(), "refresh".into()],
        ..Default::default()
    }
}

fn redirects(seen: &mut Vec<Request<Bytes>>, req: Request<Bytes>) -> Reply {
    let (status, location) = match req.uri().path() {
        "/a/start" => (307, "replay"),
        "/a/replay" => (308, "../convert"),
        "/convert" => (302, "//media.test/cross"),
        "/cross" => (303, "http://www.googleapis.com/back"),
        "/back" => (301, "/done#ignored"),
        "/invalid" => (302, "/bad%escape"),
        "/loop" => (302, "./loop"),
        _ => (200, ""),
    };
    seen.push(req);
    let mut response = reply(status, "ok");
    if !location.is_empty() {
        response
            .headers_mut()
            .insert(LOCATION, HeaderValue::from_static(location));
    }
    response
}

async fn redirect_client(fingerprint: &str) -> (Client, Arc<SyncMutex<Vec<Request<Bytes>>>>) {
    let (mut memory, seen) = mock(storage_config(), false, redirects).await;
    if !fingerprint.is_empty() {
        let memory = Arc::make_mut(&mut memory);
        memory.security_type = SecurityType::Tls;
        memory.security_settings = Some(TypedMessage::pack(&Config {
            fingerprint: fingerprint.into(),
            ..Default::default()
        }));
    }
    let client = Client::new(
        memory,
        Default::default(),
        1,
        &Pool::parse(None).unwrap(),
        Role::Wal,
        &[],
    )
    .await
    .unwrap();
    (client, seen)
}

#[tokio::test]
async fn ordinary_redirects_replay_convert_and_strip_credentials() {
    let (client, seen) = redirect_client("").await;
    let req = Request::post("http://www.googleapis.com/a/start")
        .header("authorization", "Bearer test")
        .header("cookie", "session=test")
        .header("content-type", "application/octet-stream")
        .body(Bytes::from_static(b"payload"))
        .unwrap();
    let response = client.request(req, 2).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 6);
    for (i, request) in seen.iter().enumerate() {
        assert_chrome_fetch(request.headers());
        assert_eq!(
            request.uri().path(),
            [
                "/a/start",
                "/a/replay",
                "/convert",
                "/cross",
                "/back",
                "/done"
            ][i]
        );
        if i < 3 {
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.body(), "payload");
            assert_eq!(
                request.headers()["content-type"],
                "application/octet-stream"
            );
            assert_eq!(request.headers()["authorization"], "Bearer test");
            assert_eq!(request.headers()["cookie"], "session=test");
        } else {
            assert_eq!(request.method(), Method::GET);
            assert!(request.body().is_empty());
            for name in ["authorization", "cookie", "content-type"] {
                assert!(!request.headers().contains_key(name));
            }
        }
    }
    assert_eq!(seen[3].headers()["host"], "media.test");
    assert_eq!(seen[4].headers()["referer"], "http://media.test/cross");
}

#[tokio::test]
async fn ordinary_redirects_reject_loops_and_invalid_locations() {
    let (client, seen) = redirect_client("").await;
    for path in ["invalid", "loop"] {
        let req = Request::head(format!("http://www.googleapis.com/{path}"))
            .body(Bytes::new())
            .unwrap();
        let error = client.request(req, 0).await.unwrap_err();
        assert!(matches!(error, TransportError::Io(e) if e.kind() == io::ErrorKind::InvalidData));
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 11);
    assert!(seen.iter().all(|request| request.method() == Method::HEAD));
}

#[tokio::test]
async fn browser_fingerprint_and_explicit_headers_on_wire() {
    let (client, seen) = redirect_client("hellofirefox_auto").await;
    for agent in [None, Some(""), Some("custom/1.0"), Some("golang")] {
        let mut req = Request::get("http://www.googleapis.com/done").header("accept", "text/plain");
        if let Some(agent) = agent {
            req = req
                .header(USER_AGENT, agent)
                .header("sec-fetch-mode", "explicit");
        }
        client
            .request(req.body(Bytes::new()).unwrap(), 2)
            .await
            .unwrap();
    }
    let seen = seen.lock().unwrap();
    let default = seen[0].headers();
    assert_eq!(
        default[USER_AGENT],
        xrustcore_util::browser::firefox_user_agent()
    );
    assert_eq!(default["sec-fetch-mode"], "cors");
    assert!(!default.contains_key("sec-ch-ua"));
    assert!(!seen[1].headers().contains_key(USER_AGENT));
    assert_eq!(seen[2].headers()[USER_AGENT], "custom/1.0");
    assert_eq!(seen[3].headers()[USER_AGENT], "Go-http-client/1.1");
    for request in &seen[1..] {
        assert_eq!(request.headers()["sec-fetch-mode"], "explicit");
    }
    assert!(
        seen.iter()
            .all(|request| request.headers()["accept"] == "text/plain")
    );
}

#[tokio::test]
async fn firefox_h2_profile_is_used_for_storage_requests() {
    let (mut memory, requests) = mock(
        xrustcore_proto::xray::transport::internet::xdrive::Config {
            service: "google-drive".into(),
            remote_folder: "folder".into(),
            secrets: vec!["client".into(), "secret".into(), "refresh".into()],
            ..Default::default()
        },
        true,
        |requests: &mut Vec<_>, request| {
            requests.push(request);
            use std::io::Write as _;
            let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gzip.write_all(b"ok").unwrap();
            let mut response = reply(200, gzip.finish().unwrap());
            response.headers_mut().insert(
                http::header::CONTENT_ENCODING,
                HeaderValue::from_static("gzip"),
            );
            response
        },
    )
    .await;
    let memory_config = Arc::make_mut(&mut memory);
    let mut tls: Config = memory_config
        .security_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    tls.fingerprint = "firefox".into();
    memory_config.security_settings = Some(TypedMessage::pack(&tls));
    let client = Client::new(
        memory,
        Default::default(),
        1,
        &Pool::parse(None).unwrap(),
        Role::Wal,
        &[],
    )
    .await
    .unwrap();
    let request = Request::get("https://www.googleapis.com/item")
        .body(Bytes::new())
        .unwrap();
    let response = client.request(request, 2).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), "ok");
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].version(), Version::HTTP_2);
    assert_eq!(requests[0].headers()["te"], "trailers");
    assert_eq!(requests[0].headers()["accept-encoding"], "gzip");
}

fn gzip_reply(_: &mut (), request: Request<Bytes>) -> Reply {
    use std::io::Write as _;

    let expected = if request.uri().path() == "/explicit" {
        assert_eq!(request.method(), Method::PUT);
        assert_eq!(request.headers()[CONTENT_LENGTH], "0");
        "identity"
    } else {
        "gzip"
    };
    assert_eq!(request.headers()["accept-encoding"], expected);
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(b"storage response").unwrap();
    let mut response = reply(200, gzip.finish().unwrap());
    response
        .headers_mut()
        .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    response
}

#[tokio::test]
async fn h1_and_h3_decode_only_automatically_negotiated_gzip() {
    let cfg = storage_config();
    let (h1, _) = mock(cfg.clone(), false, gzip_reply).await;
    let (h3, _, _endpoint) = mock_h3(cfg, gzip_reply).await;
    for (memory, scheme) in [(h1, "http"), (h3, "https")] {
        let client = Client::new(
            memory,
            Default::default(),
            1,
            &Pool::parse(None).unwrap(),
            Role::Wal,
            &[],
        )
        .await
        .unwrap();
        let get = |path| Request::get(format!("{scheme}://www.googleapis.com/{path}"));
        let explicit = Request::put(format!("{scheme}://www.googleapis.com/explicit"))
            .header("accept-encoding", "identity")
            .body(Bytes::new())
            .unwrap();
        let raw = client.request(explicit, 128).await.unwrap();
        assert_eq!(raw.headers()[CONTENT_ENCODING], "gzip");
        assert!(raw.body().starts_with(b"\x1f\x8b"));
        let auto = get("auto").body(Bytes::new()).unwrap();
        let decoded = client.request(auto.clone(), 16).await.unwrap();
        assert!(!decoded.headers().contains_key(CONTENT_ENCODING));
        assert_eq!(decoded.body(), "storage response");
        assert!(client.request(auto, 15).await.is_err());
    }
}

const CHUNK: usize = 16 << 10;
const COUNT: usize = 2048;
const DATA: &[u8] = &[0xab; CHUNK];

#[derive(Default)]
struct Produced {
    chunks: AtomicUsize,
    dropped: AtomicUsize,
}

struct Source {
    produced: Arc<Produced>,
    discard: bool,
}

impl Drop for Source {
    fn drop(&mut self) {
        if self.discard {
            self.produced.dropped.fetch_add(1, Relaxed);
        }
    }
}

fn generated(counter: &mut Arc<Produced>, req: Request<Bytes>) -> Reply {
    match req.uri().path() {
        "/small" => return reply(200, "ok"),
        "/missing" => return reply(404, ""),
        _ => (),
    }
    let source = Source {
        produced: counter.clone(),
        discard: req.uri().path() == "/discard",
    };
    let body = stream::unfold((source, 0), async |(source, n)| {
        if n == COUNT {
            return None;
        }
        source.produced.chunks.fetch_add(1, Relaxed);
        Some((Ok(Frame::data(Bytes::from_static(DATA))), (source, n + 1)))
    });
    Response::builder()
        .header(http::header::CONTENT_LENGTH, CHUNK * COUNT)
        .body(StreamBody::new(body).boxed_unsync())
        .unwrap()
}

#[tokio::test]
async fn h2_reuses_an_active_connection_after_the_idle_interval() {
    let (memory, _) = mock(storage_config(), true, generated).await;
    let pool = Pool::parse(None).unwrap();
    let client = Client::new(memory, Default::default(), 2, &pool, Role::Wal, &[])
        .await
        .unwrap();
    let request = |path| {
        Request::get(format!("https://www.googleapis.com/{path}"))
            .body(Bytes::new())
            .unwrap()
    };
    let first = client
        .download(request("large"), COUNT * CHUNK, None)
        .await
        .unwrap();
    let origin = &first.body().active.as_ref().unwrap().origin;
    let old = Instant::now() - Duration::from_secs(301);
    origin.multiplexed.lock().await.as_mut().unwrap().last_used = old;
    let second = client.request(request("small"), 2).await.unwrap();
    assert_eq!(second.body(), "ok");
    assert_eq!(
        origin.multiplexed.lock().await.as_ref().unwrap().last_used,
        old
    );
}

#[tokio::test]
async fn h2_retries_refused_streams_but_not_protocol_errors() {
    for (reason, retry) in [
        (::h2::Reason::REFUSED_STREAM, true),
        (::h2::Reason::PROTOCOL_ERROR, false),
    ] {
        let (client, server) = tokio::io::duplex(16 << 10);
        let server = tokio::spawn(async move {
            let mut connection = ::h2::server::handshake(server).await.unwrap();
            let (_, mut response) = connection.accept().await.unwrap().unwrap();
            response.send_reset(reason);
            let _ = connection.accept().await;
        });
        let sender = h2::Config::new(h2::Browser::Chromium)
            .handshake(client)
            .await
            .unwrap();
        let request = Request::get("https://www.googleapis.com/item")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let error = timeout(Duration::from_secs(2), sender.exchange(request))
            .await
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(error.reason(), Some(reason));
        assert_eq!(transient(&error.into()), retry);
        server.abort();
    }
}

async fn bounded_downloads(version: Version) {
    timeout(Duration::from_secs(20), async {
        let config = xrustcore_proto::xray::transport::internet::xdrive::Config {
            service: "google-drive".into(),
            remote_folder: "folder".into(),
            secrets: vec!["client".into(), "secret".into(), "refresh".into()],
            ..Default::default()
        };
        let (memory, counts, endpoint) = if version == Version::HTTP_3 {
            let (memory, counts, endpoint) = mock_h3(config, generated).await;
            (memory, counts, Some(endpoint))
        } else {
            let (memory, counts) = mock(config, version == Version::HTTP_2, generated).await;
            (memory, counts, None)
        };
        let counts = counts.lock().unwrap().clone();
        let pool = Pool::parse(Some(XmuxConfig {
            max_connections: Some(RangeConfig { from: 1, to: 1 }),
            h_max_request_times: Some(RangeConfig { from: 2, to: 2 }),
            ..Default::default()
        }))
        .unwrap();
        let scheme = if version == Version::HTTP_11 {
            "http"
        } else {
            "https"
        };
        let request = |path| {
            Request::get(format!("{scheme}://www.googleapis.com/{path}"))
                .body(Bytes::new())
                .unwrap()
        };
        let client = Client::new(memory, Default::default(), 2, &pool, Role::Wal, &[])
            .await
            .unwrap();
        let first = client
            .download(request("discard"), COUNT * CHUNK, None)
            .await
            .unwrap();
        let second = client
            .download(request("large"), COUNT * CHUNK, None)
            .await
            .unwrap();
        assert_eq!(first.version(), version);
        assert_eq!(second.version(), version);
        let a = first.body().active.as_ref().unwrap();
        let b = second.body().active.as_ref().unwrap();
        assert!(std::ptr::eq(a.lease.sockets(), b.lease.sockets()));
        assert_eq!(Arc::strong_count(&b.origin), 3);

        sleep(Duration::from_millis(100)).await;
        assert!(
            counts.chunks.load(Relaxed) < COUNT,
            "server sent a full 32 MiB body without a reader"
        );
        assert!(
            timeout(
                Duration::from_millis(50),
                client.request(request("small"), 10)
            )
            .await
            .is_err()
        );
        drop(first);
        let small = client.download(request("small"), 2, None).await.unwrap();
        assert!(!std::ptr::eq(
            small.body().active.as_ref().unwrap().lease.sockets(),
            b.lease.sockets()
        ));
        assert_eq!(small.into_body().collect().await.unwrap(), "ok");
        let cancelled = async {
            while counts.dropped.load(Relaxed) == 0 {
                sleep(Duration::from_millis(10)).await;
            }
        };
        let continue_reading = async {
            let mut body = second.into_body();
            let mut len = 0;
            while let Some(data) = body.chunk(None).await.unwrap() {
                assert!(data.iter().all(|&b| b == DATA[0]));
                len += data.len();
            }
            assert_eq!(len, COUNT * CHUNK);
        };
        // Let the sibling stream continue consuming connection-level flow
        // credit while the stopped writer wakes and observes cancellation.
        tokio::join!(timeout(Duration::from_secs(6), cancelled), continue_reading)
            .0
            .expect("server never observed cancelled download");
        assert!(client.request(request("small"), 1).await.is_err());
        if version == Version::HTTP_11 {
            let missing = client.download(request("missing"), 0, None).await.unwrap();
            assert_eq!(missing.status(), StatusCode::NOT_FOUND);
            assert!(
                missing.body().active.is_none(),
                "empty H1 response held its lease"
            );
        }
        drop(client);
        if let Some(endpoint) = endpoint {
            endpoint.close(0u32.into(), b"done");
            endpoint.wait_idle().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h1_pull_backpressure_and_cancel() {
    bounded_downloads(Version::HTTP_11).await;
}

#[tokio::test]
async fn h2_pull_backpressure_and_cancel() {
    bounded_downloads(Version::HTTP_2).await;
}

#[tokio::test]
async fn h3_pull_backpressure_and_cancel() {
    bounded_downloads(Version::HTTP_3).await;
}
