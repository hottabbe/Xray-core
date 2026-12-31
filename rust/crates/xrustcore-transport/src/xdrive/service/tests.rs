use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use futures_util::stream;
use http_body_util::StreamBody;
use hyper::body::Frame;
use tokio::time::sleep;
use xrustcore_proto::xray::transport::internet::splithttp::{RangeConfig, XmuxConfig};

use super::*;
use crate::xdrive::tests::cloud::{Reply, mock, mock_h3, reply};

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
