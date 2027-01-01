use std::{
    collections::{BTreeMap, VecDeque},
    sync::Mutex,
};

use futures_util::StreamExt;
use http::{
    Version,
    header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, ETAG, RANGE},
};
use http_body_util::{BodyExt, StreamBody};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::{
    TransportRegistry,
    xdrive::{
        slots::{Body, Credit, Frame},
        tests::{
            LIMIT, bind,
            cloud::{Reply, mock, mock_h3, mock_with_delay, param, reply},
            dial, echo, memory,
        },
    },
};

#[derive(Default)]
pub(super) struct Drive {
    files: BTreeMap<String, (Value, Bytes)>,
    tokens: usize,
    calls: usize,
    generated: usize,
    uploads: usize,
    pub(super) patches: usize,
    refresh_faults: VecDeque<Reply>,
    faults: VecDeque<Reply>,
    pub(super) media_override: Option<Reply>,
    lists: Vec<String>,
    ttl: Option<u64>,
    partial: bool,
    lost_create: bool,
    duplicate_create_status: Option<u16>,
    pub(super) lost_patch: bool,
    ranges: usize,
    media_ranges: Vec<Option<String>>,
    deletes: Vec<String>,
    pages: usize,
    app: bool,
    upload_order: Vec<i64>,
}

pub(super) fn config() -> Config {
    Config {
        service: "google-drive".into(),
        remote_folder: "folder".into(),
        secrets: vec!["client +".into(), "secret&/".into(), "refresh=?".into()],
        concurrency: 2,
        segment_bytes: 300 << 10,
        poll_interval_ms: 5,
        max_poll_interval_ms: 30,
        ..Default::default()
    }
}

fn json_reply(value: Value) -> Reply {
    let mut r = reply(200, value.to_string());
    r.headers_mut()
        .insert(DATE, "Wed, 01 Jan 2025 00:00:00 GMT".parse().unwrap());
    r
}

fn interrupted_reply(status: u16, prefix: Bytes, length: usize) -> Reply {
    use futures_util::{StreamExt, stream};
    use hyper::body::Frame;
    use std::io;

    let data = stream::once(async { Ok(Frame::data(prefix)) });
    let reset = stream::once(async {
        sleep(Duration::from_millis(100)).await;
        Err(io::Error::from(io::ErrorKind::ConnectionReset))
    });
    http::Response::builder()
        .status(status)
        .header(CONTENT_LENGTH, length)
        .body(StreamBody::new(data.chain(reset)).boxed_unsync())
        .unwrap()
}

fn parts(r: &Request<Bytes>) -> (Value, Option<Bytes>) {
    let content_type = r.headers()[CONTENT_TYPE].to_str().unwrap();
    if content_type == "application/json" {
        return (serde_json::from_slice(r.body()).unwrap(), None);
    }
    let boundary = content_type
        .strip_prefix("multipart/related; boundary=")
        .unwrap();
    let start = format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n");
    let middle = format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n");
    let end = format!("\r\n--{boundary}--\r\n");
    let data = r
        .body()
        .strip_prefix(start.as_bytes())
        .unwrap()
        .strip_suffix(end.as_bytes())
        .unwrap();
    let i = data
        .windows(middle.len())
        .position(|v| v == middle.as_bytes())
        .unwrap();
    (
        serde_json::from_slice(&data[..i]).unwrap(),
        Some(Bytes::copy_from_slice(&data[i + middle.len()..])),
    )
}

pub(super) fn handle(s: &mut Drive, r: Request<Bytes>) -> Reply {
    crate::xdrive::tests::cloud::assert_chrome_fetch(r.headers());
    assert!(matches!(r.version(), Version::HTTP_2 | Version::HTTP_3));
    let path = r.uri().path();
    if r.uri().host() == Some("media.test") {
        assert_eq!(r.method(), Method::GET);
        assert_eq!(path, "/blob");
        assert!(!r.headers().contains_key(AUTHORIZATION));
        return reply(200, "redirected");
    }
    if path == "/token" {
        assert_eq!(r.uri().host(), Some("oauth2.googleapis.com"));
        assert_eq!(r.method(), Method::POST);
        assert!(!r.headers().contains_key(AUTHORIZATION));
        assert_eq!(
            r.headers()[CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );
        assert_eq!(
            r.body(),
            "client_id=client+%2B&client_secret=secret%26%2F&grant_type=refresh_token&refresh_token=refresh%3D%3F"
        );
        s.tokens += 1;
        if let Some(res) = s.refresh_faults.pop_front() {
            return res;
        }
        return json_reply(
            json!({"access_token":format!("fresh-{}", s.tokens), "expires_in":s.ttl.unwrap_or(3600)}),
        );
    }
    assert_eq!(r.uri().host(), Some("www.googleapis.com"));
    assert!(
        r.headers()[AUTHORIZATION]
            .to_str()
            .unwrap()
            .starts_with("Bearer fresh-")
    );
    s.calls += 1;
    if param(&r, "alt").as_deref() == Some("media") {
        s.media_ranges.push(
            r.headers()
                .get(RANGE)
                .map(|v| v.to_str().unwrap().to_owned()),
        );
        if let Some(response) = s.media_override.take() {
            return response;
        }
    }
    if let Some(res) = s.faults.pop_front() {
        return res;
    }
    let space = if s.app { APP_DATA } else { "drive" };
    if path == "/drive/v3/files/generateIds" {
        assert_eq!(param(&r, "space").unwrap(), space);
        assert_eq!(param(&r, "fields").unwrap(), "ids");
        let count = param(&r, "count").unwrap().parse::<usize>().unwrap();
        let ids = (0..count)
            .map(|_| {
                s.generated += 1;
                format!("generated-id-{:020}", s.generated)
            })
            .collect::<Vec<_>>();
        return json_reply(json!({"ids":ids}));
    }
    assert_eq!(param(&r, "supportsAllDrives").unwrap(), "true");
    if r.method() == Method::GET && path == "/drive/v3/files" {
        let filter = param(&r, "q").unwrap();
        assert!(filter.contains("in parents and trashed = false"));
        assert!(filter.contains("mimeType != 'application/vnd.google-apps.folder'"));
        assert_eq!(param(&r, "pageSize").unwrap(), "1000");
        assert_eq!(param(&r, "spaces").unwrap(), space);
        assert_eq!(param(&r, "includeItemsFromAllDrives").unwrap(), "true");
        assert!(
            param(&r, "fields")
                .unwrap()
                .starts_with("nextPageToken,incompleteSearch,files(id,name,mimeType,")
        );
        let value = |op| {
            filter
                .split_once(op)
                .and_then(|(_, tail)| tail.split('\'').next())
        };
        let prefix = value("name contains '");
        let exact = value("name = '");
        assert!(prefix.is_some() || exact.is_some());
        let mut files: Vec<_> = s
            .files
            .values()
            .filter(|(md, _)| {
                let name = md["name"].as_str().unwrap();
                Some(name) == exact || prefix.is_some_and(|p| name.starts_with(p))
            })
            .map(|(md, _)| md.clone())
            .collect();
        s.lists.push(filter);
        if let Some(token) = param(&r, "pageToken") {
            s.pages += 1;
            assert_eq!(token, "+/ &=?");
            assert!(
                r.uri()
                    .query()
                    .unwrap()
                    .contains("&pageToken=%2B%2F+%26%3D%3F")
            );
            files = files.into_iter().skip(1).collect();
        } else if files.len() > 1 {
            return json_reply(json!({"files":[files[0]], "nextPageToken":"+/ &=?"}));
        }
        return json_reply(json!({"files":files}));
    }
    let id = path
        .strip_prefix("/upload")
        .unwrap_or(path)
        .strip_prefix("/drive/v3/files")
        .unwrap()
        .trim_start_matches('/');
    match *r.method() {
        Method::GET => {
            if id == "root" {
                return json_reply(json!({"id":"canonical"}));
            }
            let Some((md, bytes)) = s.files.get(id) else {
                return reply(404, "");
            };
            if param(&r, "alt").as_deref() == Some("media") {
                if let Some(range) = r.headers().get(RANGE) {
                    s.ranges += 1;
                    let start = slots::BLOCK + 8;
                    assert_eq!(
                        range.to_str().unwrap(),
                        format!("bytes={start}-{}", bytes.len() - 1)
                    );
                    assert_eq!(r.headers()[ACCEPT_ENCODING], "identity");
                    let mut r = reply(206, bytes.slice(start..));
                    r.headers_mut().insert(
                        CONTENT_RANGE,
                        format!("bytes {start}-{}/{}", bytes.len() - 1, bytes.len())
                            .parse()
                            .unwrap(),
                    );
                    return r;
                }
                if s.partial && bytes.len() > slots::BLOCK + 42 {
                    s.partial = false;
                    return interrupted_reply(200, bytes.slice(..slots::BLOCK + 42), bytes.len());
                }
                return reply(200, bytes.clone());
            }
            assert!(param(&r, "fields").unwrap().contains("parents"));
            json_reply(md.clone())
        }
        Method::POST | Method::PATCH => {
            assert_eq!(param(&r, "fields").unwrap(), "id");
            let (mut md, media) = parts(&r);
            if media.is_some() {
                assert!(path.starts_with("/upload/"));
                assert_eq!(param(&r, "uploadType").unwrap(), "multipart");
                s.uploads += 1;
                if let Some(frame) = md["description"].as_str().and_then(Frame::decode) {
                    s.upload_order.push(frame.seq);
                }
            }
            if r.method() == Method::POST {
                assert!(id.is_empty());
                let id = md["id"].as_str().unwrap().to_string();
                if s.files.contains_key(&id) {
                    return reply(s.duplicate_create_status.unwrap_or(409), "");
                }
                assert_eq!(md["mimeType"], "application/octet-stream");
                if md["parents"] == json!([APP_DATA]) || md["parents"] == json!(["root"]) {
                    md["parents"] = json!(["canonical"]);
                }
                md["createdTime"] = json!("2025-01-01T00:00:00Z");
                s.files.insert(id.clone(), (md, media.unwrap_or_default()));
                if std::mem::take(&mut s.lost_create) {
                    return reply(503, "");
                }
                json_reply(json!({"id":id}))
            } else {
                assert!(md.get("name").is_none());
                let (stored, bytes) = s.files.get_mut(id).unwrap();
                s.patches += 1;
                if s.lost_patch {
                    // The first confirmation GET still sees the previous lap.
                    s.faults.push_back(json_reply(stored.clone()));
                }
                stored["description"] = md["description"].take();
                if let Some(data) = media {
                    *bytes = data;
                }
                if s.lost_patch {
                    s.lost_patch = false;
                    return reply(503, "");
                }
                json_reply(json!({"id":id}))
            }
        }
        Method::DELETE => {
            s.deletes.push(id.to_owned());
            if s.files.remove(id).is_some() {
                reply(204, "")
            } else {
                reply(404, "")
            }
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn delayed_head_does_not_serialize_drive_uploads_or_reorder_delivery() {
    timeout(LIMIT, async {
        let mut cfg = config();
        cfg.concurrency = 32;
        cfg.segment_bytes = 256 << 10;
        let (c, state) = mock_with_delay(cfg, true, handle, |req| {
            if req.uri().path().starts_with("/upload/")
                && parts(req).0["description"]
                    .as_str()
                    .and_then(Frame::decode)
                    .is_some_and(|f| f.seq == 0)
            {
                Duration::from_millis(300)
            } else {
                Duration::ZERO
            }
        })
        .await;
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(&c)).await.unwrap();
        let client = registry.dial(dial(&c)).await.unwrap();
        let server = listener.accept().await.unwrap();
        echo(client, server, (3 << 20) + 71).await;
        {
            let order = &state.lock().unwrap().upload_order;
            assert!(
                order.iter().position(|&seq| seq == 1).unwrap()
                    < order.iter().position(|&seq| seq == 0).unwrap(),
                "{order:?}"
            );
        }
        listener.close().await;
    })
    .await
    .unwrap();
}

async fn setup(cfg: Config) -> (Arc<DriveStorage>, Arc<Mutex<Drive>>) {
    setup_with_delay(cfg, |_| Duration::ZERO).await
}

pub(super) async fn setup_with_delay(
    cfg: Config,
    delay: fn(&Request<Bytes>) -> Duration,
) -> (Arc<DriveStorage>, Arc<Mutex<Drive>>) {
    let (memory, state) = mock_with_delay(cfg.clone(), true, handle, delay).await;
    let store = Settings::parse(cfg)
        .unwrap()
        .open(memory, Default::default())
        .await
        .unwrap();
    (Arc::new(store), state)
}

#[test]
fn validate_google_services_and_nonempty_secrets() {
    for service in ["Google Drive", "google-drive"] {
        let mut c = config();
        c.service = service.into();
        memory(c.clone()).validate_xdrive_settings().unwrap();
        c.secrets[1].clear();
        assert!(memory(c.clone()).validate_xdrive_settings().is_err());
        c.secrets.push("extra".into());
        assert!(memory(c).validate_xdrive_settings().is_err());
    }
    let mut c = config();
    c.remote_folder.clear();
    assert!(memory(c).validate_xdrive_settings().is_err());
}

#[tokio::test]
async fn oauth_singleflight_expiry_401_and_query_escaping() {
    timeout(LIMIT, async {
        let mut cfg = config();
        cfg.remote_folder = "a'\\ +".into();
        let (store, state) = setup(cfg).await;
        state.lock().unwrap().ttl = Some(1);
        let (a, b) = tokio::join!(store.stream_ids(), store.announcements());
        assert!(a.unwrap().is_empty() && b.unwrap().is_empty());
        assert_eq!(state.lock().unwrap().tokens, 1);
        assert!(
            state
                .lock()
                .unwrap()
                .lists
                .iter()
                .all(|q| q.starts_with("'a\\'\\\\ +' in parents"))
        );
        sleep(Duration::from_millis(850)).await;
        store.stream_ids().await.unwrap();
        assert_eq!(state.lock().unwrap().tokens, 2);
        state.lock().unwrap().faults.push_back(reply(401, ""));
        store.stream_ids().await.unwrap();
        assert_eq!(state.lock().unwrap().tokens, 3);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn drive_transient_quota_read_retry_and_permanent_refusal() {
    timeout(LIMIT, async {
        let (store, state) = setup(config()).await;
        state.lock().unwrap().faults.extend([
            reply(500, ""),
            reply(
                403,
                r#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#,
            ),
        ]);
        store.stream_ids().await.unwrap();
        assert_eq!(state.lock().unwrap().calls, 3);
        state
            .lock()
            .unwrap()
            .faults
            .push_back(reply(403, r#"{"error":{"message":"denied"}}"#));
        assert!(matches!(
            store.stream_ids().await,
            Err(TransportError::HttpStatus(403))
        ));
        assert_eq!(state.lock().unwrap().calls, 4);
        let (store, state) = setup(config()).await;
        state
            .lock()
            .unwrap()
            .refresh_faults
            .extend([reply(503, ""), reply(400, r#"{"error":"invalid_grant"}"#)]);
        for _ in 0..2 {
            assert!(matches!(
                store.stream_ids().await,
                Err(TransportError::HttpStatus(400))
            ));
        }
        let state = state.lock().unwrap();
        assert_eq!((state.tokens, state.calls), (2, 0));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn drive_retry_after_uses_server_clock_and_redirect_strips_bearer() {
    timeout(LIMIT, async {
        let (store, state) = setup(config()).await;
        let mut limited = reply(429, "");
        limited
            .headers_mut()
            .insert(DATE, "Wed, 01 Jan 2025 00:00:00 GMT".parse().unwrap());
        limited.headers_mut().insert(
            "retry-after",
            "Wed, 01 Jan 2025 00:00:02 GMT".parse().unwrap(),
        );
        let redirect = || {
            let mut r = reply(307, "");
            r.headers_mut()
                .insert("location", "https://media.test/blob".parse().unwrap());
            r
        };
        state
            .lock()
            .unwrap()
            .faults
            .extend([limited, redirect(), redirect()]);
        let start = Instant::now();
        assert_eq!(store.media("file", 100).await.unwrap(), "redirected");
        assert!(start.elapsed() >= Duration::from_secs(2));
        let mutation = Request::post(FILES)
            .body(Bytes::from_static(b"private"))
            .unwrap();
        assert!(matches!(
            store.api.request(mutation, 100).await,
            Err(TransportError::HttpStatus(307))
        ));
        assert_eq!(state.lock().unwrap().calls, 3);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn drive_redirects_resolve_relative_locations_and_stop_at_provider_boundaries() {
    let (store, state) = setup(config()).await;
    let redirect = |location: &str| {
        let mut response = reply(307, "");
        response
            .headers_mut()
            .insert("location", location.parse().unwrap());
        response
    };
    state.lock().unwrap().faults.extend([
        redirect("./other?alt=media"),
        redirect("//media.test/blob#ignored"),
    ]);
    assert_eq!(store.media("file", 100).await.unwrap(), "redirected");
    // The local Drive handler requires the bearer on both same-authority requests.
    assert_eq!(state.lock().unwrap().calls, 2);

    for location in ["", "http://media.test/blob"] {
        state.lock().unwrap().faults.push_back(redirect(location));
        assert!(matches!(
            store.media("file", 100).await,
            Err(TransportError::HttpStatus(307))
        ));
    }
    state
        .lock()
        .unwrap()
        .faults
        .extend((0..10).map(|_| redirect("./file")));
    assert!(matches!(
        store.media("file", 100).await,
        Err(TransportError::HttpStatus(307))
    ));
    assert_eq!(state.lock().unwrap().calls, 14);
}

#[tokio::test]
async fn long_quota_cooldown_does_not_hold_callers_or_send_more_requests() {
    let (store, state) = setup(config()).await;
    let stalled = StreamBody::new(futures_util::stream::pending()).boxed_unsync();
    let mut limited = http::Response::builder().status(503).body(stalled).unwrap();
    limited
        .headers_mut()
        .insert("retry-after", "99999999999999999999999".parse().unwrap());
    state.lock().unwrap().faults.push_back(limited);
    timeout(Duration::from_secs(3), async {
        assert!(matches!(
            store.stream_ids().await,
            Err(TransportError::HttpStatus(503))
        ));
        let (a, b) = tokio::join!(store.announcements(), store.media("some-id", 512));
        assert!(matches!(a, Err(TransportError::HttpStatus(503))));
        assert!(matches!(b, Err(TransportError::HttpStatus(503))));
        assert_eq!(state.lock().unwrap().calls, 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn drive_classifies_quota_without_waiting_for_the_rest_of_a_403_body() {
    let (store, state) = setup(config()).await;
    let mut detail = br#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#.to_vec();
    detail.resize(8192, b' ');
    let chunks = futures_util::stream::iter([Ok(hyper::body::Frame::data(Bytes::from(detail)))])
        .chain(futures_util::stream::pending());
    let limited = http::Response::builder()
        .status(403)
        .header("retry-after", "120")
        .body(StreamBody::new(chunks).boxed_unsync())
        .unwrap();
    state.lock().unwrap().faults.push_back(limited);
    let result = timeout(Duration::from_secs(3), store.stream_ids())
        .await
        .unwrap();
    assert!(matches!(result, Err(TransportError::HttpStatus(403))));
    assert!(store.api.cooling());
    assert_eq!(state.lock().unwrap().calls, 1);
}

#[tokio::test]
async fn malformed_tokens_lists_ids_and_pagination() {
    let (store, state) = setup(config()).await;
    for body in [
        "{",
        r#"{"access_token":"","expires_in":5}"#,
        r#"{"access_token":"a\nb","expires_in":1}"#,
        r#"{"access_token":"test","expires_in":18446744073709551615}"#,
    ] {
        state
            .lock()
            .unwrap()
            .refresh_faults
            .push_back(reply(200, body));
        assert!(store.stream_ids().await.is_err());
    }
    for body in [
        "[",
        "{}",
        r#"{"files":[],"incompleteSearch":true}"#,
        r#"{"files":3}"#,
    ] {
        state.lock().unwrap().faults.push_back(reply(200, body));
        assert!(store.stream_ids().await.is_err());
    }
    for _ in 0..2 {
        state
            .lock()
            .unwrap()
            .faults
            .push_back(json_reply(json!({"files":[], "nextPageToken":"same"})));
    }
    assert!(store.stream_ids().await.is_err());
    let oversized = vec![json!({}); 1001];
    state
        .lock()
        .unwrap()
        .faults
        .push_back(json_reply(json!({"files":oversized})));
    assert!(store.stream_ids().await.is_err());
    for ids in [
        vec!["a"],
        vec!["a", "b", "c", "d", "e", "f", "a"],
        vec!["a", "b", "c", "d", "e", "f", "../g"],
    ] {
        state
            .lock()
            .unwrap()
            .faults
            .push_back(json_reply(json!({"ids":ids})));
        assert!(store.announce("s", "sessions/1-s", 2).await.is_err());
    }
    assert!(state.lock().unwrap().files.is_empty());
}

#[tokio::test]
async fn paced_gc_does_not_block_drive_admission() {
    timeout(LIMIT, async {
        let mut cfg = config();
        cfg.session_ttl_seconds = 1;
        let (c, state) = mock(cfg, true, handle).await;
        for i in 0..32 {
            let id = format!("old{i}");
            let file = json!({"id":id, "name":format!("streams~old~c2s~s{i}"),
                "parents":["folder"], "mimeType":"application/octet-stream"});
            state.lock().unwrap().files.insert(id, (file, Bytes::new()));
        }
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(&c)).await.unwrap();
        while state.lock().unwrap().deletes.is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
        let client = registry.dial(dial(&c)).await.unwrap();
        let server = listener.accept().await.unwrap();
        echo(client, server, 17).await;
        listener.close().await;
        let s = state.lock().unwrap();
        assert!(s.deletes.len() < 32);
        assert!(s.deletes.iter().all(|id| id.starts_with("old")));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn scoped_announcements_duplicate_suppression_admission_fence_and_cleanup() {
    let mut cfg = config();
    cfg.remote_folder = APP_DATA.into();
    let (memory, state) = mock(cfg.clone(), true, handle).await;
    state.lock().unwrap().app = true;
    let store = Arc::new(
        Settings::parse(cfg.clone())
            .unwrap()
            .open(memory.clone(), Default::default())
            .await
            .unwrap(),
    );
    let other = Arc::new(
        Settings::parse(cfg)
            .unwrap()
            .open(memory, Default::default())
            .await
            .unwrap(),
    );
    let _a = store.announce("abc", "sessions/1-abc", 256).await.unwrap();
    let _b = store.announce("abcd", "sessions/2-abcd", 2).await.unwrap();
    let entries = store.announcements().await.unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries[0].1.file.description.is_empty());
    assert!(!entries[1].1.file.description.is_empty());
    for (name, entry) in &entries {
        let id = name.split_once('-').unwrap().1;
        assert!(store.admit(id, entry).await.unwrap().is_some());
        assert!(matches!(
            other.admit(id, entry).await,
            Err(TransportError::HttpStatus(409))
        ));
    }
    assert_eq!(store.stream_ids().await.unwrap(), ["abc", "abcd"]);
    assert!(state.lock().unwrap().pages >= 2);
    store.delete_stream("abc").await.unwrap();
    assert_eq!(store.stream_ids().await.unwrap(), ["abcd"]);
    let _c = store.announce("abcd", "sessions/2-abcd", 2).await.unwrap();
    assert_eq!(store.announcements().await.unwrap().len(), 1);
    let (name, entry) = &entries[0];
    store.delete_announcement(name, "replaced").await.unwrap();
    assert_eq!(store.announcements().await.unwrap().len(), 1);
    store.delete_announcement(name, entry.id()).await.unwrap();
    store.delete_announcement(name, entry.id()).await.unwrap();
    assert!(store.announcements().await.unwrap().is_empty());
}

#[tokio::test]
async fn malformed_date_disqualifies_only_its_announcement_name() {
    let (store, state) = setup(config()).await;
    for (id, name, created) in [
        ("bad", "1-broken", "invalid"),
        ("dup", "1-broken", "2025-01-01T00:00:00Z"),
        ("ok", "2-good", "2025-01-01T00:00:00Z"),
    ] {
        let md = json!({"id":id, "name":format!("sessions~{name}"), "createdTime":created,
            "parents":["folder"], "mimeType":"application/octet-stream"});
        state
            .lock()
            .unwrap()
            .files
            .insert(id.into(), (md, Bytes::new()));
    }
    let entries = store.announcements().await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].1.id(), "ok");
    store.delete_announcement("1-broken", "dup").await.unwrap();
    assert!(state.lock().unwrap().deletes.is_empty());
}

#[tokio::test]
async fn wrong_parent_name_or_type_never_authorizes_read_or_patch() {
    let (store, state) = setup(config()).await;
    let binding = Binding {
        id: "slot",
        name: "streams~a~c2s~s0".into(),
        parent: Some("folder"),
    };
    for (name, parent, mime) in [
        ("other", "folder", "application/octet-stream"),
        ("streams~a~c2s~s0", "outside", "application/octet-stream"),
        (
            "streams~a~c2s~s0",
            "folder",
            "application/vnd.google-apps.shortcut",
        ),
    ] {
        let meta = json!({"id":"slot", "name":name, "parents":[parent], "mimeType":mime,"description":"x"});
        state
            .lock()
            .unwrap()
            .files
            .insert("slot".into(), (meta, Bytes::new()));
        assert!(store.read_slot(&binding, false).await.is_err());
        assert!(
            store
                .write(&binding, true, json!({"description":"x"}), None)
                .await
                .is_err()
        );
    }
    assert_eq!(state.lock().unwrap().patches, 0);
}

#[tokio::test]
async fn range_resume_tags_and_ambiguous_patch_readback() {
    let (store, state) = setup(config()).await;
    let data = vec![b'X'; slots::BLOCK + 8723];
    let frame = Frame {
        seq: 3,
        body: Body::Stream(data.len()),
        ack: Credit::default(),
        request_watermark: true,
    };
    let binding = Binding {
        id: "file",
        name: "streams~demo~s2c~s1".into(),
        parent: Some("folder"),
    };
    store
        .write(&binding, true, json!({"description":"initial"}), None)
        .await
        .unwrap();
    state.lock().unwrap().lost_patch = true;
    store
        .write(
            &binding,
            false,
            json!({"description":frame.encode().unwrap()}),
            Some((&data, Some(3))),
        )
        .await
        .unwrap();
    state.lock().unwrap().partial = true;
    assert_eq!(
        store
            .frame_media("file", &frame, data.len(), None)
            .await
            .unwrap(),
        data
    );
    assert_eq!(state.lock().unwrap().ranges, 1);
    assert_eq!(state.lock().unwrap().patches, 1);
    let stale = Frame { seq: 4, ..frame };
    assert!(
        store
            .frame_media("file", &stale, data.len(), None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn drive_replays_a_failed_create_with_the_same_id_then_verifies_media() {
    let (store, state) = setup(config()).await;
    {
        let mut state = state.lock().unwrap();
        state.lost_create = true;
        // A permission change may refuse the replay while the first write
        // still exists and is readable.
        state.duplicate_create_status = Some(403);
    }
    let binding = Binding {
        id: "generated-file",
        name: "sessions~test".into(),
        parent: Some("folder"),
    };
    let data = b"announcement body";
    store
        .write(&binding, true, json!({}), Some((data, None)))
        .await
        .unwrap();
    let state = state.lock().unwrap();
    assert_eq!(state.uploads, 2);
    assert_eq!(state.files.len(), 1);
    assert_eq!(state.files[binding.id].1, &data[..]);
    assert_eq!(state.media_ranges, [None]);
}

#[tokio::test]
async fn resumed_media_rejects_changed_etag_and_mismatched_range_or_size() {
    let data = vec![b'X'; slots::BLOCK + 37];
    let frame = Frame {
        seq: 3,
        body: Body::Stream(data.len()),
        ack: Credit::default(),
        request_watermark: false,
    };
    let mut wire = Vec::new();
    for block in data.chunks(slots::BLOCK) {
        wire.extend_from_slice(&frame.seq.to_be_bytes());
        wire.extend_from_slice(block);
    }
    let wire = Bytes::from(wire);
    let offset = slots::BLOCK + 8;
    let range = format!("bytes {offset}-{}/{}", wire.len() - 1, wire.len());
    for (etag, range, body, valid) in [
        ("\"new\"", range.clone(), wire.slice(offset..), false),
        (
            "\"original\"",
            "bytes 0-44/45".into(),
            wire.slice(offset..),
            false,
        ),
        (
            "\"original\"",
            range.clone(),
            wire.slice(offset..wire.len() - 1),
            false,
        ),
        ("\"original\"", range, wire.slice(offset..), true),
    ] {
        let (store, state) = setup(config()).await;
        let mut partial = interrupted_reply(200, wire.slice(..offset + 8), wire.len());
        partial
            .headers_mut()
            .insert(ETAG, "\"original\"".parse().unwrap());
        let resumed = || {
            let mut r = reply(206, body.clone());
            r.headers_mut().insert(ETAG, etag.parse().unwrap());
            r.headers_mut()
                .insert(CONTENT_RANGE, range.parse().unwrap());
            r
        };
        state
            .lock()
            .unwrap()
            .faults
            .extend([partial, resumed(), resumed()]);
        let result = store.frame_media("id", &frame, data.len(), None).await;
        if valid {
            assert_eq!(result.unwrap(), data);
            assert_eq!(state.lock().unwrap().calls, 2);
        } else {
            assert!(
                matches!(result, Err(TransportError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData)
            );
        }
    }
}

async fn progress_and_mid_block_resume(h3: bool) {
    use futures_util::stream;
    use hyper::body::Frame as HttpFrame;

    timeout(Duration::from_secs(22), async {
        let cfg = config();
        let (store, state, endpoint) = if h3 {
            let (memory, state, endpoint) = mock_h3(cfg.clone(), handle).await;
            let store = Settings::parse(cfg)
                .unwrap()
                .open(memory, Default::default())
                .await
                .unwrap();
            (Arc::new(store), state, Some(endpoint))
        } else {
            let (store, state) = setup(cfg).await;
            (store, state, None)
        };
        let data = Bytes::from_iter((0..slots::BLOCK * 2 + 57).map(|i| (i % 251) as u8));
        let mut wire = Vec::new();
        for block in data.chunks(slots::BLOCK) {
            wire.extend_from_slice(&0i64.to_be_bytes());
            wire.extend_from_slice(block);
        }
        let wire = Bytes::from(wire);
        let total = wire.len();
        let offset = slots::BLOCK + 8;
        let prefix = offset + 8 + 2 * super::media::CHUNK;
        let eligible = || !store.api.cooling();
        let changed = tokio::sync::Notify::new();
        let rescue = service::Rescue {
            eligible: &eligible,
            changed: &changed,
        };
        for stall in [false, true] {
            let body = if stall {
                let first = wire.slice(..prefix);
                StreamBody::new(stream::unfold(Some(first), async |next| {
                    if let Some(first) = next {
                        Some((Ok(HttpFrame::data(first)), None))
                    } else {
                        sleep(Duration::from_secs(8)).await;
                        None
                    }
                }))
                .boxed_unsync()
            } else {
                let wire = wire.clone();
                StreamBody::new(stream::unfold((wire, 0), async |(wire, at)| {
                    if at == wire.len() {
                        return None;
                    }
                    if at != 0 {
                        sleep(Duration::from_millis(1500)).await;
                    }
                    let end = (at + (128 << 10)).min(wire.len());
                    Some((Ok(HttpFrame::data(wire.slice(at..end))), (wire, end)))
                }))
                .boxed_unsync()
            };
            let first = http::Response::builder()
                .header(CONTENT_LENGTH, total)
                .header(ETAG, "\"stable\"")
                .body(body)
                .unwrap();
            state.lock().unwrap().faults.push_back(first);
            if stall {
                // Exercise both an honored Range (H2) and a full 200 replay (H3).
                let mut resume = if h3 {
                    reply(200, wire.clone())
                } else {
                    let mut r = reply(206, wire.slice(offset..));
                    r.headers_mut().insert(
                        CONTENT_RANGE,
                        format!("bytes {offset}-{}/{total}", total - 1)
                            .parse()
                            .unwrap(),
                    );
                    r
                };
                resume
                    .headers_mut()
                    .insert(ETAG, "\"stable\"".parse().unwrap());
                state.lock().unwrap().faults.push_back(resume);
            }
            let mut received = Vec::new();
            let start = Instant::now();
            store
                .stream_media("frame", 0, data.len(), Some(rescue), |chunk| {
                    if received.is_empty() {
                        assert_eq!(chunk.len(), 4096);
                        assert!(
                            start.elapsed() < service::RESCUE,
                            "first chunk was buffered"
                        );
                    }
                    received.extend_from_slice(&chunk);
                    std::future::ready(Ok(()))
                })
                .await
                .unwrap();
            assert_eq!(received, data);
            assert!(start.elapsed() > service::RESCUE);
            assert!(start.elapsed() < Duration::from_secs(8));
        }
        assert_eq!(
            state.lock().unwrap().media_ranges,
            [None, None, Some(format!("bytes={offset}-{}", total - 1)),]
        );
        if let Some(endpoint) = endpoint {
            endpoint.close(0u32.into(), b"done");
            endpoint.wait_idle().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_progress_and_mid_block_resume() {
    progress_and_mid_block_resume(false).await;
}

#[tokio::test]
async fn h3_progress_and_mid_block_resume() {
    progress_and_mid_block_resume(true).await;
}

#[tokio::test]
async fn drive_registry_echo_media_wrap_half_close_and_old_announcement_gc() {
    timeout(LIMIT, async {
        let mut cfg = config();
        cfg.remote_folder = "root".into();
        let (c, state) = mock(cfg, true, handle).await;
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(&c)).await.unwrap();
        let client = registry.dial(dial(&c)).await.unwrap();
        let server = listener.accept().await.unwrap();
        echo(client, server, 1_100_103).await;
        {
            let mut s = state.lock().unwrap();
            assert!(s.uploads > 2 && s.patches > 1);
            assert!(
                s.files
                    .values()
                    .any(|(m, _)| m["name"].as_str().unwrap().ends_with("~w"))
            );
            assert!(
                s.files
                    .values()
                    .any(|(m, _)| m["properties"][CLAIM].is_string())
            );
            let (md, _) = s
                .files
                .values_mut()
                .find(|(md, _)| md["name"].as_str().unwrap().starts_with("sessions~"))
                .unwrap();
            // A second listener sees this prior announcement past its TTL.
            md["createdTime"] = json!("2024-12-01T00:00:00Z");
        }
        listener.close().await;
        let mut listener = registry.listen(bind(&c)).await.unwrap();
        while state.lock().unwrap().deletes.is_empty() {
            sleep(Duration::from_millis(20)).await;
        }
        let mut client = registry.dial(dial(&c)).await.unwrap();
        let mut server = listener.accept().await.unwrap();
        client.write_all(b"inline").await.unwrap();
        client.flush().await.unwrap();
        let mut data = [0; 6];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"inline");
        listener.close().await;
        assert!(server.read_u8().await.is_err());
    })
    .await
    .unwrap();
}
