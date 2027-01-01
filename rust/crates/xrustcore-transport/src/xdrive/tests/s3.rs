use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use http::{Method, Request, Version};
use percent_encoding::percent_decode_str;
use ring::{
    digest::{SHA256, digest},
    hmac,
};
use xrustcore_proto::xray::transport::internet::xdrive::S3Config;

use super::{
    cloud::{Reply, assert_chrome_fetch, mock, param, reply},
    *,
};
use crate::xdrive::{Backend, Opened};

fn config(path_style: bool) -> Config {
    Config {
        service: "s3".into(),
        remote_folder: "a +/雪/".into(),
        secrets: vec!["id".into(), "test".into(), "session".into()],
        s3: Some(S3Config {
            endpoint: if path_style {
                "http://s3.test:8001/v%2F1"
            } else {
                "https://s3.test/v%2F1/"
            }
            .into(),
            bucket: "my-bucket".into(),
            path_style,
            region: if path_style {
                "eu-west-2".into()
            } else {
                String::new()
            },
        }),
        segment_bytes: 32 << 10,
        poll_interval_ms: 5,
        max_poll_interval_ms: 20,
        session_ttl_seconds: 1,
        ..Default::default()
    }
}

#[derive(Default)]
struct S3 {
    objects: BTreeMap<String, Bytes>,
    faults: VecDeque<Reply>,
    deletes: Vec<String>,
    requests: usize,
    pages: usize,
}

fn handle(s: &mut S3, r: Request<Bytes>) -> Reply {
    assert_chrome_fetch(r.headers());
    let path = if r.version() == Version::HTTP_2 {
        assert_eq!(r.uri().host(), Some("my-bucket.s3.test"));
        "/v%2F1/"
    } else {
        assert_eq!(r.headers()["host"], "s3.test:8001");
        "/v%2F1/my-bucket/"
    };
    let target = r.uri().path().strip_prefix(path).unwrap();
    assert_eq!(r.headers()["x-amz-security-token"], "session");
    let hex = data_encoding::HEXLOWER;
    let payload = hex.encode(digest(&SHA256, r.body()).as_ref());
    assert_eq!(r.headers()["x-amz-content-sha256"], payload);
    let stamp = r.headers()["x-amz-date"].to_str().unwrap();
    let date = &stamp[..8];
    let (host, region) = if r.version() == Version::HTTP_2 {
        (r.uri().authority().unwrap().as_str(), "us-east-1")
    } else {
        (r.headers()["host"].to_str().unwrap(), "eu-west-2")
    };
    let (content_type, signed_type) = if r.method() == Method::PUT {
        assert_eq!(r.headers()["content-type"], "application/octet-stream");
        assert_eq!(r.headers()["content-length"], r.body().len().to_string());
        ("content-type:application/octet-stream\n", "content-type;")
    } else {
        ("", "")
    };
    let signed = format!("{signed_type}host;x-amz-content-sha256;x-amz-date;x-amz-security-token");
    let canonical = format!(
        "{}\n{}\n{}\n{content_type}host:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{stamp}\nx-amz-security-token:session\n\n{signed}\n{payload}",
        r.method(),
        r.uri().path(),
        r.uri().query().unwrap_or_default(),
    );
    let scope = format!("{date}/{region}/s3/aws4_request");
    let sign = |key: &[u8], data: &str| {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
    };
    let mut key = sign(b"AWS4test", date);
    for part in [region, "s3", "aws4_request"] {
        key = sign(key.as_ref(), part);
    }
    let hash = hex.encode(digest(&SHA256, canonical.as_bytes()).as_ref());
    let sig = sign(
        key.as_ref(),
        &format!("AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{hash}"),
    );
    let sig = hex.encode(sig.as_ref());
    assert_eq!(
        r.headers()["authorization"],
        format!("AWS4-HMAC-SHA256 Credential=id/{scope}, SignedHeaders={signed}, Signature={sig}")
    );
    s.requests += 1;
    if let Some(reply) = s.faults.pop_front() {
        return reply;
    }
    if target.is_empty() {
        assert_eq!(r.method(), Method::GET);
        assert_eq!(param(&r, "list-type").unwrap(), "2");
        assert_eq!(param(&r, "max-keys").unwrap(), "1000");
        assert!(
            r.uri()
                .query()
                .unwrap()
                .contains("&prefix=a%20%2B%2F%E9%9B%AA%2F")
        );
        let prefix = param(&r, "prefix").unwrap();
        let children = param(&r, "delimiter").as_deref() == Some("/");
        let skip = if let Some(token) = param(&r, "continuation-token") {
            s.pages += 1;
            assert!(
                r.uri()
                    .query()
                    .unwrap()
                    .starts_with("continuation-token=%2B%2F%20%26")
            );
            token
                .strip_prefix("+/ &")
                .unwrap()
                .parse::<usize>()
                .unwrap()
        } else {
            0
        };
        let mut keys = s
            .objects
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .skip(skip);
        let mut xml =
            String::from(r#"<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#);
        for key in keys.by_ref().take(5) {
            let rest = &key[prefix.len()..];
            if children && let Some((dir, _)) = rest.split_once('/') {
                let dir = dir.replace('&', "&amp;").replace('<', "&lt;");
                xml.push_str(&format!(
                    "<CommonPrefixes><Prefix>{prefix}{dir}/</Prefix></CommonPrefixes>"
                ));
            } else {
                let key = key.replace('&', "&amp;").replace('<', "&lt;");
                xml.push_str(&format!(
                    "<Contents><Key>{key}</Key><ETag>\"opaque-2\"</ETag></Contents>"
                ));
            }
        }
        if keys.next().is_some() {
            xml.push_str(&format!("<IsTruncated>True</IsTruncated><NextContinuationToken>+/ <!--comment-->&amp;{}</NextContinuationToken>", skip + 5));
        }
        return reply(200, xml + "</ListBucketResult>");
    }
    assert!(target.starts_with("a%20%2B/%E9%9B%AA/"));
    assert!(!target.ends_with(".commit"));
    let key = percent_decode_str(target)
        .decode_utf8()
        .unwrap()
        .into_owned();
    let mut res = match *r.method() {
        Method::PUT => {
            s.objects.insert(key, r.into_body());
            reply(200, "")
        }
        Method::GET => match s.objects.get(&key) {
            Some(body) => reply(200, body.clone()),
            None => reply(404, "<Error><Code>NoSuchKey</Code></Error>"),
        },
        Method::DELETE => {
            s.objects.remove(&key);
            s.deletes.push(key);
            reply(204, "")
        }
        _ => unreachable!(),
    };
    res.headers_mut()
        .insert("etag", "\"opaque-2\"".parse().unwrap());
    res
}

#[test]
fn invalid_s3_config_before_io() {
    for endpoint in [
        "ftp://s3",
        "http://user:pass@s3",
        "https://",
        "https://s3?q",
        "http://s3?",
        "https://s3/#x",
        "http://s3:70000",
        "http://s3/%2",
        "http://s3:0",
    ] {
        let mut c = config(true);
        c.s3.as_mut().unwrap().endpoint = endpoint.into();
        assert!(memory(c).validate_xdrive_settings().is_err(), "{endpoint}");
    }
    for folder in [
        "", "/leading", "a//b", "abc//", "p/../f", ".", "a\\b", "x\n",
    ] {
        let mut c = config(true);
        c.remote_folder = folder.into();
        assert!(memory(c).validate_xdrive_settings().is_err());
    }
    for bad in ["Bad", ".name", "a..b", "a/b", "bucket."] {
        let mut c = config(false);
        c.s3.as_mut().unwrap().bucket = bad.into();
        assert!(memory(c).validate_xdrive_settings().is_err());
    }
    for endpoint in ["https://127.0.0.1", "http://[::1]:8001"] {
        let mut c = config(false);
        c.s3.as_mut().unwrap().endpoint = endpoint.into();
        assert!(memory(c.clone()).validate_xdrive_settings().is_err());
        c.s3.as_mut().unwrap().path_style = true;
        memory(c).validate_xdrive_settings().unwrap();
    }
    for bad in [
        vec![],
        vec!["id", ""],
        vec!["a,b", "c"],
        vec!["a", "b", "c\n"],
    ] {
        let mut c = config(true);
        c.secrets = bad.into_iter().map(String::from).collect();
        assert!(memory(c).validate_xdrive_settings().is_err());
    }
}

#[tokio::test]
async fn s3_objects_etag_retries_escaping_and_error_codes() {
    timeout(LIMIT, async {
        let (c, state) = mock(config(true), false, handle).await;
        let (Opened::Wal(store), _) = Backend::open(&c, None).await.unwrap() else { unreachable!() };
        let name = "test/hello &<+/%2F#";
        assert!(store.get(name, 100).await.unwrap().is_none());
        state.lock().unwrap().faults.push_back(reply(404, "<Error><Code><![CDATA[NoSuch]]><!--comment-->Key</Code></Error>"));
        assert!(store.get(name, 100).await.unwrap().is_none());
        let mut unavailable = reply(503, "");
        unavailable.headers_mut().insert("retry-after", "1".parse().unwrap());
        state.lock().unwrap().faults.extend([reply(500, ""), unavailable]);
        let start = tokio::time::Instant::now();
        store.put(name, Bytes::from_static(b"content")).await.unwrap();
        assert!(start.elapsed() >= Duration::from_secs(1));
        assert_eq!(state.lock().unwrap().requests, 5);
        assert_eq!(store.get(name, 7).await.unwrap().unwrap(), "content");
        assert!(store.get(name, 6).await.is_err());
        assert_eq!(store.list("test").await.unwrap(), ["hello &<+"]);
        store.delete(name).await.unwrap();
        store.delete(name).await.unwrap();
        let n = state.lock().unwrap().requests;
        for (code, body) in [
            (404, "<Error><Code>NoSuchBucket</Code></Error>"), (404, "broken"), (403, "denied"),
            (301, ""), (206, "x"), (501, ""),
        ] {
            let mut response = reply(code, body);
            if code == 301 {
                response.headers_mut().insert("location", "./should-not-follow".parse().unwrap());
            }
            state.lock().unwrap().faults.push_back(response);
            assert!(matches!(store.get(name, 100).await, Err(TransportError::HttpStatus(s)) if s == code));
        }
        assert!(store.get("../key", 100).await.is_err());
        assert!(store.delete(&"a".repeat(1024)).await.is_err());
        assert_eq!(state.lock().unwrap().requests, n + 6);
    }).await.unwrap();
}

#[tokio::test]
async fn s3_cleanup_handles_implicit_directories_only_for_session_roots() {
    let (c, state) = mock(config(true), false, handle).await;
    let (Opened::Wal(store), _) = Backend::open(&c, None).await.unwrap() else {
        unreachable!()
    };
    state.lock().unwrap().faults.extend([
        reply(200, "<ListBucketResult/>"),
        reply(409, "<Error><Code>DirectoryNotEmpty</Code></Error>"),
    ]);
    store.delete("streams/abc").await.unwrap();
    assert_eq!(
        state.lock().unwrap().deletes,
        [
            "a +/雪/streams/abc/c2s/",
            "a +/雪/streams/abc/s2c/",
            "a +/雪/streams/abc"
        ]
    );
    state.lock().unwrap().faults.push_back(reply(412, ""));
    assert!(matches!(
        store.delete("streams/abc/c2s/000000000.seg").await,
        Err(TransportError::HttpStatus(412))
    ));
}

#[tokio::test]
async fn list_rejects_bad_xml_cycles_and_late_prefix_escape_before_gc() {
    let (c, state) = mock(config(true), false, handle).await;
    let (Opened::Wal(store), _) = Backend::open(&c, None).await.unwrap() else {
        unreachable!()
    };
    let first = "<ListBucketResult><Contents><Key>a +/雪/streams/abc/asset</Key></Contents><IsTruncated>true</IsTruncated><NextContinuationToken>token</NextContinuationToken></ListBucketResult>";
    for bad in [
        first,
        "<Error/>",
        "<ListBucketResult>",
        "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>",
        "<ListBucketResult><Contents><Key>a +/雪/streams/abcd/outside</Key></Contents></ListBucketResult>",
        "<ListBucketResult><Contents><Key>a +/雪/streams/abc/../danger</Key></Contents></ListBucketResult>",
        "<ListBucketResult><CommonPrefixes><Prefix>other/</Prefix></CommonPrefixes></ListBucketResult>",
        "<!DOCTYPE x [<!ENTITY x 'test'>]><ListBucketResult>&x;</ListBucketResult>",
    ] {
        state
            .lock()
            .unwrap()
            .faults
            .extend([reply(200, first), reply(200, bad)]);
        assert!(store.delete("streams/abc").await.is_err());
        assert!(state.lock().unwrap().deletes.is_empty());
    }
}

#[tokio::test]
async fn virtual_host_h2_multipage_cleanup_preserves_siblings() {
    let (c, state) = mock(config(false), true, handle).await;
    let (Opened::Wal(store), _) = Backend::open(&c, None).await.unwrap() else {
        unreachable!()
    };
    for key in [
        "abc/c2s/a",
        "abc/c2s/b",
        "abc/s2c/c",
        "abc/s2c/d",
        "abc/s2c/e",
        "abc/s2c/f",
        "abcd/keep",
    ] {
        store
            .put(&format!("streams/{key}"), Bytes::new())
            .await
            .unwrap();
    }
    assert_eq!(store.list("streams").await.unwrap(), ["abc", "abcd"]);
    store.delete("streams/abc").await.unwrap();
    let s = state.lock().unwrap();
    assert_eq!(s.pages, 2);
    assert_eq!(s.objects.len(), 1);
    assert!(s.objects.contains_key("a +/雪/streams/abcd/keep"));
    assert_eq!(s.deletes.last().unwrap(), "a +/雪/streams/abc");
}

#[tokio::test]
async fn s3_registry_parallel_wal_sessions_and_ttl_cleanup() {
    timeout(LIMIT, async {
        let (c, state) = mock(config(true), false, handle).await;
        let registry = TransportRegistry::new();
        let mut listener = registry.listen(bind(&c)).await.unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        for n in [19, 600_003, 1_100_103] {
            let client = registry.dial(dial(&c)).await.unwrap();
            let server = listener.accept().await.unwrap();
            tasks.spawn(echo(client, server, n));
        }
        tasks.join_all().await;
        while !state.lock().unwrap().objects.is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        listener.close().await;
        let s = state.lock().unwrap();
        assert_eq!(
            s.deletes
                .iter()
                .filter(|k| k.contains("/sessions/"))
                .count(),
            3
        );
        assert!(s.deletes.iter().any(|k| k.ends_with(".end")));
    })
    .await
    .unwrap();
}
