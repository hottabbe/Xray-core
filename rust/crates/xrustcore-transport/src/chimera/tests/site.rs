use std::{
    fs,
    time::{Duration, UNIX_EPOCH},
};

use http::{HeaderMap, Method, StatusCode as Status};
use http_body_util::BodyExt;

use super::{ChimeraConfig, config};
use crate::chimera::site::{Reply, Site};

async fn fixture() -> (tempfile::TempDir, Site) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("index.csv");
    fs::write(&path, "0123456789").unwrap();
    fs::File::open(&path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_millis(784_111_777_900))
        .unwrap();
    fs::write(
        tmp.path().join("unknown.extension-not-in-registry"),
        "<html>text",
    )
    .unwrap();
    fs::write(tmp.path().join("empty.txt"), "").unwrap();
    fs::write(tmp.path().join("404.html"), "missing").unwrap();
    let config = ChimeraConfig::try_from(
        xrustcore_proto::xray::transport::internet::chimera::Config {
            web_root: tmp.path().to_str().unwrap().into(),
            index_file: "index.csv".into(),
            ..config()
        },
    )
    .unwrap();
    let site = Site::new(config.into()).await.unwrap();
    (tmp, site)
}

async fn request(site: &Site, method: Method, path: &str, headers: &[(&str, &str)]) -> Reply {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            name.parse::<http::HeaderName>().unwrap(),
            value.parse().unwrap(),
        );
    }
    site.fallback(method, Some(path.into()), map).await
}

#[tokio::test]
async fn serve_content_preconditions_follow_go_precedence() {
    let (_tmp, site) = fixture().await;
    let changed = "Sun, 06 Nov 1994 08:49:37 GMT";
    let older = "Sun, 06 Nov 1994 08:49:36 GMT";
    let obsolete = "Sunday, 06-Nov-94 08:49:37 GMT";
    let first = request(&site, Method::GET, "/", &[]).await;
    let tag = first.headers()["etag"].to_str().unwrap();
    let weak = format!("W/{tag}");
    let malformed = format!("invalid, {tag}");
    let comma = format!("\"other,value\", {tag}");
    assert_eq!(first.headers()["last-modified"], changed);
    for (status, headers) in [
        (Status::PRECONDITION_FAILED, vec![("if-match", &*weak)]),
        (Status::PRECONDITION_FAILED, vec![("if-match", &*malformed)]),
        (
            Status::OK,
            vec![("if-match", &*comma), ("if-unmodified-since", older)],
        ),
        (
            Status::PRECONDITION_FAILED,
            vec![("if-unmodified-since", older), ("if-none-match", "*")],
        ),
        (
            Status::NOT_MODIFIED,
            vec![("if-none-match", &*weak), ("range", "broken")],
        ),
        (
            Status::OK,
            vec![
                ("if-none-match", &*malformed),
                ("if-modified-since", changed),
            ],
        ),
        (Status::NOT_MODIFIED, vec![("if-modified-since", obsolete)]),
        (
            Status::NOT_MODIFIED,
            vec![("if-none-match", ""), ("if-modified-since", changed)],
        ),
        (
            Status::PARTIAL_CONTENT,
            vec![("range", "bytes=0-1"), ("if-range", obsolete)],
        ),
        (
            Status::PARTIAL_CONTENT,
            vec![("range", "bytes=0-1"), ("if-range", tag)],
        ),
        (
            Status::OK,
            vec![("range", "bytes=0-1"), ("if-range", &*weak)],
        ),
        (
            Status::OK,
            vec![("range", "bytes=0-1"), ("if-range", older)],
        ),
    ] {
        let reply = request(&site, Method::HEAD, "/", &headers).await;
        assert_eq!(reply.status(), status, "{headers:?}");
        assert_eq!(reply.headers()["etag"], tag);
        if status == Status::NOT_MODIFIED {
            for name in [
                "last-modified",
                "content-length",
                "content-type",
                "accept-ranges",
            ] {
                assert!(!reply.headers().contains_key(name), "{name}");
            }
        } else {
            assert_eq!(reply.headers()["last-modified"], changed);
            assert_eq!(reply.headers()["content-type"], "text/csv");
        }
        assert!(
            reply
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn serve_content_ranges_and_mime_match_go() {
    let (_tmp, site) = fixture().await;
    for (method, is_head) in [(Method::GET, false), (Method::HEAD, true)] {
        let reply = request(
            &site,
            method,
            "/",
            &[("range", "bytes=+0-1, 100-ignored, -2")],
        )
        .await;
        let headers = reply.headers();
        let boundary = headers["content-type"]
            .to_str()
            .unwrap()
            .strip_prefix("multipart/byteranges; boundary=")
            .unwrap();
        assert_eq!(boundary.len(), 60);
        assert_eq!(reply.status(), Status::PARTIAL_CONTENT);
        assert_eq!(headers["accept-ranges"], "bytes");
        assert!(!headers.contains_key("content-range"));
        let expected = format!(
            "--{boundary}\r\nContent-Range: bytes 0-1/10\r\nContent-Type: text/csv\r\n\r\n01\r\n\
             --{boundary}\r\nContent-Range: bytes 8-9/10\r\nContent-Type: text/csv\r\n\r\n89\r\n\
             --{boundary}--\r\n"
        );
        assert_eq!(headers["content-length"], expected.len().to_string());
        let body = reply.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            body.as_ref(),
            if is_head { b"" } else { expected.as_bytes() }
        );
    }
    let too_many = format!("bytes={}", ["0-0"; 201].join(","));
    for (path, range, status, content_range, body) in [
        (
            "/",
            "bytes=-0",
            Status::PARTIAL_CONTENT,
            "bytes 10-9/10",
            "",
        ),
        (
            "/",
            "bytes=9-20",
            Status::PARTIAL_CONTENT,
            "bytes 9-9/10",
            "9",
        ),
        ("/", "bytes=0-9,0-9", Status::OK, "", "0123456789"),
        ("/", too_many.as_str(), Status::OK, "", "0123456789"),
        (
            "/",
            "bytes=100-2",
            Status::RANGE_NOT_SATISFIABLE,
            "bytes */10",
            "invalid range: failed to overlap\n",
        ),
        (
            "/",
            "bytes=4-2",
            Status::RANGE_NOT_SATISFIABLE,
            "",
            "invalid range\n",
        ),
        (
            "/",
            "bytes=0-9223372036854775808",
            Status::RANGE_NOT_SATISFIABLE,
            "",
            "invalid range\n",
        ),
        ("/empty.txt", "bytes=0-2", Status::OK, "", ""),
        (
            "/empty.txt",
            "bytes=-2",
            Status::PARTIAL_CONTENT,
            "bytes 0--1/0",
            "",
        ),
    ] {
        let reply = request(&site, Method::GET, path, &[("range", range)]).await;
        assert_eq!(reply.status(), status, "{range}");
        assert_eq!(
            reply
                .headers()
                .get("content-range")
                .map_or("", |v| v.to_str().unwrap()),
            content_range
        );
        if status == Status::RANGE_NOT_SATISFIABLE {
            assert_eq!(reply.headers()["x-content-type-options"], "nosniff");
            for name in ["etag", "last-modified", "accept-ranges"] {
                assert!(!reply.headers().contains_key(name), "{name}");
            }
        }
        assert_eq!(reply.into_body().collect().await.unwrap().to_bytes(), body);
    }
    let reply = request(
        &site,
        Method::GET,
        "/unknown.extension-not-in-registry",
        &[],
    )
    .await;
    assert_eq!(reply.headers()["content-type"], "application/octet-stream");
    let reply = request(
        &site,
        Method::HEAD,
        "/absent",
        &[("if-match", "*"), ("range", "broken")],
    )
    .await;
    assert_eq!(reply.status(), Status::NOT_FOUND);
    assert_eq!(reply.headers()["content-type"], "text/html");
    assert_eq!(reply.headers()["content-length"], "7");
    assert!(!reply.headers().contains_key("etag"));
}
