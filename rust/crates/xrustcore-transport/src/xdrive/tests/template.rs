use std::{collections::BTreeMap, convert::Infallible};

use bytes::Bytes;
use data_encoding::BASE64;
use http::{Method, Request, Response, Version};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use xrustcore_proto::xray::transport::internet::tls;

use super::cloud::assert_chrome_fetch;
use super::*;
use crate::{StreamAddr, xdrive::Backend};

#[derive(Default)]
struct Objects {
    keys: BTreeMap<String, Bytes>,
    tokens: usize,
    commits: usize,
    presigned: usize,
    pages: usize,
    retry: bool,
    corrupt: bool,
    repeat_page: bool,
}

fn reply(code: u16, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(code)
        .body(Full::new(body.into()))
        .unwrap()
}

async fn request(
    objects: Arc<Mutex<Objects>>,
    req: Request<Incoming>,
    secure: bool,
) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let mut store = objects.lock().await;
    let path = parts.uri.path();
    let auth = parts.headers.get("authorization");
    assert_chrome_fetch(&parts.headers);
    if secure {
        assert_eq!(parts.version, Version::HTTP_2);
        assert_eq!(parts.uri.host(), Some("loop.test"));
    } else {
        assert_eq!(parts.version, Version::HTTP_11);
        assert_eq!(parts.headers["host"], "loop.test");
    }
    if matches!(path, "/token" | "/token-final") {
        assert_eq!(parts.method, Method::POST);
        assert_eq!(body, "key=some+%2B%2F");
        assert_eq!(
            parts.headers["content-type"],
            "application/x-www-form-urlencoded"
        );
        if path == "/token" {
            let mut response = reply(307, "");
            response
                .headers_mut()
                .insert("location", "token-final".parse().unwrap());
            return response;
        }
        store.tokens += 1;
        if store.tokens == 1 {
            return reply(503, "");
        }
        return reply(
            200,
            json!({"auth":{"access":"cached","ttl":300}}).to_string(),
        );
    }
    if let Some(key) = path.strip_prefix("/signed-step/") {
        assert!(auth.is_none());
        let mut response = reply(302, "");
        response
            .headers_mut()
            .insert("location", format!("../signed/{key}").parse().unwrap());
        return response;
    }
    if let Some(key) = path.strip_prefix("/signed/") {
        assert!(auth.is_none());
        assert!(!parts.headers.contains_key("x-private"));
        store.presigned += 1;
        return match store.keys.get(key) {
            Some(data) if store.corrupt && key.ends_with(".commit") => {
                reply(200, vec![0; data.len()])
            }
            Some(data) => reply(200, data.clone()),
            None => reply(404, ""),
        };
    }
    assert_eq!(
        auth.unwrap(),
        if secure {
            "Bearer cached"
        } else {
            "Basic dXNlcjpwYXNz"
        }
    );
    if let Some(key) = path.strip_prefix("/href/") {
        assert_eq!(parts.headers["x-private"], "pass");
        let scheme = if secure { "https" } else { "http" };
        return reply(
            200,
            json!({"meta":{"link":format!("{scheme}://loop.test/signed-step/{key}")}}).to_string(),
        );
    }
    let key = path.strip_prefix("/bucket/").unwrap();
    match parts.method {
        Method::PUT => {
            if !store.retry {
                store.retry = true;
                return reply(429, "");
            }
            let value: Value = serde_json::from_slice(&body).unwrap();
            let data = BASE64
                .decode(value["payload"].as_str().unwrap().as_bytes())
                .unwrap();
            if key.ends_with(".commit") {
                assert_eq!(&data[..8], b"XDWALC01");
                assert_eq!(data.len(), 48);
                store.commits += 1;
            }
            store.keys.insert(key.to_owned(), data.into());
            reply(201, "")
        }
        Method::DELETE => {
            store.keys.remove(key);
            reply(204, "")
        }
        _ => {
            assert_eq!(parts.method, "PROPFIND");
            let second = parts.uri.query() == Some("token=a+%2B%2F");
            let mut list = Vec::new();
            for name in store.keys.keys().filter(|k| k.starts_with(key)) {
                list.push(json!({"key":name}));
            }
            let next = if store.repeat_page || (!second && list.len() > 2) {
                list.truncate(2);
                "a +/"
            } else {
                if second {
                    store.pages += 1;
                    list = list.into_iter().skip(2).collect();
                }
                ""
            };
            reply(200, json!({"list":list,"meta":{"next":next}}).to_string())
        }
    }
}

async fn mock(
    secure: bool,
) -> (
    Arc<MemoryStreamConfig>,
    Arc<Mutex<Objects>>,
    CancellationToken,
) {
    let scheme = if secure { "https" } else { "http" };
    let base = format!("{scheme}://loop.test");
    let auth = if secure {
        json!({"type":"oauth2","tokenUrl":format!("{base}/token"),"tokenPath":"auth.access",
            "expiryPath":"auth.ttl","form":{"key":"some +/"},"header":{"Authorization":"Bearer {token}"}})
    } else {
        json!({"type":"basic","username":"{secret0}","password":"{secret1}"})
    };
    let template = json!({
        "auth":auth, "flatten":true, "concurrency":4, "retry":{"status":[429]},
        "put":{"url":format!("{base}/{{folder}}/{{name}}"),"method":"PUT","body":r#"{"payload":"{data}"}"#},
        "get":{"url":format!("{base}/href/{{name}}"),"hrefPath":"meta.link","headers":{"X-Private":"{secret1}"}},
        "delete":{"url":format!("{base}/{{folder}}/{{name}}"),"method":"DELETE"},
        "list":{"url":format!("{base}/{{folder}}/{{prefix}}?token={{pageToken}}"),"method":"PROPFIND",
            "namesRegex":r#""key":"([^"]+)""#, "nextPagePath":"meta.next"}
    });
    let mut server = MemoryStreamConfig::default();
    let mut client = memory(Config {
        service: "template".into(),
        remote_folder: "bucket".into(),
        secrets: vec!["user".into(), "pass".into()],
        template: template.to_string(),
        segment_bytes: 4096,
        poll_interval_ms: 10,
        max_poll_interval_ms: 20,
        hole_timeout_ms: 2000,
        ..Default::default()
    });
    if secure {
        let pair = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        server.security_type = SecurityType::Tls;
        server.security_settings = Some(TypedMessage::pack(&tls::Config {
            certificate: vec![tls::Certificate {
                certificate: pair.cert.pem().into_bytes(),
                key: pair.signing_key.serialize_pem().into_bytes(),
                ..Default::default()
            }],
            ..Default::default()
        }));
        client.security_type = SecurityType::Tls;
        client.security_settings = Some(TypedMessage::pack(&tls::Config {
            disable_system_root: true,
            next_protocol: vec!["h2".into()],
            certificate: vec![tls::Certificate {
                certificate: pair.cert.der().to_vec(),
                usage: tls::certificate::Usage::AuthorityVerify.into(),
                ..Default::default()
            }],
            ..Default::default()
        }));
    }
    let ctx = bind(&Arc::new(server));
    let cancel = ctx.cancel.clone();
    let mut l = TransportRegistry::new().listen(ctx).await.unwrap();
    let StreamAddr::Ip(addr) = l.local_addr() else {
        unreachable!()
    };
    client.address = Some(addr.ip().into());
    client.port = xrustcore_net::Port::new(addr.port());
    client.validate_xdrive_settings().unwrap();
    let objects = Arc::new(Mutex::new(Objects::default()));
    let state = objects.clone();
    tokio::spawn(async move {
        while let Ok(socket) = l.accept().await {
            let state = state.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let state = state.clone();
                    async move { Ok::<_, Infallible>(request(state, req, secure).await) }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
    });
    (Arc::new(client), objects, cancel)
}

#[tokio::test]
async fn http_basic_and_https_h2_oauth_echo_pagination_and_retry() {
    timeout(LIMIT, async {
        for secure in [false, true] {
            let (c, objects, cancel) = mock(secure).await;
            let registry = TransportRegistry::new();
            let mut l = registry.listen(bind(&c)).await.unwrap();
            let client = registry.dial(dial(&c)).await.unwrap();
            let server = l.accept().await.unwrap();
            echo(client, server, 32779).await;
            let state = objects.lock().await;
            assert_eq!(state.tokens, if secure { 3 } else { 0 });
            assert!(state.retry && state.commits >= 18 && state.pages > 0 && state.presigned >= 36);
            assert!(
                state
                    .keys
                    .keys()
                    .any(|k| k.contains("~s2c~") && k.ends_with(".end"))
            );
            drop(state);
            l.close().await;
            cancel.cancel();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn commit_is_required_and_invalid_pagination_is_bounded() {
    timeout(LIMIT, async {
        let (c, state, cancel) = mock(false).await;
        let registry = TransportRegistry::new();
        let mut l = registry.listen(bind(&c)).await.unwrap();
        let mut client = registry.dial(dial(&c)).await.unwrap();
        let mut server = l.accept().await.unwrap();
        state.lock().await.corrupt = true;
        client.write_all(b"validated").await.unwrap();
        client.shutdown().await.unwrap();
        assert!(timeout(Duration::from_millis(100), server.read_u8()).await.is_err());
        state.lock().await.corrupt = false;
        let mut read = Vec::new();
        server.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"validated");
        server.shutdown().await.unwrap();
        l.close().await;
        let (crate::xdrive::Opened::Wal(store), _) = Backend::open(&c, None).await.unwrap() else { unreachable!() };
        state.lock().await.repeat_page = true;
        assert!(matches!(store.list("sessions").await, Err(TransportError::Io(e)) if e.kind() == io::ErrorKind::InvalidData));
        cancel.cancel();
    }).await.unwrap();
}
