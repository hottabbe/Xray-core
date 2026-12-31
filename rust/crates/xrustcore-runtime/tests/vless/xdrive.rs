use std::{collections::BTreeMap, convert::Infallible, sync::Mutex, time::Duration};

use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Buf, Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{net::UdpSocket, time::sleep};
use xrustcore_proto::xray::{proxy::vless, transport::internet::xdrive};
use xrustcore_transport::{SecurityType, TransportError};

use super::{
    Arc, AsyncReadExt, AsyncWriteExt, CancellationToken, ConfigValue, Destination, ID, JoinSet,
    LIMIT, ListenContext, MemoryStreamConfig, NAME, OTHER_ID, ReceiverConfig, Runtime,
    SenderConfig, Socks5ReplyCode, StreamAddr, TcpListener, TcpStream, TransportRegistry,
    TypedMessage, Value, build_config_with_env, echo,
    encryption::{PRIVATE_KEY, PUBLIC_KEY, client, encrypted_inbound, settings},
    http_connect_stream, identity, inbound, json, listener, outbound, round_trip, runtime,
    socks_dial, timeout, tls, transport_dial, vless_dial,
};

fn remote(stream: Value) -> Value {
    let mut inbound = encrypted_inbound(&settings("native", "600s", PRIVATE_KEY), stream);
    inbound["port"] = json!(443);
    json!({"inbounds": [inbound], "outbounds": [{"protocol": "freedom"}]})
}

fn tunnel(stream: Value) -> Value {
    let mut tunnel = outbound("127.0.0.1:443".parse().unwrap());
    tunnel["settings"]["encryption"] = json!(settings("native", "1rtt", PUBLIC_KEY));
    tunnel["settings"]
        .as_object_mut()
        .unwrap()
        .remove("multiplex");
    tunnel["streamSettings"] = stream;
    tunnel
}

fn storage(settings: Value) -> Value {
    let mut stream = json!({
        "network": "xdrive",
        "xdriveSettings": {
            "segmentBytes": 8192, "flushIntervalMs": 3,
            "pollIntervalMs": 5, "maxPollIntervalMs": 20,
            "holeTimeoutMs": 1500, "sessionTtlSeconds": 1,
            "concurrency": 4, "eagerWindowMs": 100
        }
    });
    stream["xdriveSettings"]
        .as_object_mut()
        .unwrap()
        .extend(settings.as_object().unwrap().clone());
    stream
}

async fn round_trip_large(stream: TcpStream, payload: &[u8]) {
    let (mut reader, mut writer) = stream.into_split();
    let mut response = vec![0; payload.len()];
    tokio::join!(
        async {
            writer.write_all(payload).await.unwrap();
            writer.flush().await.unwrap();
        },
        async {
            reader.read_exact(&mut response).await.unwrap();
        }
    );
    assert_eq!(response, payload);
    writer.shutdown().await.unwrap();
    response.clear();
    reader.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"!");
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn local_go_interop_both_directions() {
    let root = tempfile::tempdir().unwrap();
    go_interop(|| {
        let folder = tempfile::tempdir_in(root.path()).unwrap().keep();
        storage(json!({
            "service":"local", "remoteFolder":folder, "segmentBytes":32768,
            "flushIntervalMs":5, "pollIntervalMs":10, "maxPollIntervalMs":60,
            "concurrency":6, "sessionTtlSeconds":10, "eagerWindowMs":350,
            "holeTimeoutMs":4000, "xmux":{"maxConnections":2,"cMaxReuseTimes":"4-8"}
        }))
    })
    .await;
}

#[cfg(unix)]
async fn go_interop(stream: impl Fn() -> Value) {
    use std::{process::Stdio, time::Duration};
    use tokio::process::Command;

    timeout(Duration::from_secs(30), async {
        let exe = std::env::var_os("XRUSTCORE_GO_XRAY").expect("set XRUSTCORE_GO_XRAY");
        for go_server in [false, true] {
            let stream = stream();
            let server = remote(stream.clone());
            let client = json!({
                "inbounds":[inbound("front", "socks")], "outbounds":[tunnel(stream)]
            });
            let ready = listener().await.local_addr().unwrap();
            let mut go_config = if go_server {
                server.clone()
            } else {
                client.clone()
            };
            if go_server {
                go_config["outbounds"][0]["settings"] = json!({
                    "firewall":[{"action":"allow","ip":["127.0.0.1/32"]}]
                });
                go_config["inbounds"]
                    .as_array_mut()
                    .unwrap()
                    .push(inbound("ready", "socks"));
            }
            go_config["inbounds"][usize::from(go_server)]["port"] = json!(ready.port());
            let mut go = Command::new(&exe)
                .args(["run", "-c", "stdin:"])
                .stdin(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            go.stdin
                .take()
                .unwrap()
                .write_all(go_config.to_string().as_bytes())
                .await
                .unwrap();
            loop {
                assert!(
                    go.try_wait().unwrap().is_none(),
                    "Go Xray exited before readiness"
                );
                if TcpStream::connect(ready).await.is_ok() {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
            let rust = runtime(if go_server { client } else { server });
            rust.start().await.unwrap();
            let proxy = if go_server {
                rust.local_addrs()[0].addr
            } else {
                ready
            };
            let origin = listener().await;
            let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
            let exercise = futures_util::future::join_all((0..2).map(|i| {
                let target = target.clone();
                async move {
                    let (mut client, reply) = socks_dial(proxy, target).await;
                    assert_eq!(reply, Socks5ReplyCode::Success, "Go server: {go_server}");
                    let mut banner = [0; 6];
                    client.read_exact(&mut banner).await.unwrap();
                    assert_eq!(&banner, b"ready!");
                    let payload: Vec<u8> = (0..251).cycle().take(400_019 + 8 * i).collect();
                    let mut received = vec![0; payload.len()];
                    let (mut reader, mut writer) = client.into_split();
                    tokio::join!(async { writer.write_all(&payload).await.unwrap() }, async {
                        reader.read_exact(&mut received).await.unwrap()
                    },);
                    assert_eq!(received, payload);
                }
            }));
            let serve = async {
                let mut tasks = JoinSet::new();
                for _ in 0..2 {
                    let (mut socket, _) = origin.accept().await.unwrap();
                    tasks.spawn(async move {
                        socket.write_all(b"ready!").await.unwrap();
                        let (mut reader, mut writer) = socket.split();
                        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
                    });
                }
                tasks.join_all().await;
            };
            tokio::join!(serve, exercise);
            rust.shutdown().await.unwrap();
            go.kill().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn local_inbound_accepts_independent_clients_and_collects_wal() {
    use std::fs;

    timeout(LIMIT, async {
        let root = tempfile::tempdir().unwrap();
        let stream = storage(json!({"service":"local", "remoteFolder":root.path()}));
        let mut config = remote(stream.clone());
        // Go supports a Unix-style listener name; XDrive never creates a socket.
        config["inbounds"][0]["listen"] = json!("@xdrive");
        config["inbounds"][0]
            .as_object_mut()
            .unwrap()
            .remove("port");
        let acceptor = runtime(config.clone());
        acceptor.start().await.unwrap();
        assert!(acceptor.local_addrs().is_empty());

        let malformed = root.path().join("streams/bad/c2s");
        fs::create_dir_all(&malformed).unwrap();
        fs::File::create(malformed.join("000000000.seg"))
            .unwrap()
            .set_len(16 * 1024 * 1024 + 1)
            .unwrap();
        fs::create_dir_all(root.path().join("sessions")).unwrap();
        fs::write(root.path().join("sessions/1-bad"), []).unwrap();

        let proxy = "127.0.0.1:443".parse().unwrap();
        let transport = super::client_stream(&tunnel(stream));
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let serve = async {
            let requests = [ID, OTHER_ID].into_iter().enumerate().map(|(index, id)| {
                let transport = transport.clone();
                let target = target.clone();
                async move {
                    let stream = transport_dial(proxy, transport).await.unwrap();
                    let stream = client(&settings("native", "1rtt", PUBLIC_KEY))
                        .handshake(stream)
                        .await
                        .unwrap();
                    round_trip(
                        vless_dial(stream, id, target).await,
                        &vec![index as u8; 400_019],
                    )
                    .await;
                }
            });
            futures_util::future::join_all(requests).await;
        };
        tokio::join!(echo(origin, 2), serve);
        assert!(fs::read_dir(root.path().join("streams")).unwrap().count() > 0);
        assert_eq!(
            fs::read_dir(root.path().join("sessions")).unwrap().count(),
            0
        );
        while fs::read_dir(root.path().join("streams"))
            .unwrap()
            .next()
            .is_some()
        {
            sleep(Duration::from_millis(25)).await;
        }
        acceptor.shutdown().await.unwrap();
        let restarted = runtime(config);
        restarted.start().await.unwrap();
        assert!(restarted.local_addrs().is_empty());
        restarted.shutdown().await.unwrap();
        root.close().unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn local_storage_bind_rollback_and_missing_listener() {
    timeout(LIMIT, async {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("store");
        std::fs::write(&path, "not a directory").unwrap();
        let stream = storage(json!({"service":"local","remoteFolder":path}));
        let held = listener().await;
        let port = held.local_addr().unwrap().port();
        drop(held);
        let mut config = remote(stream.clone());
        config["inbounds"].as_array_mut().unwrap().insert(
            0,
            json!({
                "tag":"front", "protocol":"socks", "listen":"127.0.0.1", "port":port
            }),
        );
        let broken = runtime(config.clone());
        assert!(
            broken
                .start()
                .await
                .unwrap_err()
                .to_string()
                .contains("could not bind")
        );
        assert!(broken.local_addrs().is_empty());
        let held = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        std::fs::remove_file(path).unwrap();
        // Now XDrive opens first. A later socket failure must stop its poller.
        config["inbounds"].as_array_mut().unwrap().swap(0, 1);
        let broken = runtime(config);
        assert!(broken.start().await.is_err());
        drop(held);
        let front = runtime(json!({
            "inbounds":[inbound("front", "socks")], "outbounds":[tunnel(stream)],
            "policy":{"levels":{"1":{"handshake":1}}}
        }));
        front.start().await.unwrap();
        let addr = front.local_addrs()[0].addr;
        let (socket, reply) = socks_dial(addr, "127.0.0.1:9001".parse().unwrap()).await;
        assert_ne!(reply, Socks5ReplyCode::Success);
        drop(socket);
        // The WAL dial publishes an announcement even when nobody is polling.
        assert!(root.path().join("store/sessions").is_dir());
        front.shutdown().await.unwrap();
        TcpListener::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[derive(Default)]
struct Objects {
    values: BTreeMap<String, Bytes>,
    signed_puts: usize,
    allow_s3: bool,
}

fn object_request(objects: &Mutex<Objects>, req: Request<Bytes>) -> Response<Bytes> {
    let (parts, body) = req.into_parts();
    let mut objects = objects.lock().unwrap();
    let path = parts.uri.path();
    let (code, body) = if let Some(key) = path.strip_prefix("/objects/") {
        match parts.method {
            Method::PUT => {
                objects.values.insert(key.to_owned(), body);
                (StatusCode::CREATED, Bytes::new())
            }
            Method::GET => match objects.values.get(key) {
                Some(body) => (StatusCode::OK, body.clone()),
                None => (StatusCode::NOT_FOUND, Bytes::new()),
            },
            Method::DELETE => {
                objects.values.remove(key);
                (StatusCode::NO_CONTENT, Bytes::new())
            }
            _ => (StatusCode::METHOD_NOT_ALLOWED, Bytes::new()),
        }
    } else if let Some(prefix) = path.strip_prefix("/list/") {
        let names = objects
            .values
            .keys()
            .filter(|key| key.starts_with(prefix))
            .map(|name| json!({"key":name}))
            .collect::<Vec<_>>();
        (StatusCode::OK, json!(names).to_string().into())
    } else {
        assert_eq!(parts.headers["host"], "s3.example.test");
        assert!(
            parts.headers["authorization"]
                .to_str()
                .unwrap()
                .starts_with("AWS4-HMAC-SHA256 ")
        );
        if parts.method == Method::PUT {
            objects.signed_puts += 1;
        }
        if objects.allow_s3 {
            match parts.method {
                Method::GET if path == "/bucket/" => {
                    let query = parts.uri.query().unwrap();
                    assert!(query.contains("list-type=2"));
                    let prefix = query
                        .split('&')
                        .find_map(|p| p.strip_prefix("prefix="))
                        .unwrap()
                        .replace("%2F", "/");
                    let children = query.contains("delimiter=%2F");
                    let mut xml = String::from("<ListBucketResult>");
                    for key in objects.values.keys().filter(|k| k.starts_with(&prefix)) {
                        if let Some((dir, _)) = key[prefix.len()..].split_once('/')
                            && children
                        {
                            xml.push_str(&format!(
                                "<CommonPrefixes><Prefix>{prefix}{dir}/</Prefix></CommonPrefixes>"
                            ));
                        } else {
                            xml.push_str(&format!("<Contents><Key>{key}</Key></Contents>"));
                        }
                    }
                    xml.push_str("</ListBucketResult>");
                    (StatusCode::OK, xml.into())
                }
                Method::PUT => {
                    objects
                        .values
                        .insert(path.strip_prefix("/bucket/").unwrap().to_owned(), body);
                    (StatusCode::OK, Bytes::new())
                }
                Method::GET => {
                    let key = path.strip_prefix("/bucket/").unwrap();
                    objects
                        .values
                        .get(key)
                        .map_or((StatusCode::NOT_FOUND, Bytes::new()), |data| {
                            (StatusCode::OK, data.clone())
                        })
                }
                Method::DELETE => {
                    objects
                        .values
                        .remove(path.strip_prefix("/bucket/").unwrap());
                    (StatusCode::NO_CONTENT, Bytes::new())
                }
                _ => unreachable!(),
            }
        } else {
            assert_eq!(parts.method, Method::PUT);
            assert!(path.starts_with("/bucket/prefix/sessions/"));
            (StatusCode::FORBIDDEN, Bytes::new())
        }
    };
    Response::builder().status(code).body(body).unwrap()
}

async fn with_object_server<T>(
    identity: Option<&rcgen::CertifiedKey<rcgen::KeyPair>>,
    run: impl AsyncFnOnce(std::net::SocketAddr, Arc<Mutex<Objects>>) -> T,
) -> T {
    with_storage_server(identity, object_request, run).await
}

async fn with_storage_server<T, S: Default + Send + 'static>(
    identity: Option<&rcgen::CertifiedKey<rcgen::KeyPair>>,
    handle: fn(&Mutex<S>, Request<Bytes>) -> Response<Bytes>,
    run: impl AsyncFnOnce(std::net::SocketAddr, Arc<Mutex<S>>) -> T,
) -> T {
    let mut memory = MemoryStreamConfig::default();
    if let Some(identity) = identity {
        memory.security_type = SecurityType::Tls;
        memory.security_settings = Some(TypedMessage::pack(&tls::Config {
            next_protocol: vec!["http/1.1".into()],
            certificate: vec![tls::Certificate {
                certificate: identity.cert.pem().into_bytes(),
                key: identity.signing_key.serialize_pem().into_bytes(),
                ..Default::default()
            }],
            ..Default::default()
        }));
    }
    let cancel = CancellationToken::new();
    let mut listener = TransportRegistry::new()
        .listen(ListenContext::new(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(memory),
            cancel.clone(),
        ))
        .await
        .unwrap();
    let StreamAddr::Ip(addr) = *listener.local_addr() else {
        unreachable!()
    };
    let objects = Arc::new(Mutex::new(S::default()));
    let serve = async {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
                stream = listener.accept() => {
                    let stream = match stream {
                        Ok(stream) => stream,
                        // Rollback can cancel the client's connection before
                        // its TLS handshake finishes.
                        Err(TransportError::TlsHandshake(err))
                            if matches!(err.kind(), std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset) => continue,
                        Err(err) => panic!("storage accept: {err}"),
                    };
                    let objects = objects.clone();
                    connections.spawn(async move {
                        let service = service_fn(|request: Request<Incoming>| async {
                            let (parts, body) = request.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            Ok::<_, Infallible>(
                                handle(&objects, Request::from_parts(parts, body)).map(Full::new)
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                    });
                }
            }
        }
        // No service socket should still be held by the two runtimes.
        while let Some(result) = connections.join_next().await {
            result.unwrap();
        }
        listener.close().await;
    };
    let test = async {
        let result = run(addr, objects.clone()).await;
        cancel.cancel();
        result
    };
    tokio::join!(serve, Box::pin(test)).1
}

fn template(base: &str) -> Value {
    storage(json!({
        "service":"template", "remoteFolder":"bucket", "template":{
            "flatten":true,
            "put":{"method":"PUT","url":format!("{base}/objects/{{name}}")},
            "get":{"url":format!("{base}/objects/{{name}}")},
            "delete":{"method":"DELETE","url":format!("{base}/objects/{{name}}")},
            "list":{"url":format!("{base}/list/{{prefix}}"),"namesRegex":r#""key":"([^"]+)""#}
        }
    }))
}

#[derive(Default)]
struct DriveObjects {
    files: BTreeMap<String, (Value, Bytes)>,
    ids: usize,
    lists: usize,
    media_puts: usize,
    media_gets: usize,
    claims: usize,
}

fn drive_request(objects: &Mutex<DriveObjects>, req: Request<Bytes>) -> Response<Bytes> {
    let path = req.uri().path();
    let json_response = |value: Value| {
        Response::builder()
            .header("date", "Wed, 01 Jan 2025 00:00:00 GMT")
            .body(Bytes::from(value.to_string()))
            .unwrap()
    };
    let status = |code| Response::builder().status(code).body(Bytes::new()).unwrap();
    if path == "/token" {
        assert_eq!(req.headers()["host"], "oauth2.googleapis.com");
        assert_eq!(req.method(), Method::POST);
        let mut fields = std::str::from_utf8(req.body())
            .unwrap()
            .split('&')
            .collect::<Vec<_>>();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "client_id=test-client",
                "client_secret=test-secret",
                "grant_type=refresh_token",
                "refresh_token=test-refresh"
            ]
        );
        return json_response(json!({"access_token":"mock-access","expires_in":3600}));
    }
    assert_eq!(req.headers()["host"], "www.googleapis.com");
    assert_eq!(req.headers()["authorization"], "Bearer mock-access");
    let query = |key| {
        req.uri()
            .query()
            .unwrap_or_default()
            .split('&')
            .find_map(|pair| {
                let (name, value) = pair.split_once('=')?;
                (key == name).then_some(value)
            })
    };
    let mut store = objects.lock().unwrap();
    if path == "/drive/v3/files/generateIds" {
        assert_eq!(req.method(), Method::GET);
        assert_eq!(query("space"), Some("drive"));
        let count = query("count").unwrap().parse::<usize>().unwrap();
        let ids = (store.ids..store.ids + count)
            .map(|id| format!("mock-drive-id-{id:016}"))
            .collect::<Vec<_>>();
        store.ids += count;
        return json_response(json!({"ids":ids}));
    }
    let id = path
        .strip_prefix("/upload")
        .unwrap_or(path)
        .strip_prefix("/drive/v3/files")
        .unwrap()
        .trim_start_matches('/');
    match *req.method() {
        Method::GET if id.is_empty() => {
            store.lists += 1;
            let filter = query("q").unwrap();
            assert!(filter.starts_with("%27mock-folder%27+in+parents"));
            let operand = |op| {
                filter
                    .split_once(op)
                    .map(|(_, tail)| tail.split_once("%27").unwrap().0.replace("%7E", "~"))
            };
            let prefix = operand("name+contains+%27");
            let exact = operand("name+%3D+%27");
            let files = store
                .files
                .values()
                .filter_map(|(metadata, _)| {
                    let name = metadata["name"].as_str().unwrap();
                    (exact.as_deref() == Some(name)
                        || prefix.as_ref().is_some_and(|p| name.starts_with(p)))
                    .then_some(metadata)
                })
                .collect::<Vec<_>>();
            json_response(json!({"files":files}))
        }
        Method::GET => {
            if query("alt") == Some("media") {
                store.media_gets += 1;
            }
            let Some((metadata, data)) = store.files.get(id) else {
                return status(404);
            };
            if query("alt") == Some("media") {
                // Drive is allowed to ignore Range and return the entire generation.
                Response::new(data.clone())
            } else {
                json_response(metadata.clone())
            }
        }
        Method::POST | Method::PATCH => {
            let content_type = req.headers()["content-type"].to_str().unwrap();
            let (mut metadata, media) = if let Some(boundary) =
                content_type.strip_prefix("multipart/related; boundary=")
            {
                assert_eq!(query("uploadType"), Some("multipart"));
                let start = format!(
                    "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"
                );
                let part =
                    format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n");
                let end = format!("\r\n--{boundary}--\r\n");
                let body = req
                    .body()
                    .strip_prefix(start.as_bytes())
                    .unwrap()
                    .strip_suffix(end.as_bytes())
                    .unwrap();
                let split = body
                    .windows(part.len())
                    .position(|v| v == part.as_bytes())
                    .unwrap();
                store.media_puts += 1;
                (
                    serde_json::from_slice::<Value>(&body[..split]).unwrap(),
                    Some(Bytes::copy_from_slice(&body[split + part.len()..])),
                )
            } else {
                assert_eq!(content_type, "application/json");
                (serde_json::from_slice(req.body()).unwrap(), None)
            };
            if req.method() == Method::POST {
                let id = metadata["id"].as_str().unwrap().to_owned();
                if store.files.contains_key(&id) {
                    return status(409);
                }
                assert_eq!(metadata["parents"], json!(["mock-folder"]));
                if metadata["properties"]["xdriveAccepted"].is_string() {
                    store.claims += 1;
                }
                metadata["createdTime"] = json!("2025-01-01T00:00:00Z");
                store
                    .files
                    .insert(id.clone(), (metadata, media.unwrap_or_default()));
                json_response(json!({"id":id}))
            } else {
                let Some((stored, data)) = store.files.get_mut(id) else {
                    return status(404);
                };
                stored
                    .as_object_mut()
                    .unwrap()
                    .extend(metadata.as_object_mut().unwrap().clone());
                if let Some(media) = media {
                    *data = media;
                }
                json_response(json!({"id":id}))
            }
        }
        Method::DELETE => {
            if store.files.remove(id).is_some() {
                status(204)
            } else {
                status(404)
            }
        }
        _ => unreachable!(),
    }
}

fn drive_identity() -> rcgen::CertifiedKey<rcgen::KeyPair> {
    rcgen::generate_simple_self_signed(vec![
        "www.googleapis.com".into(),
        "oauth2.googleapis.com".into(),
    ])
    .unwrap()
}

fn drive_stream(
    addr: std::net::SocketAddr,
    identity: &rcgen::CertifiedKey<rcgen::KeyPair>,
) -> Value {
    let mut stream = storage(json!({
        "service":"google-drive","remoteFolder":"mock-folder",
        "secrets":["test-client","test-secret","test-refresh"],"segmentBytes":262144,
        "maxPollIntervalMs":75,"eagerWindowMs":1200,"sessionTtlSeconds":4,
        "xmux":{"maxConnections":2}
    }));
    stream["address"] = json!(addr.ip().to_string());
    stream["port"] = json!(addr.port());
    stream["security"] = json!("tls");
    stream["tlsSettings"] = json!({
        "alpn":["http/1.1"],"disableSystemRoot":true,
        "certificates":[{"usage":"verify", "certificate":identity.cert.pem().lines().collect::<Vec<_>>()}]
    });
    stream
}

#[tokio::test]
async fn drive_mock_tls_vless_round_trip_and_bind_rollback() {
    let identity = drive_identity();
    timeout(
        Duration::from_secs(30),
        with_storage_server(Some(&identity), drive_request, async |addr, objects| {
            let stream = drive_stream(addr, &identity);
            let config = remote(stream.clone());
            let held = listener().await;
            let mut broken = config.clone();
            let mut front = inbound("blocked", "socks");
            front["port"] = json!(held.local_addr().unwrap().port());
            broken["inbounds"].as_array_mut().unwrap().push(front);
            let broken = runtime(broken);
            assert!(broken.start().await.is_err());
            assert!(broken.local_addrs().is_empty());
            let polls = objects.lock().unwrap().lists;
            sleep(Duration::from_millis(200)).await;
            assert_eq!(objects.lock().unwrap().lists, polls);

            let server = runtime(config.clone());
            let client = runtime(json!({
                "inbounds":[inbound("front", "socks")], "outbounds":[tunnel(stream)]
            }));
            server.start().await.unwrap();
            client.start().await.unwrap();
            let proxy = client.local_addrs()[0].addr;
            let origin = listener().await;
            let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
            let transfer =
                futures_util::future::join_all([17, 650_019, 820_073].into_iter().map(|size| {
                    let target = target.clone();
                    async move {
                        let (client, reply) = socks_dial(proxy, target).await;
                        assert_eq!(reply, Socks5ReplyCode::Success);
                        let payload: Vec<u8> = (0..251).cycle().take(size).collect();
                        round_trip_large(client, &payload).await;
                    }
                }));
            tokio::join!(echo(origin, 3), transfer);
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
            {
                let mut state = objects.lock().unwrap();
                assert!(state.claims > 0);
                assert!(state.files.values().any(|(metadata, _)| {
                    metadata["name"]
                        .as_str()
                        .is_some_and(|name| name.starts_with("streams~"))
                        && metadata["description"].is_string()
                }));
                for (metadata, _) in state.files.values_mut() {
                    metadata["createdTime"] = json!("2024-12-01T00:00:00Z");
                }
            }
            let collector = runtime(config);
            collector.start().await.unwrap();
            while !objects.lock().unwrap().files.is_empty() {
                sleep(Duration::from_millis(50)).await;
            }
            collector.shutdown().await.unwrap();
        }),
    )
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn drive_mock_go_interop_both_directions() {
    let identity = drive_identity();
    timeout(
        Duration::from_secs(40),
        with_storage_server(Some(&identity), drive_request, async |addr, objects| {
            Box::pin(go_interop(|| drive_stream(addr, &identity))).await;
            let state = objects.lock().unwrap();
            assert!(state.claims >= 2 && state.media_puts > 2 && state.media_gets > 2);
        }),
    )
    .await
    .unwrap();
}

#[test]
fn encrypted_vless_xdrive_template_uses_h3_storage() {
    std::thread::Builder::new()
        .name("xdrive-h3-storage".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(encrypted_vless_xdrive_template_uses_h3_storage_inner());
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn encrypted_vless_xdrive_template_uses_h3_storage_inner() {
    timeout(Duration::from_secs(25), async {
        let pair = identity();
        #[allow(deprecated, reason = "The XDrive TLS client uses the classical ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pair.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
            ).unwrap();
        server.alpn_protocols = vec![b"h3".to_vec()];
        let socket = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap())),
            "127.0.0.1:0".parse().unwrap(),
        ).unwrap();
        let addr = socket.local_addr().unwrap();
        let mut stream = template(&format!("https://{NAME}"));
        stream["address"] = json!(addr.ip().to_string());
        stream["port"] = json!(addr.port());
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({
            "alpn":["h3"], "disableSystemRoot":true,
            "certificates":[{"usage":"verify", "certificate":pair.cert.pem().lines().collect::<Vec<_>>()}]
        });
        let xdrive = &mut stream["xdriveSettings"];
        xdrive["segmentBytes"] = json!(65536);
        xdrive["pollIntervalMs"] = json!(15);
        xdrive["maxPollIntervalMs"] = json!(50);
        xdrive["holeTimeoutMs"] = json!(4000);
        xdrive["xmux"] = json!({"maxConnections":2, "hMaxRequestTimes":1000});
        let remote = runtime(remote(stream.clone()));
        let front = runtime(json!({
            "inbounds":[inbound("socks","socks")], "outbounds":[tunnel(stream)]
        }));
        let objects = Arc::new(Mutex::new(Objects::default()));
        let serve = async {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    Some(done) = connections.join_next(), if !connections.is_empty() => done.unwrap(),
                    incoming = socket.accept() => match incoming {
                        None => break,
                        Some(incoming) => {
                            let objects = objects.clone();
                            connections.spawn(async move {
                                let Ok(conn) = incoming.await else { return };
                                let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await.unwrap();
                                let mut jobs = JoinSet::new();
                                loop {
                                    tokio::select! {
                                        result = h3.accept() => match result {
                                            Ok(Some(resolver)) => {
                                                let objects = objects.clone();
                                                jobs.spawn(async move {
                                                    let (req, mut stream) = resolver.resolve_request().await?;
                                                    assert_eq!(req.uri().host(), Some(NAME));
                                                    let (parts, ()) = req.into_parts();
                                                    let mut body = Vec::new();
                                                    while let Some(mut chunk) = stream.recv_data().await? {
                                                        let start = body.len();
                                                        body.resize(start + chunk.remaining(), 0);
                                                        chunk.copy_to_slice(&mut body[start..]);
                                                    }
                                                    let (parts, data) = object_request(&objects, Request::from_parts(parts, body.into())).into_parts();
                                                    stream.send_response(Response::from_parts(parts, ())).await?;
                                                    if !data.is_empty() {
                                                        stream.send_data(data).await?;
                                                    }
                                                    stream.finish().await
                                                });
                                            }
                                            _ => break,
                                        },
                                        Some(done) = jobs.join_next(), if !jobs.is_empty() => { let _ = done.unwrap(); }
                                    }
                                }
                                while let Some(done) = jobs.join_next().await {
                                    let _ = done.unwrap();
                                }
                            });
                        }
                    }
                }
            }
            while let Some(done) = connections.join_next().await {
                done.unwrap();
            }
        };
        let run = async {
            remote.start().await.unwrap();
            front.start().await.unwrap();
            let proxy = front.local_addrs()[0].addr;
            let origin = listener().await;
            let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
            let exercise = futures_util::future::join_all((0..2).map(|i| {
                let target = target.clone();
                async move {
                    let (client, reply) = socks_dial(proxy, target).await;
                    assert_eq!(reply, Socks5ReplyCode::Success);
                    let payload: Vec<u8> = (0..251).cycle().take((128 << 10) + i * 19).collect();
                    round_trip_large(client, &payload).await;
                }
            }));
            timeout(Duration::from_secs(18), async { tokio::join!(echo(origin, 2), exercise) })
                .await.expect("VLESS transfer over template H3");
            front.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
            socket.close(0u32.into(), b"test complete");
        };
        tokio::join!(serve, run);
        socket.wait_idle().await;
    }).await.unwrap();
}

#[tokio::test]
async fn https_template_carries_socks_and_http_connect_with_routing_and_xudp() {
    timeout(LIMIT, async {
        let key = identity();
        with_object_server(Some(&key), async |addr, objects| {
            let mut stream = template(&format!("https://{NAME}"));
            stream["address"] = json!(addr.ip().to_string());
            stream["port"] = json!(addr.port());
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({
                "alpn":["h3","http/1.1"], "disableSystemRoot":true,
                "certificates":[{"usage":"verify", "certificate":key.cert.pem().lines().collect::<Vec<_>>()}]
            });
            stream["finalmask"] = json!({"quicParams":{"congestion":"reno"}});
            stream["xdriveSettings"]["xmux"] = json!({
                "maxConnections":2, "cMaxReuseTimes":"4-8", "hMaxRequestTimes":80
            });
            let mut config = remote(stream.clone());
            config["inbounds"][0]["port"] = json!(addr.port()); // Already held by the mock.
            config["outbounds"] = json!([{"tag":"deny","protocol":"blackhole"}, {"tag":"direct","protocol":"freedom"}]);
            config["routing"] = json!({"rules":[
                {"inboundTag":["encrypted"],"outboundTag":"direct"}
            ]});
            let remote = runtime(config);
            remote.start().await.unwrap();
            let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut http = inbound("http", "http");
            http["sniffing"] = json!({"enabled":true, "routeOnly":true, "destOverride":["http"]});
            let front = runtime(json!({
                "inbounds":[inbound("socks","socks"), http, {
                    "tag":"udp","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
                    "settings":{"network":"udp","address":"127.0.0.1","port":udp_origin.local_addr().unwrap().port()}
                }],
                "outbounds":[{"protocol":"blackhole"}, tunnel(stream)],
                "routing":{"rules":[
                    {"inboundTag":["http"],"domain":["full:echo.test"],"protocol":["http1"],"outboundTag":"tunnel"},
                    {"inboundTag":["socks","udp"],"outboundTag":"tunnel"}
                ]}
            }));
            front.start().await.unwrap();
            let addresses = front.local_addrs();
            let origin = listener().await;
            let target = origin.local_addr().unwrap();
            let via_socks = async {
                let target = target.to_string().parse().unwrap();
                let (client, reply) = socks_dial(addresses[0].addr, target).await;
                assert_eq!(reply, Socks5ReplyCode::Success);
                let payload = vec![b'a'; 100_003];
                round_trip(client, &payload).await;
            };
            let via_http = async {
                let client = TcpStream::connect(addresses[1].addr).await.unwrap();
                let client = http_connect_stream(client, target).await;
                round_trip(client, b"GET / HTTP/1.1\r\nHost: echo.test\r\n\r\n").await;
                let client = TcpStream::connect(addresses[1].addr).await.unwrap();
                let mut denied = http_connect_stream(client, target).await;
                denied.write_all(b"GET / HTTP/1.1\r\nHost: deny.test\r\n\r\n").await.unwrap();
                assert_eq!(denied.read(&mut [0]).await.unwrap(), 0);
            };
            let via_udp = async {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                client.send_to(b"xdrive XUDP", addresses[2].addr).await.unwrap();
                let mut data = [0; 20];
                let (n, peer) = udp_origin.recv_from(&mut data).await.unwrap();
                udp_origin.send_to(&data[..n], peer).await.unwrap();
                let (n, _) = client.recv_from(&mut data).await.unwrap();
                assert_eq!(&data[..n], b"xdrive XUDP");
            };
            tokio::join!(echo(origin, 2), via_socks, via_http, via_udp);
            {
                let objects = &objects.lock().unwrap().values;
                let ids = objects.keys().filter_map(|key| key.strip_prefix("streams~"))
                    .filter_map(|key| key.split('~').next()).collect::<std::collections::BTreeSet<_>>();
                assert_eq!(ids.len(), 1);
            }
            front.shutdown().await.unwrap();
            remote.shutdown().await.unwrap();
            TcpListener::bind(addresses[0].addr).await.unwrap();
            TcpListener::bind(addresses[1].addr).await.unwrap();
            UdpSocket::bind(addresses[2].addr).await.unwrap();
        }).await;
    }).await.unwrap();
}

#[tokio::test]
async fn s3_mock_vless_round_trip_through_xmux_and_wal_cleanup() {
    timeout(
        Duration::from_secs(25),
        with_object_server(None, async |addr, objects| {
            objects.lock().unwrap().allow_s3 = true;
            let mut stream = storage(json!({
                "service":"s3", "remoteFolder":"prefix", "secrets":["test-key","test-secret"],
                "segmentBytes":65536,"pollIntervalMs":15,"maxPollIntervalMs":50,"holeTimeoutMs":4000,
                "s3":{"endpoint":"http://s3.example.test","bucket":"bucket","region":"test-region"},
                "xmux":{"maxConcurrency":2,"hMaxRequestTimes":"400-600","hKeepAlivePeriod":-1}
            }));
            stream["address"] = json!(addr.ip().to_string());
            stream["port"] = json!(addr.port());
            let server_config = remote(stream.clone());
            let server = runtime(server_config.clone());
            let client = runtime(json!({
                "inbounds":[inbound("front", "socks")], "outbounds":[tunnel(stream)]
            }));
            server.start().await.unwrap();
            client.start().await.unwrap();
            let proxy = client.local_addrs()[0].addr;
            let origin = listener().await;
            let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
            let exercise = futures_util::future::join_all((0..3).map(|i| {
                let target = target.clone();
                async move {
                    let (client, reply) = socks_dial(proxy, target).await;
                    assert_eq!(reply, Socks5ReplyCode::Success);
                    let payload: Vec<u8> = (0..251).cycle().take(180_003 + i * 19).collect();
                    round_trip_large(client, &payload).await;
                }
            }));
            timeout(Duration::from_secs(18), async {
                tokio::join!(echo(origin, 3), exercise)
            })
            .await
            .expect("VLESS transfer over S3");
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
            // Owner cancellation can interrupt END publication on a warm
            // VLESS carrier. A new listener must collect the abandoned WAL.
            let server = runtime(server_config);
            server.start().await.unwrap();
            loop {
                let empty = {
                    let state = objects.lock().unwrap();
                    assert!(state.signed_puts > 16);
                    state.values.is_empty()
                };
                if empty {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
            server.shutdown().await.unwrap();
        }),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn s3_permission_error_reaches_socks_through_resolved_front() {
    timeout(
        LIMIT,
        with_object_server(None, async |addr, objects| {
            let mut stream = storage(json!({
                "service":"s3", "remoteFolder":"prefix", "secrets":["test-key","test-secret"],
                "s3":{"endpoint":"http://s3.example.test","bucket":"bucket","region":"test-region"}
            }));
            stream["sockopt"] = json!({"domainStrategy":"ForceIP"});
            let mut tunnel = tunnel(stream);
            tunnel["settings"]["address"] = json!("front.example.test");
            tunnel["settings"]["port"] = json!(addr.port());
            let front = runtime(json!({
                "inbounds":[inbound("socks","socks")], "outbounds":[tunnel],
                "dns":{"hosts":{"front.example.test":"127.0.0.1"}}
            }));
            front.start().await.unwrap();
            let (_, reply) = socks_dial(
                front.local_addrs()[0].addr,
                "127.0.0.1:9001".parse().unwrap(),
            )
            .await;
            assert_ne!(reply, Socks5ReplyCode::Success);
            assert_eq!(objects.lock().unwrap().signed_puts, 1);
            front.shutdown().await.unwrap();
        }),
    )
    .await
    .unwrap();
}

#[test]
fn xdrive_rejects_plain_vless_non_vless_and_multiple_ports() {
    let stream = template("https://example.test");
    for (field, value, expected) in [
        (
            "settings",
            json!({"decryption":"none","clients":[{"id":ID}]}),
            "decryption",
        ),
        ("protocol", json!("socks"), "only be used by VLESS"),
        ("port", json!("443-444"), "one port"),
    ] {
        let mut config = remote(stream.clone());
        config["inbounds"][0][field] = value;
        let error = Runtime::from_config_value(&ConfigValue::Json(config))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{error}");
    }

    let stream = storage(json!({"service":"local", "remoteFolder":"store"}));
    let mut config = remote(stream);
    config["inbounds"][0]["streamSettings"]["security"] = json!("tls");
    let error = Runtime::from_config_value(&ConfigValue::Json(config))
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("security or socket masks on XDrive local"),
        "{error}"
    );
}

#[test]
fn xdrive_json_and_typed_settings_validation() {
    let stream = storage(json!({
        "service":"s3", "remoteFolder":"prefix", "secrets":["test-key","test-secret","test-token"],
        "s3":{"endpoint":"https://s3.example.test","bucket":"bucket","region":"test-region"}
    }));
    let from_json = |stream: Value| {
        build_config_with_env(&ConfigValue::Json(json!({
            "inbounds":remote(stream.clone())["inbounds"], "outbounds":[tunnel(stream)]
        })))
        .unwrap()
        .config
    };
    let config = from_json(stream.clone());
    let get = |message: &xrustcore_proto::xray::transport::internet::StreamConfig| {
        assert_eq!(message.protocol_name, "xdrive");
        let entry = &message.transport_settings[0];
        assert_eq!(entry.protocol_name, "xdrive");
        entry
            .settings
            .as_ref()
            .unwrap()
            .unpack::<xdrive::Config>()
            .unwrap()
    };
    let receiver = config.inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack::<ReceiverConfig>()
        .unwrap();
    let sender = config.outbound[0]
        .sender_settings
        .as_ref()
        .unwrap()
        .unpack::<SenderConfig>()
        .unwrap();
    let actual = get(receiver.stream_settings.as_ref().unwrap());
    assert_eq!(actual, get(sender.stream_settings.as_ref().unwrap()));
    assert_eq!(actual.remote_folder, "prefix");
    assert_eq!(actual.secrets, ["test-key", "test-secret", "test-token"]);
    assert_eq!(actual.segment_bytes, 8192);
    assert_eq!(actual.flush_interval_ms, 3);
    assert_eq!(actual.poll_interval_ms, 5);
    assert_eq!(actual.max_poll_interval_ms, 20);
    assert_eq!(actual.session_ttl_seconds, 1);
    assert_eq!(actual.concurrency, 4);
    assert_eq!(actual.eager_window_ms, 100);
    assert_eq!(actual.hole_timeout_ms, 1500);
    assert_eq!(
        actual.s3.unwrap(),
        xdrive::S3Config {
            endpoint: "https://s3.example.test".into(),
            region: "test-region".into(),
            bucket: "bucket".into(),
            path_style: true
        }
    );
    let config = build_config_with_env(&ConfigValue::Json(remote(storage(json!({
        "service":"Google Drive", "remoteFolder":"folder",
        "secrets":["client","secret","refresh"]
    })))))
    .unwrap()
    .config;
    Runtime::from_proto(&config).unwrap();
    let receiver = config.inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack::<ReceiverConfig>()
        .unwrap();
    assert_eq!(
        get(receiver.stream_settings.as_ref().unwrap()).service,
        "google-drive"
    );

    for (field, value, expected) in [
        ("service", json!("unknown"), "unknown \"service\""),
        ("secrets", json!(["missing"]), "AccessKeyID"),
        (
            "s3",
            json!({"endpoint":"file:///etc","bucket":"bucket","region":"test-region"}),
            "S3 endpoint",
        ),
    ] {
        let mut bad = stream.clone();
        bad["xdriveSettings"][field] = value;
        let error = Runtime::from_config_value(&ConfigValue::Json(remote(bad)))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{error}");
    }
    let mut bad = template("file:///bad");
    let error = Runtime::from_config_value(&ConfigValue::Json(remote(bad.clone())))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("URL"), "{error}");
    bad = template("https://example.test");
    bad["security"] = json!("tls");
    bad["tlsSettings"] = json!({"alpn":["h3"], "maxVersion":"1.2"});
    let error = Runtime::from_config_value(&ConfigValue::Json(remote(bad)))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("TLS 1.3"), "{error}");

    let mut config = from_json(stream);
    // Protobuf callers also get VLESS policy checks and the default mux.
    let proxy = config.outbound[0].proxy_settings.as_mut().unwrap();
    let mut settings = proxy.unpack::<vless::outbound::Config>().unwrap();
    assert_eq!(settings.multiplex.take().unwrap().max_inner_conns, 128);
    *proxy = TypedMessage::pack(&settings);
    Runtime::from_proto(&config).unwrap();
    let mut sender = sender;
    sender.stream_settings.as_mut().unwrap().transport_settings[0]
        .settings
        .as_mut()
        .unwrap()
        .value = vec![0xff];
    config.outbound[0].sender_settings = Some(TypedMessage::pack(&sender));
    let error = Runtime::from_proto(&config).err().unwrap().to_string();
    assert!(error.contains("xdrive.Config"), "{error}");
}
