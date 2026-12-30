use std::{collections::BTreeMap, convert::Infallible, sync::Mutex, time::Duration};

use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{net::UdpSocket, time::sleep};
use xrustcore_proto::xray::{proxy::vless, transport::internet::xdrive};
use xrustcore_transport::SecurityType;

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
}

async fn object_request(
    objects: Arc<Mutex<Objects>>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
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
        // S3 requests come through a resolved TCP front with their original Host.
        assert_eq!(parts.method, Method::PUT);
        assert_eq!(parts.headers["host"], "s3.example.test");
        assert!(
            parts.headers["authorization"]
                .to_str()
                .unwrap()
                .starts_with("AWS4-HMAC-SHA256 ")
        );
        assert!(path.starts_with("/bucket/prefix/sessions/"));
        objects.signed_puts += 1;
        (StatusCode::FORBIDDEN, Bytes::new())
    };
    Response::builder()
        .status(code)
        .body(Full::new(body))
        .unwrap()
}

async fn with_object_server<T>(
    identity: Option<&rcgen::CertifiedKey<rcgen::KeyPair>>,
    run: impl AsyncFnOnce(std::net::SocketAddr, Arc<Mutex<Objects>>) -> T,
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
    let objects = Arc::new(Mutex::new(Objects::default()));
    let serve = async {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
                stream = listener.accept() => {
                    let stream = stream.unwrap();
                    let objects = objects.clone();
                    connections.spawn(async move {
                        let service = service_fn(|request| async {
                            Ok::<_, Infallible>(object_request(objects.clone(), request).await)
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
    tokio::join!(serve, test).1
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
                "alpn":["http/1.1"], "disableSystemRoot":true,
                "certificates":[{"usage":"verify", "certificate":key.cert.pem().lines().collect::<Vec<_>>()}]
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
    bad["tlsSettings"] = json!({"alpn":["h3"]});
    let error = Runtime::from_config_value(&ConfigValue::Json(remote(bad)))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("XDrive HTTP/3"), "{error}");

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
