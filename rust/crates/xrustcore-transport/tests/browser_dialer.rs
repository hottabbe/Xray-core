use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Error, Message, client::IntoClientRequest, protocol::frame::coding::CloseCode},
};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        common::net::{IpOrDomain, ip_or_domain},
        transport::internet::{SocketConfig, TransportConfig, reality, splithttp, tls, websocket},
    },
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    DialContext, ListenContext, MemoryStreamConfig, SecurityType, StreamAddr, StreamConfig,
    TransportError, TransportRegistry, TransportSettings,
};
use xrustcore_util::{PlatformEnv, Uuid};

#[path = "common/reality.rs"]
mod site;

const LIMIT: Duration = Duration::from_secs(8);
const LOCAL: &str = "127.0.0.1:0";
type Ws = WebSocketStream<TcpStream>;

async fn page(addr: SocketAddr) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut page = String::new();
    tcp.read_to_string(&mut page).await.unwrap();
    assert!(page.starts_with("HTTP/1.1 200"));
    assert!(page.contains("access-control-allow-origin: *"));
    assert!(page.contains("<title>Browser Dialer</title>"));
    assert!(!page.contains("csrfToken"));
    let token = page
        .split_once("/websocket?token=")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    token.parse::<Uuid>().unwrap();
    token.to_owned()
}

async fn browser(addr: SocketAddr, token: &str) -> Ws {
    let tcp = TcpStream::connect(addr).await.unwrap();
    client_async(format!("ws://{addr}/websocket?token={token}"), tcp)
        .await
        .unwrap()
        .0
}

async fn control(registry: &TransportRegistry) -> (SocketAddr, String) {
    let env = PlatformEnv::from_iter([("XRAY_BROWSER_DIALER", LOCAL)]);
    let addr = registry.reload_browser_dialer(&env).await.unwrap().unwrap();
    (addr, page(addr).await)
}

async fn task(ws: &mut Ws) -> Value {
    let data = ws.next().await.unwrap().unwrap().into_text().unwrap();
    serde_json::from_str(&data).unwrap()
}

async fn ok(ws: &mut Ws) {
    ws.send(Message::Text("ok".into())).await.unwrap();
}

async fn disconnected(ws: &mut Ws) {
    assert!(matches!(
        ws.next().await,
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
}

fn dial(address: &str, config: MemoryStreamConfig) -> DialContext {
    DialContext::new(
        address.parse().unwrap(),
        Arc::new(config),
        CancellationToken::new(),
    )
}

fn ws_config(config: websocket::Config) -> MemoryStreamConfig {
    MemoryStreamConfig {
        protocol_name: "websocket".into(),
        transport_settings: Some(TransportSettings::Typed(TypedMessage::pack(&config))),
        ..Default::default()
    }
}

fn xhttp_config(config: splithttp::Config) -> MemoryStreamConfig {
    MemoryStreamConfig {
        protocol_name: "xhttp".into(),
        transport_settings: Some(TransportSettings::Typed(TypedMessage::pack(&config))),
        ..Default::default()
    }
}

#[tokio::test]
async fn authenticated_queue_reload_and_reconnect() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        for suffix in ["", "?token=wrong"] {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let result = client_async(format!("ws://{addr}/websocket{suffix}"), tcp).await;
            assert!(matches!(result, Err(Error::Http(response)) if response.status() == StatusCode::FORBIDDEN));
        }
        let mut stale = browser(addr, &token).await;
        stale.close(None).await.unwrap();
        disconnected(&mut stale).await;
        let mut queued1 = browser(addr, &token).await;
        let mut queued2 = browser(addr, &token).await;
        let mut queued3 = browser(addr, &token).await;
        let env = PlatformEnv::from_iter([("xray.browser.dialer", LOCAL)]);
        assert_eq!(registry.reload_browser_dialer(&env).await.unwrap(), Some(addr));
        assert_eq!(page(addr).await, token);

        let client = async {
            let err = registry.dial(dial("one.test:80", ws_config(Default::default()))).await.err().unwrap();
            assert!(err.to_string().contains("remote handshake failed"));
            let mut active = registry.dial(dial("two.test:80", ws_config(Default::default()))).await.unwrap();
            // Cancel a dial after it gets a task but before the browser acknowledges.
            let cancelled = dial("three.test:80", ws_config(Default::default()));
            let cancel = cancelled.cancel.clone();
            let waiting = async {
                assert!(matches!(registry.dial(cancelled).await, Err(TransportError::Cancelled)));
            };
            let fail = async {
                assert_eq!(task(&mut queued3).await["url"], "ws://three.test/");
                cancel.cancel();
                disconnected(&mut queued3).await;
            };
            tokio::join!(waiting, fail);
            let mut unused = browser(addr, &token).await;
            let disabled = PlatformEnv::from_iter([
                ("xray.browser.dialer", ""), ("XRAY_BROWSER_DIALER", LOCAL),
            ]);
            assert_eq!(registry.reload_browser_dialer(&disabled).await.unwrap(), None);
            assert!(TcpStream::connect(addr).await.is_err());
            disconnected(&mut unused).await;
            active.write_all(b"still open").await.unwrap();
            active.flush().await.unwrap();
        };
        let fake = async {
            assert_eq!(task(&mut queued1).await["url"], "ws://one.test/");
            queued1.send(Message::Text("remote handshake failed".into())).await.unwrap();
            disconnected(&mut queued1).await;
            assert_eq!(task(&mut queued2).await["url"], "ws://two.test/");
            ok(&mut queued2).await;
            assert_eq!(queued2.next().await.unwrap().unwrap().into_data(), b"still open"[..]);
        };
        tokio::join!(client, fake);

        let (new_addr, new_token) = control(&registry).await;
        assert_ne!(new_token, token);
        assert_eq!(registry.browser_dialer_addr().await, Some(new_addr));
        let mut ctx = dial("waiting.test:80", ws_config(Default::default()));
        ctx.timeout = Duration::from_millis(20);
        assert!(matches!(registry.dial(ctx).await, Err(TransportError::TimedOut(_))));
    }).await.unwrap();
}

#[tokio::test]
async fn queue_rejects_the_257th_idle_connection_and_recovers() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        let mut idle = Vec::new();
        for _ in 0..256 {
            idle.push(browser(addr, &token).await);
        }
        let tcp = TcpStream::connect(addr).await.unwrap();
        let result = client_async(format!("ws://{addr}/websocket?token={token}"), tcp).await;
        assert!(matches!(result, Err(Error::Http(response)) if response.status() == StatusCode::SERVICE_UNAVAILABLE));
        let mut closed = idle.pop().unwrap();
        closed.close(None).await.unwrap();
        disconnected(&mut closed).await;
        let _replacement = browser(addr, &token).await;
    }).await.unwrap();
}

#[tokio::test]
async fn deferred_websocket_forwards_messages_early_data_heartbeat_and_close() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        let mut local = browser(addr, &token).await;
        let mut remote = registry
            .listen(ListenContext::new(
                LOCAL.parse().unwrap(),
                Arc::new(ws_config(websocket::Config {
                    path: "/echo".into(),
                    ..Default::default()
                })),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let StreamAddr::Ip(origin) = remote.local_addr().clone() else {
            panic!("expected TCP")
        };

        let fake = async {
            let task = task(&mut local).await;
            assert_eq!(
                task,
                json!({
                    "method": "WS", "url": format!("ws://{origin}/echo?q=one"),
                    "extra": {"protocol": "-_8"}, "streamResponse": true
                })
            );
            let mut req = task["url"].as_str().unwrap().into_client_request().unwrap();
            req.headers_mut()
                .insert(header::SEC_WEBSOCKET_PROTOCOL, "-_8".parse().unwrap());
            let tcp = TcpStream::connect(origin).await.unwrap();
            let (mut upstream, _) = client_async(req, tcp).await.unwrap();
            ok(&mut local).await;
            let mut ping = false;
            loop {
                tokio::select! {
                    inbound = local.next() => match inbound.unwrap().unwrap() {
                        Message::Binary(data) => {
                            assert_eq!(data, b"later"[..]);
                            upstream.send(Message::Binary(data)).await.unwrap();
                        }
                        Message::Ping(data) => {
                            assert!(data.is_empty());
                            ping = true;
                            local.flush().await.unwrap();
                            local.send(Message::Binary(Bytes::from_static(b"!"))).await.unwrap();
                        }
                        Message::Close(frame) => {
                            assert_eq!(frame.unwrap().code, CloseCode::Normal);
                            assert!(ping);
                            upstream.close(None).await.unwrap();
                            return;
                        }
                        msg => panic!("unexpected local message: {msg:?}"),
                    },
                    inbound = upstream.next() => {
                        local.send(inbound.unwrap().unwrap()).await.unwrap();
                    }
                }
            }
        };
        let echo = async {
            let mut stream = remote.accept().await.unwrap();
            let mut data = [0; 7];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"\xfb\xfflater");
            stream.write_all(&data).await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(stream.read(&mut data).await.unwrap(), 0);
        };
        let client = async {
            let mut ctx = dial(
                &origin.to_string(),
                ws_config(websocket::Config {
                    path: "echo?q=one".into(),
                    ed: 2,
                    heartbeat_period: 1,
                    ..Default::default()
                }),
            );
            ctx.dialer_proxy = Some("unavailable".into());
            let mut stream = registry.dial(ctx).await.unwrap();
            assert!(stream.peer_addr().unwrap().is_none());
            assert!(
                timeout(Duration::from_millis(20), stream.read_u8())
                    .await
                    .is_err()
            );
            stream.write_all(b"\xfb\xff").await.unwrap();
            stream.flush().await.unwrap();
            assert!(stream.peer_addr().unwrap().is_some());
            stream.write_all(b"later").await.unwrap();
            stream.flush().await.unwrap();
            let mut data = [0; 8];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"\xfb\xfflater!");
            stream.shutdown().await.unwrap();
        };
        tokio::join!(fake, echo, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn websocket_url_port_and_host_precedence_with_oversize_first_write() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        for (destination, host, sni, expected) in [
            (
                "ignored.test:443",
                "edge.test",
                Some("sni.test"),
                "wss://edge.test/path",
            ),
            (
                "ignored.test:8443",
                "",
                Some("sni.test"),
                "wss://sni.test:8443/path",
            ),
            ("[::1]:80", "", None, "ws://[::1]/path"),
        ] {
            let mut config = ws_config(websocket::Config {
                host: host.into(),
                path: "path".into(),
                ed: 2,
                ..Default::default()
            });
            if let Some(server_name) = sni {
                config.security_type = SecurityType::Tls;
                config.security_settings = Some(TypedMessage::pack(&tls::Config {
                    server_name: server_name.into(),
                    ..Default::default()
                }));
            }
            let mut fake = browser(addr, &token).await;
            let client = async {
                let mut stream = registry.dial(dial(destination, config)).await.unwrap();
                stream.write_all(b"abc").await.unwrap();
                stream.flush().await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            };
            let peer = async {
                assert_eq!(
                    task(&mut fake).await,
                    json!({
                        "method": "WS", "url": expected, "extra": {}, "streamResponse": true
                    })
                );
                ok(&mut fake).await;
                assert_eq!(
                    fake.next().await.unwrap().unwrap(),
                    Message::Binary(Bytes::from_static(b"abc"))
                );
                fake.close(None).await.unwrap();
            };
            tokio::join!(client, peer);
        }
    })
    .await
    .unwrap();
}

fn fixed(value: i32) -> Option<splithttp::RangeConfig> {
    Some(splithttp::RangeConfig {
        from: value,
        to: value,
    })
}

async fn fetch(task: &Value, bytes: Bytes) -> http::Response<hyper::body::Incoming> {
    let uri: http::Uri = task["url"].as_str().unwrap().parse().unwrap();
    let host = uri.authority().unwrap().as_str();
    let tcp = TcpStream::connect(host).await.unwrap();
    let (mut client, connection) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(connection);
    let mut request = http::Request::builder()
        .method(task["method"].as_str().unwrap())
        .uri(uri.path_and_query().unwrap().as_str())
        .header(header::HOST, host)
        .header(header::CONNECTION, "close");
    if let Some(headers) = task["extra"]["headers"].as_object() {
        for (name, value) in headers {
            request = request.header(name, value.as_str().unwrap());
        }
    }
    if let Some(referrer) = task["extra"]["referrer"].as_str() {
        request = request.header(header::REFERER, referrer);
    }
    client
        .send_request(request.body(Full::new(bytes)).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn xhttp_browser_packets_and_download_round_trip_through_http() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        let mut get = browser(addr, &token).await;
        let mut put = browser(addr, &token).await;
        let mut remote = registry
            .listen(ListenContext::new(
                LOCAL.parse().unwrap(),
                Arc::new(xhttp_config(splithttp::Config {
                    path: "/x".into(),
                    x_padding_bytes: fixed(5),
                    ..Default::default()
                })),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let StreamAddr::Ip(origin) = remote.local_addr().clone() else {
            panic!("expected TCP")
        };

        let get_task = async {
            let task = task(&mut get).await;
            assert_eq!(task["method"], "GET");
            assert_eq!(task["streamResponse"], true);
            assert!(
                task["url"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("http://{origin}/x/"))
            );
            assert_eq!(
                task["extra"]["referrer"],
                format!("http://{origin}/x/?x_padding=XXXXX")
            );
            assert!(task["extra"]["headers"]["Referer"].is_null());
            ok(&mut get).await;
            let mut response = fetch(&task, Bytes::new()).await;
            assert_eq!(response.status(), StatusCode::OK);
            while let Some(frame) = response.body_mut().frame().await {
                if let Ok(data) = frame.unwrap().into_data() {
                    get.send(Message::Binary(data)).await.unwrap();
                }
            }
            get.close(None).await.unwrap();
        };
        let put_task = async {
            let task = task(&mut put).await;
            assert_eq!(task["method"], "PUT");
            assert_eq!(task["streamResponse"], false);
            assert!(task["url"].as_str().unwrap().ends_with("/0?q=one"));
            assert_eq!(task["extra"]["headers"]["X-Custom"], "value");
            ok(&mut put).await;
            let data = put.next().await.unwrap().unwrap().into_data();
            assert_eq!(data, b"packet"[..]);
            let response = fetch(&task, data).await;
            assert_eq!(response.status(), StatusCode::OK);
            ok(&mut put).await;
        };
        let echo = async {
            let mut stream = remote.accept().await.unwrap();
            let mut bytes = [0; 6];
            stream.read_exact(&mut bytes).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let client = async {
            let mut ctx = dial(
                &origin.to_string(),
                xhttp_config(splithttp::Config {
                    path: "/x?q=one".into(),
                    x_padding_bytes: fixed(5),
                    uplink_http_method: "PUT".into(),
                    headers: [("x-custom".into(), "value".into())].into(),
                    ..Default::default()
                }),
            );
            ctx.dialer_proxy = Some("unavailable".into());
            let mut stream = registry.dial(ctx).await.unwrap();
            stream.write_all(b"packet").await.unwrap();
            stream.flush().await.unwrap();
            let mut echo = Vec::new();
            stream.read_to_end(&mut echo).await.unwrap();
            assert_eq!(echo, b"packet");
        };
        tokio::join!(get_task, put_task, echo, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_download_settings_and_h3_use_independent_browser_requests() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        let mut get = browser(addr, &token).await;
        let mut upload = browser(addr, &token).await;
        let down = splithttp::Config {
            path: "/get?q=edge".into(),
            host: "edge.test".into(),
            session_id_placement: "cookie".into(),
            session_id_key: "sid".into(),
            x_padding_bytes: fixed(7),
            headers: [
                ("User-Agent".into(), "custom-agent".into()),
                ("Cookie".into(), "dup=one; dup=\"two\"".into()),
            ]
            .into(),
            ..Default::default()
        };
        let tls = TypedMessage::pack(&tls::Config {
            server_name: "unused-sni.test".into(),
            next_protocol: vec!["h3".into()],
            ..Default::default()
        });
        let down = StreamConfig {
            protocol_name: "splithttp".into(),
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Domain("unresolved.test".into())),
            }),
            port: 8443,
            security_type: tls.r#type.clone(),
            security_settings: vec![tls],
            transport_settings: vec![TransportConfig {
                protocol_name: "splithttp".into(),
                settings: Some(TypedMessage::pack(&down)),
            }],
            socket_settings: Some(SocketConfig {
                dialer_proxy: "ignored".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let config = xhttp_config(splithttp::Config {
            mode: "packet-up".into(),
            path: "/put?q=upload".into(),
            uplink_data_placement: "cookie".into(),
            session_id_length: fixed(12),
            session_id_table: "hex".into(),
            download_settings: Some(down),
            ..Default::default()
        });
        let client = async {
            let mut ctx = dial("primary.test:80", config);
            ctx.source_ip = Some("192.0.2.1".parse().unwrap());
            let mut stream = registry.dial(ctx).await.unwrap();
            stream.write_all(b"payload").await.unwrap();
            assert!(
                stream
                    .flush()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("packet rejected")
            );
        };
        let fake = async {
            let download = task(&mut get).await;
            assert_eq!(download["url"], "https://edge.test:8443/get/?q=edge");
            assert_eq!(
                download["extra"]["referrer"],
                "https://edge.test:8443/get/?x_padding=XXXXXXX"
            );
            assert_eq!(download["extra"]["headers"]["User-Agent"], "custom-agent");
            assert_eq!(download["extra"]["cookies"]["dup"], "two");
            let id = download["extra"]["cookies"]["sid"].as_str().unwrap();
            assert_eq!(id.len(), 12);
            ok(&mut get).await;
            let post = task(&mut upload).await;
            assert_eq!(post["method"], "POST");
            assert_eq!(
                post["url"],
                format!("http://primary.test/put/{id}/0?q=upload")
            );
            assert_eq!(post["extra"]["cookies"]["x_data_0"], "cGF5bG9hZA");
            assert_eq!(post["streamResponse"], false);
            ok(&mut upload).await;
            assert_eq!(
                upload.next().await.unwrap().unwrap(),
                Message::Binary(Bytes::new())
            );
            upload
                .send(Message::Text("packet rejected".into()))
                .await
                .unwrap();
            disconnected(&mut upload).await;
            disconnected(&mut get).await;
        };
        tokio::join!(client, fake);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_stream_one_is_duplex_and_waits_for_browser_credit() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        let mut peer = browser(addr, &token).await;
        let config = xhttp_config(splithttp::Config {
            host: "[::1]:8443".into(),
            mode: "stream-one".into(),
            path: "/duplex?q=test".into(),
            uplink_http_method: "PUT".into(),
            ..Default::default()
        });
        let (read_response, consumed) = tokio::sync::oneshot::channel();
        let client = async {
            let mut stream = registry
                .dial(dial("upload.test:8080", config))
                .await
                .unwrap();
            stream.write_all(b"first").await.unwrap();
            let mut output = [0; 5];
            // Read a response while the request is still open and its first
            // chunk has not been acknowledged.
            stream.read_exact(&mut output).await.unwrap();
            assert_eq!(&output, b"reply");
            {
                let mut flush = std::pin::pin!(stream.flush());
                tokio::select! {
                    biased;
                    result = &mut flush => panic!("write flushed before acknowledgement: {result:?}"),
                    () = async {} => {}
                }
                read_response.send(()).unwrap();
                flush.await.unwrap();
            }
            stream.shutdown().await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 42);
            assert_eq!(stream.read(&mut output).await.unwrap(), 0);
        };
        let fake = async {
            let job = task(&mut peer).await;
            assert_eq!(job["method"], "PUT");
            assert_eq!(job["url"], "http://[::1]:8443/duplex/?q=test");
            assert_eq!(job["extra"]["headers"]["Content-Type"], "application/grpc");
            assert_eq!(job["streamRequest"], true);
            assert_eq!(job["streamResponse"], true);
            ok(&mut peer).await;
            let first = peer.next().await.unwrap().unwrap();
            let second = peer.next().await.unwrap().unwrap();
            let (upload, pull) = if first.is_binary() {
                (first, second)
            } else {
                (second, first)
            };
            assert_eq!(upload, Message::Binary(Bytes::from_static(b"first")));
            assert_eq!(pull, Message::Text("pull".into()));
            peer.send(Message::Binary(Bytes::from_static(b"reply")))
                .await
                .unwrap();
            consumed.await.unwrap();
            peer.send(Message::Text("ack".into())).await.unwrap();
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::Text("end".into())
            );
            peer.send(Message::Text("ack".into())).await.unwrap();
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::Text("pull".into())
            );
            peer.send(Message::Binary(Bytes::from_static(&[42])))
                .await
                .unwrap();
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::Text("pull".into())
            );
            peer.send(Message::Text("end".into())).await.unwrap();
            disconnected(&mut peer).await;
        };
        tokio::join!(client, fake);
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn xhttp_browser_rejects_unix_instead_of_dialing_the_http_host() {
    let registry = TransportRegistry::new();
    let _ = control(&registry).await;
    let config = xhttp_config(splithttp::Config {
        host: "edge.test".into(),
        ..Default::default()
    });
    let error = registry
        .dial(dial("unix:/unused/xhttp.sock", config))
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("cannot dial a Unix socket"));
}

#[tokio::test]
async fn xhttp_stream_up_links_get_and_upload_and_propagates_browser_errors() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        let mut get = browser(addr, &token).await;
        let mut post = browser(addr, &token).await;
        let config = xhttp_config(splithttp::Config {
            mode: "stream-up".into(),
            path: "/split".into(),
            session_id_placement: "header".into(),
            ..Default::default()
        });
        let client = async {
            let mut stream = registry
                .dial(dial("[2001:db8::1]:8080", config))
                .await
                .unwrap();
            stream.write_all(b"upload").await.unwrap();
            assert!(
                stream
                    .flush()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("HTTP status 403")
            );
            assert!(
                stream
                    .read_u8()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("HTTP status 403")
            );
        };
        let fake = async {
            let download = task(&mut get).await;
            assert_eq!(download["url"], "http://[2001:db8::1]:8080/split/");
            assert!(download["streamRequest"].is_null());
            ok(&mut get).await;
            let upload = task(&mut post).await;
            assert_eq!(upload["url"], download["url"]);
            assert_eq!(
                upload["extra"]["headers"]["X-Session"],
                download["extra"]["headers"]["X-Session"]
            );
            assert_eq!(upload["streamRequest"], true);
            assert_eq!(upload["streamResponse"], false);
            ok(&mut post).await;
            assert_eq!(
                post.next().await.unwrap().unwrap(),
                Message::Binary(Bytes::from_static(b"upload"))
            );
            post.send(Message::Text("error: HTTP status 403".into()))
                .await
                .unwrap();
            disconnected(&mut post).await;
            disconnected(&mut get).await;
        };
        tokio::join!(client, fake);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires Node 22+ for the served-page WebSocket/Fetch probe"]
async fn xhttp_stream_up_round_trips_through_the_served_browser_page() {
    xhttp_stream_round_trip("stream-up", "page_probe.mjs").await;
}

#[tokio::test]
#[ignore = "requires Node 22+ for the HTTP/2 duplex WebSocket bridge"]
async fn xhttp_stream_one_round_trips_through_duplex_bridge() {
    xhttp_stream_round_trip("stream-one", "duplex_probe.mjs").await;
}

async fn xhttp_stream_round_trip(mode: &str, probe: &str) {
    use std::{path::Path, process::Stdio};
    use tokio::process::Command;

    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, _) = control(&registry).await;
        let mut browser = Command::new("node");
        let _browser = browser
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/browser_dialer")
                    .join(probe),
            )
            .arg(format!("http://{addr}/"))
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let config = splithttp::Config {
            path: "/browser".into(),
            x_padding_bytes: fixed(5),
            sc_stream_up_server_secs: fixed(-1),
            ..Default::default()
        };
        let mut remote = registry
            .listen(ListenContext::new(
                LOCAL.parse().unwrap(),
                Arc::new(xhttp_config(config.clone())),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let StreamAddr::Ip(origin) = remote.local_addr().clone() else {
            panic!("expected TCP")
        };
        let echo = async {
            let mut stream = remote.accept().await.unwrap();
            let mut payload = vec![0; 128 * 1024 + 17];
            stream.read_exact(&mut payload).await.unwrap();
            assert!(payload.iter().all(|&b| b == 42));
            stream.write_all(b"before FIN").await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 7);
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            stream.write_all(b"after FIN").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let client = async {
            let mut stream = registry
                .dial(dial(
                    &origin.to_string(),
                    xhttp_config(splithttp::Config {
                        mode: mode.into(),
                        ..config
                    }),
                ))
                .await
                .unwrap();
            stream.write_all(&vec![42; 128 * 1024 + 17]).await.unwrap();
            stream.flush().await.unwrap();
            let mut before = [0; 10];
            stream.read_exact(&mut before).await.unwrap();
            assert_eq!(&before, b"before FIN");
            stream.write_u8(7).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"after FIN");
        };
        tokio::join!(client, echo);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_streaming_cancellation_interrupts_pending_ack() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let (addr, token) = control(&registry).await;
        let mut peer = browser(addr, &token).await;
        let ctx = dial(
            "browser.test:80",
            xhttp_config(splithttp::Config {
                mode: "stream-one".into(),
                ..Default::default()
            }),
        );
        let cancellation = ctx.cancel.clone();
        let client = async {
            let mut stream = registry.dial(ctx).await.unwrap();
            stream.write_u8(5).await.unwrap();
            assert!(stream.flush().await.is_err());
        };
        let fake = async {
            assert_eq!(task(&mut peer).await["streamRequest"], true);
            ok(&mut peer).await;
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::Binary(Bytes::from_static(&[5]))
            );
            cancellation.cancel();
            disconnected(&mut peer).await;
        };
        tokio::join!(client, fake);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_reality_remains_direct_with_browser_dialer_enabled() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let _ = control(&registry).await;
        let fallback = TcpListener::bind(LOCAL).await.unwrap();
        let server_name = "reality.test";
        let key = [7; 32];
        let reality = xrustcore_tls::RealityServerConfig::new(
            fallback.local_addr().unwrap().to_string(),
            vec![server_name.into()],
            key,
            vec![[0; 8]],
        );
        let mut server = xhttp_config(splithttp::Config::default());
        server.security_type = SecurityType::Reality;
        server.security_settings = Some(TypedMessage::pack(&reality::Config {
            r#type: "tcp".into(),
            dest: reality.dest.clone(),
            server_names: reality.server_names.clone(),
            private_key: key.to_vec(),
            short_ids: vec![vec![0; 8]],
            ..Default::default()
        }));
        let mut remote = registry
            .listen(ListenContext::new(
                LOCAL.parse().unwrap(),
                Arc::new(server),
                CancellationToken::new(),
            ))
            .await
            .unwrap();
        let StreamAddr::Ip(origin) = remote.local_addr().clone() else {
            panic!("expected TCP")
        };
        let mut client = xhttp_config(splithttp::Config::default());
        client.security_type = SecurityType::Reality;
        client.security_settings = Some(TypedMessage::pack(&reality::Config {
            public_key: reality.public_key().to_vec(),
            server_name: server_name.into(),
            ..Default::default()
        }));
        let client = async {
            let mut stream = registry
                .dial(dial(&origin.to_string(), client))
                .await
                .unwrap();
            stream.write_u8(42).await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 42);
        };
        let remote = async {
            let mut stream = remote.accept().await.unwrap();
            let byte = stream.read_u8().await.unwrap();
            stream.write_u8(byte).await.unwrap();
            stream.flush().await.unwrap();
        };
        let target = async {
            loop {
                site::target(fallback.accept().await.unwrap().0).await;
            }
        };
        tokio::select! {
            () = async { tokio::join!(client, remote); } => {}
            () = target => unreachable!(),
        }
    })
    .await
    .unwrap();
}
