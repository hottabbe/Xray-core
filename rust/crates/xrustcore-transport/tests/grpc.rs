use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, Version};
use rcgen::generate_simple_self_signed;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xrustcore_proto::{
    Message, TypedMessage,
    xray::transport::internet::{
        SocketConfig, TransportConfig,
        grpc::encoding::{Config, MultiHunk},
        tls,
    },
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamConfig, TransportError, TransportRegistry, TransportSettings, tls::TlsVersion,
};

const LIMIT: Duration = Duration::from_secs(10);

fn config(c: Config) -> MemoryStreamConfig {
    let settings = TypedMessage::pack(&c);
    assert_eq!(
        settings.r#type,
        "xray.transport.internet.grpc.encoding.Config"
    );
    MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "grpc".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "grpc".into(),
            settings: Some(settings),
        }],
        ..Default::default()
    })
    .unwrap()
}

fn custom(name: &str, multi: bool) -> MemoryStreamConfig {
    config(Config {
        service_name: name.into(),
        multi_mode: multi,
        ..Default::default()
    })
}

fn tcp(addr: &StreamAddr) -> SocketAddr {
    match addr {
        StreamAddr::Ip(ip) => *ip,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected TCP"),
    }
}

fn bind(memory: MemoryStreamConfig) -> ListenContext {
    ListenContext::new(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    )
}

fn dial(addr: SocketAddr, memory: MemoryStreamConfig) -> DialContext {
    DialContext::new(
        addr.to_string().parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    )
}

async fn listen(config: MemoryStreamConfig) -> Box<dyn Listener> {
    TransportRegistry::new().listen(bind(config)).await.unwrap()
}

async fn echo(client: BoxStream, server: BoxStream, seed: u8) {
    let payload: Vec<u8> = (0..=255)
        .cycle()
        .skip(seed as usize)
        .take(1_100_103)
        .collect();
    let (mut client_read, mut client_write) = client.split();
    let (mut server_read, mut server_write) = server.split();
    let mut result = Vec::new();
    let send = async {
        client_write.write_all(&payload).await.unwrap();
        client_write.flush().await.unwrap();
        client_write.shutdown().await.unwrap();
        assert!(client_write.write_u8(0).await.is_err());
    };
    let relay = async {
        let n = tokio::io::copy(&mut server_read, &mut server_write)
            .await
            .unwrap();
        assert_eq!(n, payload.len() as u64);
        server_write.write_all(b"tail").await.unwrap();
        server_write.shutdown().await.unwrap();
    };
    let (_, _, read) = tokio::join!(send, relay, client_read.read_to_end(&mut result));
    read.unwrap();
    assert_eq!(result.len(), payload.len() + 4);
    assert_eq!(result.split_at(payload.len()), (&payload[..], &b"tail"[..]));
}

#[tokio::test]
async fn h2c_large_bidi_and_half_close_on_both_custom_methods() {
    timeout(LIMIT, async {
        let mut listener = listen(custom("/my/🍉/one|many", false)).await;
        let addr = tcp(listener.local_addr());
        for (path, multi) in [("/my/🍉/one", false), ("/my/🍉/many", true)] {
            let registry = TransportRegistry::new();
            let client = registry
                .dial(dial(addr, custom(path, multi)))
                .await
                .unwrap();
            let server = listener.accept().await.unwrap();
            assert!(client.tls_info().is_none());
            assert_eq!(tcp(&client.peer_addr().unwrap().unwrap()), addr);
            assert_eq!(tcp(&server.local_addr().unwrap().unwrap()), addr);
            assert_eq!(
                tcp(&server.peer_addr().unwrap().unwrap()),
                tcp(&client.local_addr().unwrap().unwrap())
            );
            echo(client, server, 17).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_rpcs_share_one_connection_separate_dialers_do_not() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let mut server = custom("🍉", false);
        let original = cfg!(any(target_os = "linux", target_os = "android"));
        if original {
            use xrustcore_proto::xray::transport::internet::socket_config::TProxyMode;
            server.sockopt = Some(SocketConfig {
                tproxy: TProxyMode::TProxy.into(),
                receive_original_dest_address: true,
                ..Default::default()
            });
        }
        let mut listener = listen(server).await;
        let addr = tcp(listener.local_addr());
        let ctx = dial(addr, custom("🍉", true));
        let (a, b) =
            tokio::try_join!(registry.dial(ctx.clone()), registry.dial(ctx.clone())).unwrap();
        let a_peer = listener.accept().await.unwrap();
        let b_peer = listener.accept().await.unwrap();
        let c = registry.dial(dial(addr, custom("🍉", true))).await.unwrap();
        let c_peer = listener.accept().await.unwrap();
        for peer in [&a_peer, &b_peer, &c_peer] {
            assert_eq!(
                peer.original_destination(),
                original.then(|| addr.to_string().parse().unwrap())
            );
        }
        let local = |s: &BoxStream| tcp(&s.local_addr().unwrap().unwrap());
        assert_eq!(local(&a), local(&b));
        assert_ne!(local(&a), local(&c));
        drop(listener); // GOAWAY may not kill an accepted RPC
        tokio::join!(echo(a, a_peer, 1), echo(b, b_peer, 2), echo(c, c_peer, 3));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_one_rpc_leaves_siblings_and_the_channel_usable() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let mut listener = listen(custom("", false)).await;
        let mut ctx = dial(tcp(listener.local_addr()), custom("", false));
        let mut a = registry.dial(ctx.clone()).await.unwrap();
        let mut server = listener.accept().await.unwrap();
        ctx.cancel.cancel();
        assert_eq!(
            a.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(server.read_u8().await.is_err());
        ctx.cancel = CancellationToken::new();
        let mut b = registry.dial(ctx).await.unwrap();
        assert_eq!(
            tcp(&b.local_addr().unwrap().unwrap()),
            tcp(&a.local_addr().unwrap().unwrap())
        );
        let mut peer = listener.accept().await.unwrap();
        b.write_all(b"b").await.unwrap();
        b.flush().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'b');
    })
    .await
    .unwrap();
}

fn secured(tls: tls::Config) -> MemoryStreamConfig {
    let mut c = custom("🍉", false);
    c.security_type = SecurityType::Tls;
    c.security_settings = Some(TypedMessage::pack(&tls));
    c
}

#[tokio::test]
async fn tls_12_and_13_explicit_ca_sni_and_h2_alpn() {
    timeout(LIMIT, async {
        let pair = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        for (version, expected) in [("1.2", TlsVersion::Tls12), ("1.3", TlsVersion::Tls13)] {
            let mut listener = listen(secured(tls::Config {
                certificate: vec![tls::Certificate {
                    certificate: pair.cert.pem().into_bytes(),
                    key: pair.signing_key.serialize_pem().into_bytes(),
                    ..Default::default()
                }],
                min_version: version.into(),
                max_version: version.into(),
                ..Default::default()
            }))
            .await;
            let addr = tcp(listener.local_addr());
            let mut tls = tls::Config {
                server_name: "loop.test".into(),
                disable_system_root: true,
                next_protocol: vec!["http/1.1".into(), "h2".into()],
                ..Default::default()
            };
            let registry = TransportRegistry::new();
            let result = registry.dial(dial(addr, secured(tls.clone()))).await;
            assert!(matches!(result, Err(TransportError::TlsHandshake(_))));
            assert!(matches!(
                listener.accept().await,
                Err(TransportError::TlsHandshake(_))
            ));
            tls.certificate.push(tls::Certificate {
                certificate: pair.cert.der().to_vec(),
                usage: tls::certificate::Usage::AuthorityVerify.into(),
                ..Default::default()
            });
            let client = registry.dial(dial(addr, secured(tls))).await.unwrap();
            let peer = listener.accept().await.unwrap();
            assert_eq!(client.tls_info().unwrap().version, expected);
            assert_eq!(client.tls_info().unwrap().alpn, Some(&b"h2"[..]));
            assert_eq!(peer.tls_info().unwrap().server_name, Some("loop.test"));
            echo(client, peer, 42).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_settings_rejected_before_binding_or_dialing() {
    let registry = TransportRegistry::new();
    for settings in [
        TypedMessage {
            r#type: "xray.transport.internet.grpc.Config".into(),
            value: vec![],
        },
        TypedMessage {
            r#type: "xray.transport.internet.grpc.encoding.Config".into(),
            value: vec![0x12, 4, 1],
        },
        TypedMessage::pack(&Config {
            authority: "bad host".into(),
            ..Default::default()
        }),
        TypedMessage::pack(&Config {
            user_agent: "bad\r\nua".into(),
            ..Default::default()
        }),
    ] {
        let mut c = custom("", false);
        c.transport_settings = Some(TransportSettings::Typed(settings));
        assert!(matches!(
            registry
                .dial(dial("127.0.0.1:0".parse().unwrap(), c.clone()))
                .await,
            Err(TransportError::TypedMessage(_) | TransportError::InvalidConfig(_))
        ));
        assert!(matches!(
            registry.listen(bind(c)).await,
            Err(TransportError::TypedMessage(_) | TransportError::InvalidConfig(_))
        ));
    }
}

#[tokio::test]
async fn silent_preface_deadlines_and_listener_cancellation() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        let raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut ctx = dial(raw.local_addr().unwrap(), custom("", false));
        ctx.timeout = Duration::from_millis(100);
        assert!(matches!(
            registry.dial(ctx.clone()).await,
            Err(TransportError::TimedOut(_))
        ));
        ctx.cancel.cancel();
        assert!(matches!(
            registry.dial(ctx).await,
            Err(TransportError::Cancelled)
        ));

        let mut ctx = bind(custom("", false));
        ctx.handshake_timeout = Duration::from_millis(100);
        let cancel = ctx.cancel.clone();
        let mut listener = registry.listen(ctx).await.unwrap();
        let addr = tcp(listener.local_addr());
        let _silent = TcpStream::connect(addr).await.unwrap();
        let mut active = registry.dial(dial(addr, custom("", false))).await.unwrap();
        let mut peer = listener.accept().await.unwrap();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::TimedOut(_))
        ));
        cancel.cancel();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::Cancelled)
        ));
        active.write_u8(17).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 17);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unknown_method_is_a_trailers_only_unimplemented_error() {
    timeout(LIMIT, async {
        let listener = listen(custom("service", true)).await;
        let addr = tcp(listener.local_addr());
        let mut client = TransportRegistry::new()
            .dial(dial(addr, custom("/service/Unknown", false)))
            .await
            .unwrap();
        let error = client.read_u8().await.unwrap_err();
        assert!(matches!(
            error.get_ref().unwrap().downcast_ref::<TransportError>(),
            Some(TransportError::GrpcStatus { code: 12, .. })
        ));
    })
    .await
    .unwrap();
}

async fn h2_peer(addr: SocketAddr) -> h2::client::SendRequest<Bytes> {
    let (sender, connection) = h2::client::handshake(TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    tokio::spawn(connection);
    sender
}

fn request(path: &str) -> Request<()> {
    Request::post(format!("http://example.test{path}"))
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap()
}

async fn read_body(body: &mut h2::RecvStream) -> Vec<u8> {
    let mut wire = vec![];
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        body.flow_control().release_capacity(data.len()).unwrap();
        wire.extend_from_slice(&data);
    }
    wire
}

#[tokio::test]
async fn server_accepts_fragmented_and_coalesced_multihunks_and_trusts_only_marked_xff() {
    timeout(LIMIT, async {
        let mut memory = custom("/hello /world!/a|b", false);
        memory.sockopt = Some(SocketConfig {
            trusted_x_forwarded_for: vec!["X-Trusted-CDN".into()],
            ..Default::default()
        });
        let mut listener = listen(memory).await;
        let mut sender = h2_peer(tcp(listener.local_addr())).await;
        for trusted in [true, false] {
            let mut req = request("/hello%20/world%21/b");
            req.headers_mut().insert(
                "x-forwarded-for",
                HeaderValue::from_static("192.0.2.1, 192.0.2.2"),
            );
            if trusted {
                req.headers_mut()
                    .insert("x-trusted-cdn", HeaderValue::from_static("1"));
            }
            sender = sender.ready().await.unwrap();
            let (response, mut send) = sender.send_request(req, false).unwrap();
            let mut server = listener.accept().await.unwrap();
            let peer = tcp(&server.peer_addr().unwrap().unwrap());
            if trusted {
                assert_eq!(peer, "192.0.2.1:0".parse().unwrap());
            } else {
                assert!(peer.ip().is_loopback());
            }
            // Empty message, ["ab", "", "cd"] and ["e"] crossing DATA boundaries.
            for part in [
                &b"\0\0"[..],
                b"\0\0\0\0\0\0\0\x0a\x0a\x02a",
                b"b\x0a\0\x0a\x02cd",
            ] {
                send.send_data(Bytes::from_static(part), false).unwrap();
            }
            send.send_data(Bytes::from_static(b"\0\0\0\0\x03\x0a\x01e"), true)
                .unwrap();
            let mut received = vec![];
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"abcde");
            server.write_all(b"pong").await.unwrap();
            server.shutdown().await.unwrap();
            let mut res = response.await.unwrap();
            assert_eq!(res.headers()["content-type"], "application/grpc");
            assert_eq!(read_body(res.body_mut()).await, b"\0\0\0\0\x06\x0a\x04pong");
            assert_eq!(
                res.body_mut().trailers().await.unwrap().unwrap()["grpc-status"],
                "0"
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_rejects_bad_headers_and_frames_without_losing_other_rpcs() {
    timeout(LIMIT, async {
        let mut listener = listen(custom("", false)).await;
        let mut sender = h2_peer(tcp(listener.local_addr())).await;
        for (field, code) in [("te", 400), ("content-type", 415), ("method", 405)] {
            let mut req = request("//Tun");
            if field == "method" {
                *req.method_mut() = http::Method::GET;
            } else {
                req.headers_mut().remove(field);
            }
            sender = sender.ready().await.unwrap();
            let (response, _) = sender.send_request(req, true).unwrap();
            assert_eq!(response.await.unwrap().status(), code);
        }
        for (part, kind, status) in [
            (&b"\0\0\0"[..], io::ErrorKind::UnexpectedEof, "13"),
            (b"\0\0\0\0\x03\x0a\x01", io::ErrorKind::UnexpectedEof, "13"),
            (b"\x01\0\0\0\0", io::ErrorKind::InvalidData, "13"),
            (b"\0\0\x40\0\x01", io::ErrorKind::InvalidData, "8"),
            (b"\0\0\0\0\x01\x0a", io::ErrorKind::InvalidData, "13"),
        ] {
            sender = sender.ready().await.unwrap();
            let (response, mut send) = sender.send_request(request("//Tun"), false).unwrap();
            send.send_data(Bytes::from_static(part), true).unwrap();
            let mut peer = listener.accept().await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap_err().kind(), kind);
            assert!(peer.read_u8().await.is_err());
            let mut body = response.await.unwrap().into_body();
            assert!(read_body(&mut body).await.is_empty());
            assert_eq!(
                body.trailers().await.unwrap().unwrap()["grpc-status"],
                status
            );
        }
    })
    .await
    .unwrap();
}

async fn accept_request(
    listener: &TcpListener,
) -> (Request<h2::RecvStream>, h2::server::SendResponse<Bytes>) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut conn = h2::server::handshake(socket).await.unwrap();
    let req = conn.accept().await.unwrap().unwrap();
    tokio::spawn(async move { while conn.accept().await.is_some() {} });
    req
}

fn response() -> Response<()> {
    Response::builder()
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc+proto")
        .body(())
        .unwrap()
}

#[tokio::test]
async fn client_wire_paths_headers_payload_and_error_trailers() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for (name, path, multi) in [
            ("hello/world!", "/hello%2Fworld%21/Tun", false),
            ("🍉", "/%F0%9F%8D%89/TunMulti", true),
            ("/foo", "//foo", false),
            ("/hi /path/a|b%", "/hi%20/path/b%25", true),
            ("", "//Tun", false),
        ] {
            let ctx = dial(addr, config(Config {
                authority: "edge.test:1443".into(), service_name: name.into(),
                multi_mode: multi, user_agent: "wire/1".into(), ..Default::default()
            }));
            let registry = TransportRegistry::new();
            let (client, (mut req, mut respond)) = tokio::join!(registry.dial(ctx), accept_request(&listener));
            let mut client = client.unwrap();
            assert_eq!(req.version(), Version::HTTP_2);
            assert_eq!(req.method(), "POST");
            assert_eq!(req.uri().path(), path);
            assert_eq!(req.uri().authority().unwrap(), "edge.test:1443");
            assert_eq!(req.headers()["te"], "trailers");
            assert_eq!(req.headers()["user-agent"], "wire/1");
            assert_eq!(req.headers()["content-type"], "application/grpc");
            let payload = vec![37; if multi { 9000 } else { 4 }];
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let wire = read_body(req.body_mut()).await;
            if multi {
                assert_eq!(&wire[..5], b"\0\0\0\x23\x2e"); // 9000 + two tags and two lengths
                let chunks = MultiHunk::decode(&wire[5..]).unwrap().data;
                assert_eq!(chunks.len(), 2);
                assert_eq!(chunks[0].len(), 8192);
                assert_eq!(chunks.concat(), payload);
            } else {
                assert_eq!(wire, b"\0\0\0\0\x06\x0a\x04%%%%");
            }
            let mut send = respond.send_response(response(), false).unwrap();
            send.send_data(Bytes::from_static(b"\0\0\0\0\x03\x0a\x01x"), false).unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static("7"));
            trailers.insert("grpc-message", HeaderValue::from_static("permission%20denied"));
            send.send_trailers(trailers).unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'x');
            let error = client.read_u8().await.unwrap_err();
            assert!(matches!(error.get_ref().unwrap().downcast_ref::<TransportError>(),
                Some(TransportError::GrpcStatus { code: 7, message }) if message == "permission denied"));
        }
    }).await.unwrap();
}

#[tokio::test]
async fn missing_status_partial_frame_and_wrong_content_are_not_eof() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = TransportRegistry::new();
        for case in ["missing", "partial", "content-type"] {
            let mut ctx = dial(
                addr,
                config(Config {
                    user_agent: "golang".into(),
                    ..Default::default()
                }),
            );
            ctx.destination.address = "domain.test".parse().unwrap();
            ctx.resolved_addr = Some(addr.ip());
            let (client, (req, mut respond)) =
                tokio::join!(registry.dial(ctx), accept_request(&listener));
            let mut client = client.unwrap();
            assert_eq!(req.uri().authority().unwrap(), "domain.test");
            assert_eq!(req.headers()["user-agent"], "");
            client.shutdown().await.unwrap();
            let mut res = response();
            if case == "content-type" {
                res.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("application/grpc-web"),
                );
                res.headers_mut()
                    .insert("grpc-status", HeaderValue::from_static("0"));
            }
            let mut send = respond.send_response(res, case != "partial").unwrap();
            if case == "partial" {
                send.send_data(Bytes::from_static(b"\0\0\0\0\x03\x0a"), true)
                    .unwrap();
            }
            let err = client.read_u8().await.unwrap_err();
            let expected = if case == "partial" {
                io::ErrorKind::UnexpectedEof
            } else {
                io::ErrorKind::InvalidData
            };
            assert_eq!(err.kind(), expected);
        }
    })
    .await
    .unwrap();
}

// Use a bare h2 peer for SETTINGS and keepalive: an h2 server driver would
// automatically acknowledge every PING, hiding the watchdog behavior.
async fn read_frame(peer: &mut TcpStream) -> (u8, u8, Vec<u8>) {
    let mut header = [0; 9];
    peer.read_exact(&mut header).await.unwrap();
    let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    assert!(len <= 16384);
    let mut payload = vec![0; len];
    peer.read_exact(&mut payload).await.unwrap();
    (header[3], header[4], payload)
}

async fn handshake_peer(listener: &TcpListener) -> TcpStream {
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    let (kind, flags, settings) = read_frame(&mut peer).await;
    assert_eq!((kind, flags), (4, 0));
    assert!(settings.as_chunks::<6>().0.contains(&[0, 4, 0, 2, 0, 0])); // 131072 bytes
    peer.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
    while read_frame(&mut peer).await.0 != 1 {}
    peer
}

async fn elapse(secs: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(secs)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn initial_window_and_permit_without_stream_control_idle_pings() {
    for permit in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let registry = TransportRegistry::new();
        let ctx = dial(
            listener.local_addr().unwrap(),
            config(Config {
                idle_timeout: 2,
                health_check_timeout: 3,
                permit_without_stream: permit,
                initial_windows_size: 131072,
                ..Default::default()
            }),
        );
        let (client, mut peer) = timeout(LIMIT, async {
            tokio::join!(registry.dial(ctx.clone()), handshake_peer(&listener))
        })
        .await
        .unwrap();
        drop(client.unwrap());
        timeout(LIMIT, async { while read_frame(&mut peer).await.0 != 3 {} })
            .await
            .unwrap(); // RST_STREAM
        elapse(5).await; // client minimum = 10 s
        let short = Duration::from_millis(50);
        assert!(timeout(short, read_frame(&mut peer)).await.is_err());
        elapse(6).await;
        if permit {
            let (kind, flags, bytes) = timeout(Duration::from_secs(1), read_frame(&mut peer))
                .await
                .unwrap();
            assert_eq!((kind, flags, bytes.len()), (6, 0, 8));
            elapse(4).await; // no PONG
            assert_eq!(
                timeout(Duration::from_secs(1), peer.read(&mut [0]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            // A dead cached channel must not poison future dials.
            let (next, _peer) = timeout(LIMIT, async {
                tokio::join!(registry.dial(ctx), handshake_peer(&listener))
            })
            .await
            .unwrap();
            assert!(next.is_ok());
        } else {
            assert!(timeout(short, read_frame(&mut peer)).await.is_err());
        }
    }
}

#[tokio::test]
async fn flush_waits_for_window_updates_and_cancelled_dial_releases_its_slot() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let registry = TransportRegistry::new();
        let ctx = dial(listener.local_addr().unwrap(), custom("s", false));
        let (client, (mut req, mut respond, mut channel)) =
            tokio::join!(registry.dial(ctx.clone()), async {
                let socket = listener.accept().await.unwrap().0;
                let mut channel = h2::server::Builder::new()
                    .initial_window_size(8)
                    .max_concurrent_streams(1)
                    .handshake::<_, Bytes>(socket)
                    .await
                    .unwrap();
                let (req, respond) = channel.accept().await.unwrap().unwrap();
                (req, respond, channel)
            });
        let driver = tokio::spawn(async move {
            let (mut req, _response) = channel.accept().await.unwrap().unwrap();
            tokio::select! {
                wire = read_body(req.body_mut()) => wire,
                _ = channel.accept() => panic!("unexpected extra RPC"),
            }
        });
        let mut client = client.unwrap();
        let mut blocked = ctx.clone();
        blocked.timeout = Duration::from_millis(75);
        assert!(matches!(
            registry.dial(blocked).await,
            Err(TransportError::TimedOut(_))
        ));
        client.write_all(&[7; 32]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), client.flush())
                .await
                .is_err()
        );
        let (wire, ()) = tokio::join!(read_body(req.body_mut()), async {
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
        });
        assert_eq!(&wire[7..], &[7; 32]);
        let mut res = response();
        res.headers_mut()
            .insert("grpc-status", HeaderValue::from_static("0"));
        respond.send_response(res, true).unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        let mut third = registry.dial(ctx).await.unwrap();
        third.write_u8(33).await.unwrap();
        third.shutdown().await.unwrap();
        assert_eq!(driver.await.unwrap(), b"\0\0\0\0\x03\x0a\x01!");
    })
    .await
    .unwrap();
}
