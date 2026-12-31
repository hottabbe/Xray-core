use std::{net::SocketAddr, sync::Arc, time::Duration};

use rcgen::generate_simple_self_signed;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{
        TransportConfig,
        splithttp::{Config, RangeConfig, XmuxConfig},
        tls,
    },
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamConfig, TransportError, TransportRegistry, TransportSettings,
};

#[path = "xhttp/download.rs"]
mod download;
#[path = "xhttp/h2_params.rs"]
mod h2_params;
#[path = "xhttp/http3.rs"]
mod http3;
#[path = "common/quic.rs"]
mod peer;

const LIMIT: Duration = Duration::from_secs(10);

fn fixed(n: i32) -> Option<RangeConfig> {
    Some(RangeConfig { from: n, to: n })
}

fn config(mode: &str) -> Config {
    Config {
        mode: mode.into(),
        host: "edge.test".into(),
        path: "tunnel?q=one".into(),
        x_padding_bytes: fixed(5),
        sc_min_posts_interval_ms: fixed(1),
        ..Default::default()
    }
}

fn memory(cfg: Config) -> MemoryStreamConfig {
    let msg = TypedMessage::pack(&cfg);
    assert_eq!(msg.r#type, "xray.transport.internet.splithttp.Config");
    let memory = MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "splithttp".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "xhttp".into(),
            settings: Some(msg),
        }],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(memory.protocol_name, "xhttp");
    memory
}

fn pair(cfg: Config, alpn: &str) -> (MemoryStreamConfig, Arc<MemoryStreamConfig>) {
    let mut server = memory(cfg.clone());
    let mut client = memory(cfg);
    client.protocol_name = "splithttp".into();
    if !alpn.is_empty() {
        let pair = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        server.security_type = SecurityType::Tls;
        server.security_settings = Some(TypedMessage::pack(&tls::Config {
            next_protocol: if alpn == "h3" {
                vec![alpn.into()]
            } else {
                vec![]
            },
            certificate: vec![tls::Certificate {
                certificate: pair.cert.pem().into_bytes(),
                key: pair.signing_key.serialize_pem().into_bytes(),
                ..Default::default()
            }],
            ..Default::default()
        }));
        client.security_type = SecurityType::Tls;
        client.security_settings = Some(TypedMessage::pack(&tls::Config {
            server_name: "loop.test".into(),
            disable_system_root: true,
            next_protocol: vec![alpn.into()],
            certificate: vec![tls::Certificate {
                certificate: pair.cert.der().to_vec(),
                usage: tls::certificate::Usage::AuthorityVerify.into(),
                ..Default::default()
            }],
            ..Default::default()
        }));
    }
    (server, Arc::new(client))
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

async fn listen(server: MemoryStreamConfig) -> Box<dyn Listener> {
    TransportRegistry::new().listen(bind(server)).await.unwrap()
}

fn dial(addr: SocketAddr, client: Arc<MemoryStreamConfig>) -> DialContext {
    DialContext::new(
        addr.to_string().parse().unwrap(),
        client,
        CancellationToken::new(),
    )
}

async fn echo(mut client: BoxStream, mut server: BoxStream, len: usize, packets: bool) {
    let data: Vec<u8> = (0..=255).cycle().take(len).collect();
    // Both sides must be able to write before either has signalled EOF.
    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let mut prefix = [0; 4];
    server.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix, *b"ping");
    server.write_all(b"pong").await.unwrap();
    client.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix, *b"pong");
    let (mut cr, mut cw) = client.split();
    let (sr, mut sw) = server.split();
    let send = async {
        cw.write_all(&data).await.unwrap();
        cw.shutdown().await.unwrap();
        assert!(cw.write_all(b"!").await.is_err());
    };
    let relay = async {
        // Go packet-up has no in-band FIN; a fixed length delimits the request.
        let mut reader = sr.take(if packets { len as u64 } else { u64::MAX });
        assert_eq!(
            tokio::io::copy(&mut reader, &mut sw).await.unwrap(),
            len as u64
        );
        sw.write_all(b"tail").await.unwrap();
        sw.shutdown().await.unwrap();
    };
    let mut result = Vec::new();
    let (_, _, read) = tokio::join!(send, relay, cr.read_to_end(&mut result));
    read.unwrap();
    assert_eq!(result.len(), len + 4);
    assert_eq!(result.split_at(len), (&data[..], &b"tail"[..]));
}

async fn roundtrip(cfg: Config, alpn: &str, len: usize) {
    let packets = !cfg.mode.starts_with("stream-");
    let (server, client) = pair(cfg, alpn);
    let mut listener = listen(server).await;
    let addr = tcp(listener.local_addr());
    let client = TransportRegistry::new()
        .dial(dial(addr, client))
        .await
        .unwrap();
    let server = listener.accept().await.unwrap();
    assert_eq!(tcp(&client.peer_addr().unwrap().unwrap()), addr);
    assert_eq!(tcp(&server.local_addr().unwrap().unwrap()), addr);
    assert_eq!(
        tcp(&client.local_addr().unwrap().unwrap()),
        tcp(&server.peer_addr().unwrap().unwrap())
    );
    if alpn.is_empty() {
        assert!(client.tls_info().is_none());
    } else {
        assert_eq!(client.tls_info().unwrap().alpn, Some(alpn.as_bytes()));
        assert_eq!(server.tls_info().unwrap().server_name, Some("loop.test"));
    }
    echo(client, server, len, packets).await;
    listener.close().await;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn original_destination_follows_the_downlink_carrier() {
    use xrustcore_proto::xray::transport::internet::{SocketConfig, socket_config::TProxyMode};

    timeout(LIMIT, async {
        let sockopt = SocketConfig {
            tproxy: TProxyMode::TProxy.into(),
            receive_original_dest_address: true,
            ..Default::default()
        };
        // A packet-up session can start with a POST on a different physical
        // connection. Only the GET which creates the stream supplies its target.
        let mut ctx = bind(memory(config("packet-up")));
        ctx.bind = "0.0.0.0:0".parse().unwrap();
        Arc::make_mut(&mut ctx.stream_config).sockopt = Some(sockopt.clone());
        let mut listener = TransportRegistry::new().listen(ctx).await.unwrap();
        let port = tcp(listener.local_addr()).port();
        let upload = SocketAddr::from(([127, 0, 0, 1], port));
        let down = SocketAddr::from(([127, 0, 0, 2], port));
        let (status, _) = h1(upload, "POST", "/tunnel/s/0?x_padding=12345", "data").await;
        assert!(status.starts_with("http/1.1 200"));
        let (status, _get) = h1(down, "GET", "/tunnel/s?x_padding=12345", "").await;
        assert!(status.starts_with("http/1.1 200"));
        let accepted = listener.accept().await.unwrap();
        assert_eq!(
            accepted.original_destination(),
            Some(down.to_string().parse().unwrap())
        );
        drop(accepted);
        listener.close().await;

        for (mode, alpn) in [("stream-one", ""), ("packet-up", "h2")] {
            let (mut server, client) = pair(config(mode), alpn);
            server.sockopt = Some(sockopt.clone());
            let mut listener = listen(server).await;
            let addr = tcp(listener.local_addr());
            let registry = TransportRegistry::new();
            for _ in 0..2 {
                let stream = registry.dial(dial(addr, client.clone())).await.unwrap();
                let accepted = listener.accept().await.unwrap();
                assert_eq!(stream.original_destination(), None);
                assert_eq!(
                    accepted.original_destination(),
                    Some(addr.to_string().parse().unwrap())
                );
                echo(stream, accepted, 128, mode == "packet-up").await;
            }
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stream_one_duplex_plain_tls_h1_and_h2() {
    for alpn in ["", "http/1.1", "h2"] {
        timeout(LIMIT, roundtrip(config("stream-one"), alpn, 1_100_103))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn stream_up_duplex_plain_tls_h1_and_h2() {
    for alpn in ["", "http/1.1", "h2"] {
        timeout(LIMIT, roundtrip(config("stream-up"), alpn, 1_100_103))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn packet_up_and_auto_plain_tls_h1_and_h2() {
    for alpn in ["", "http/1.1", "h2"] {
        let mut cfg = config("packet-up");
        cfg.sc_max_each_post_bytes = fixed(60003);
        cfg.sc_max_buffered_posts = 1;
        timeout(LIMIT, roundtrip(cfg, alpn, 1_100_103))
            .await
            .unwrap();
        timeout(LIMIT, roundtrip(Config::default(), alpn, 37))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn placements_methods_and_tokenish_roundtrip() {
    for (meta, seq, pad, data, method) in [
        ("header", "query", "cookie", "body", "OPTIONS"),
        ("cookie", "path", "header", "cookie", "GET"),
        ("path", "cookie", "query", "header", "PUT"),
        ("query", "header", "queryInHeader", "auto", "POST"),
    ] {
        let cfg = Config {
            session_id_placement: meta.into(),
            session_id_key: "id".into(),
            session_id_table: "Base62".into(),
            session_id_length: fixed(20),
            seq_placement: seq.into(),
            x_padding_bytes: fixed(150),
            x_padding_placement: pad.into(),
            x_padding_obfs_mode: true,
            x_padding_header: "X-Pad".into(),
            x_padding_key: "pad".into(),
            x_padding_method: "tokenish".into(),
            uplink_http_method: method.into(),
            uplink_data_placement: data.into(),
            uplink_chunk_size: fixed(119),
            ..config("packet-up")
        };
        for alpn in ["", "h2", "h3"] {
            timeout(LIMIT, roundtrip(cfg.clone(), alpn, 4291))
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn xmux_h2_concurrent_sessions_and_retirement() {
    xmux("h2").await;
}

#[tokio::test]
async fn xmux_h3_concurrent_sessions_and_retirement() {
    xmux("h3").await;
}

async fn xmux(alpn: &str) {
    timeout(LIMIT, async {
        for (limit, expected_reuse) in [
            (
                XmuxConfig {
                    max_connections: fixed(1),
                    ..Default::default()
                },
                true,
            ),
            (
                XmuxConfig {
                    max_concurrency: fixed(1),
                    ..Default::default()
                },
                false,
            ),
            (
                XmuxConfig {
                    c_max_reuse_times: fixed(1),
                    ..Default::default()
                },
                false,
            ),
            (
                XmuxConfig {
                    h_max_request_times: fixed(1),
                    ..Default::default()
                },
                false,
            ),
        ] {
            let cfg = Config {
                xmux: Some(limit),
                ..config("stream-one")
            };
            let (server, client) = pair(cfg, alpn);
            let mut listener = listen(server).await;
            let addr = tcp(listener.local_addr());
            let r = TransportRegistry::new();
            let c1 = r.dial(dial(addr, client.clone())).await.unwrap();
            let c2 = r.dial(dial(addr, client.clone())).await.unwrap();
            let s1 = listener.accept().await.unwrap();
            let s2 = listener.accept().await.unwrap();
            let first = tcp(&s1.peer_addr().unwrap().unwrap());
            let second = tcp(&s2.peer_addr().unwrap().unwrap());
            assert_eq!(first == second, expected_reuse);
            tokio::join!(echo(c1, s1, 200004, false), echo(c2, s2, 302379, false));
            let c3 = r.dial(dial(addr, client)).await.unwrap();
            let s3 = listener.accept().await.unwrap();
            let third = tcp(&s3.peer_addr().unwrap().unwrap());
            if expected_reuse {
                assert_eq!(first, third);
            }
            echo(c3, s3, 5, false).await;
        }
    })
    .await
    .unwrap();
}

async fn headers(socket: &mut BufReader<TcpStream>) -> String {
    let mut text = String::new();
    loop {
        let start = text.len();
        assert_ne!(
            socket.read_line(&mut text).await.unwrap(),
            0,
            "unexpected EOF: {text}"
        );
        if &text[start..] == "\r\n" {
            return text;
        }
    }
}

async fn exchange(addr: SocketAddr, raw: &str) -> (String, BufReader<TcpStream>) {
    let mut s = BufReader::new(TcpStream::connect(addr).await.unwrap());
    s.write_all(raw.as_bytes()).await.unwrap();
    (headers(&mut s).await.to_ascii_lowercase(), s)
}

async fn h1(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
) -> (String, BufReader<TcpStream>) {
    exchange(
        addr,
        &format!(
            "{method} {path} HTTP/1.1\r\nHost: EDGE.test:8080\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
    .await
}

#[tokio::test]
async fn packet_upload_before_get_reorders_and_rejects_duplicate_get() {
    timeout(LIMIT, async {
        let mut listener = listen(memory(config("packet-up"))).await;
        let addr = tcp(listener.local_addr());
        for (seq, data) in [(2, "three"), (1, "two"), (0, "one")] {
            let (status, _) = h1(
                addr,
                "POST",
                &format!("/tunnel/s/{seq}?x_padding=12345"),
                data,
            )
            .await;
            assert!(status.starts_with("http/1.1 200"));
        }
        let path = "/tunnel/s?x_padding=12345";
        let (res, mut socket) = h1(addr, "GET", path, "").await;
        for header in [
            "http/1.1 200",
            "content-type: text/event-stream",
            "cache-control: no-store",
            "x-accel-buffering: no",
            "x-padding: xxxxx",
            "transfer-encoding: chunked",
        ] {
            assert!(res.contains(header), "{res}");
        }
        let mut server = listener.accept().await.unwrap();
        let (status, _) = h1(addr, "GET", path, "").await;
        assert!(status.starts_with("http/1.1 403"));
        let mut buf = [0; 11];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"onetwothree");
        server.write_all(b"\0\xff!").await.unwrap();
        server.shutdown().await.unwrap();
        let mut chunk = [0; 13];
        socket.read_exact(&mut chunk).await.unwrap();
        assert_eq!(&chunk, b"3\r\n\0\xff!\r\n0\r\n\r\n");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn auto_upload_combines_header_cookie_and_body_with_one_size_limit() {
    timeout(LIMIT, async {
        let mut listener = listen(memory(Config {
            uplink_data_placement: "auto".into(),
            uplink_data_key: "data".into(),
            sc_max_each_post_bytes: fixed(5),
            ..config("auto")
        }))
        .await;
        let addr = tcp(listener.local_addr());
        let (_, _down) = h1(addr, "GET", "/tunnel/s?x_padding=12345", "").await;
        let mut server = listener.accept().await.unwrap();
        // The indices, not HTTP field order, determine how each base64url
        // string is reassembled. Header "-_8" = fb ff; cookie "AAE" = 00 01.
        for (part, body, status) in [("%", "!", 400), ("_", "!!", 413), ("_", "!", 200)] {
            let req = format!(
                "POST /tunnel/s/0?x_padding=12345 HTTP/1.1\r\n\
                 Host: edge.test\r\nData-1: {part}8\r\nData-0: -\r\n\
                 Cookie: data_1=AE; data_0=A\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let (response, _) = exchange(addr, &req).await;
            assert!(
                response.starts_with(&format!("http/1.1 {status}")),
                "{response}"
            );
        }
        let mut bytes = [0; 5];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"\xfb\xff\0\x01!");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reassembly_overflow_is_bounded_and_cancel_releases_blocked_uploads() {
    timeout(LIMIT, async {
        let mut cfg = config("packet-up");
        cfg.sc_max_buffered_posts = 1;
        let mut listener = listen(memory(cfg)).await;
        let addr = tcp(listener.local_addr());
        let (_, _socket) = h1(addr, "GET", "/tunnel/s?x_padding=abcde", "").await;
        let mut server = listener.accept().await.unwrap();
        let upload = async {
            for seq in [2, 3] {
                let path = format!("/tunnel/s/{seq}?x_padding=abcde");
                assert!(h1(addr, "POST", &path, "x").await.0.contains("200 ok"));
            }
        };
        let (_, result) = tokio::join!(upload, server.read_u8());
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        assert!(
            h1(addr, "POST", "/tunnel/s/0?x_padding=abcde", "x")
                .await
                .0
                .contains("409")
        );
        let path = "/tunnel/unbound/0?x_padding=abcde";
        assert!(h1(addr, "POST", path, "x").await.0.contains("200"));
        let mut pending = TcpStream::connect(addr).await.unwrap();
        pending
            .write_all(
                b"POST /tunnel/unbound/1?x_padding=abcde HTTP/1.1\r\n\
              Host: edge.test\r\nContent-Length: 1\r\n\r\nx",
            )
            .await
            .unwrap();
        listener.close().await;
        assert!(pending.read_u8().await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_host_path_method_session_padding_and_malformed_requests() {
    timeout(LIMIT, async {
        let mut cfg = config("packet-up");
        cfg.sc_max_each_post_bytes = fixed(3);
        cfg.server_max_header_bytes = 1024;
        let listener = listen(memory(cfg)).await;
        let addr = tcp(listener.local_addr());
        for (method, path, body, expected) in [
            ("GET", "/wrong/s?x_padding=xxxxx", "", 404),
            ("DELETE", "/tunnel/s/0?x_padding=xxxxx", "", 405),
            ("GET", "/tunnel/?x_padding=xxxxx", "", 400),
            ("POST", "/tunnel//1?x_padding=xxxxx", "", 400),
            ("POST", "/tunnel/s/a?x_padding=xxxxx", "", 400),
            (
                "POST",
                "/tunnel/s/18446744073709551616?x_padding=xxxxx",
                "",
                400,
            ),
            ("POST", "/tunnel/s?x_padding=xxxxx", "", 400),
            ("GET", "/tunnel/s?x_padding=xxxx", "", 400),
            ("GET", "/tunnel/s", "", 400),
            ("POST", "/tunnel/s/0?x_padding=xxxxx", "long", 413),
        ] {
            let (status, _) = h1(addr, method, path, body).await;
            assert!(
                status.starts_with(&format!("http/1.1 {expected}")),
                "{path}: {status}"
            );
        }
        let start = "POST /tunnel/s/0?x_padding=12345 HTTP/1.1\r\nHost: edge.test\r\n";
        for (raw, expected) in [
            (
                "GET /tunnel/s HTTP/1.1\r\nHost: bad.test\r\n\r\n".into(),
                404,
            ),
            ("@ HTTP/1.1\r\n\r\n".into(), 400),
            (format!("{start}X-Long: {}\r\n\r\n", "a".repeat(2048)), 431),
            (
                format!("{start}Transfer-Encoding: chunked\r\n\r\n4\r\nlong\r\n0\r\n\r\n"),
                413,
            ),
        ] {
            let (status, _) = exchange(addr, &raw).await;
            assert!(
                status.starts_with(&format!("http/1.1 {expected}")),
                "{status}"
            );
        }
        // A malformed chunk can terminate the underlying HTTP/1 driver before
        // a response is possible; it must never commit a packet.
        let mut bad = TcpStream::connect(addr).await.unwrap();
        bad.write_all(format!("{start}Transfer-Encoding: chunked\r\n\r\nZ\r\n").as_bytes())
            .await
            .unwrap();
        let mut result = Vec::new();
        let _ = bad.read_to_end(&mut result).await;
        assert!(result.is_empty() || result.starts_with(b"HTTP/1.1 400"));
        assert!(
            h1(addr, "POST", "/tunnel/s/0?x_padding=12345", "ok")
                .await
                .0
                .contains("200")
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_wire_legacy_referer_host_binary_posts_and_ack_failure() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Config {
            headers: [("X-Tag".into(), "inter-op".into())].into(),
            sc_max_each_post_bytes: fixed(3),
            ..config("auto")
        };
        let peer = async {
            let mut download = BufReader::new(listener.accept().await.unwrap().0);
            let get = headers(&mut download).await;
            let uri = get.strip_prefix("GET /tunnel/").unwrap();
            let id = uri.split_once("?q=one HTTP/1.1\r\n").unwrap().0;
            assert_eq!(id.len(), 36);
            let expected = "referer: http://edge.test/tunnel/?x_padding=XXXXX\r\n";
            assert!(get.contains(expected), "{get}");
            for h in ["host: edge.test", "x-tag: inter-op", "sec-fetch-mode: cors"] {
                assert!(get.contains(h), "{get}");
            }
            download
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            let mut upload = BufReader::new(listener.accept().await.unwrap().0);
            for (seq, bytes) in [b"abc", b"\xff\0!"].iter().enumerate() {
                let post = headers(&mut upload).await;
                assert!(post.starts_with(&format!("POST /tunnel/{id}/{seq}?q=one HTTP/1.1\r\n")));
                assert!(post.contains("content-length: 3\r\n"));
                assert!(post.contains(expected));
                assert!(!post.contains("application/grpc"));
                let mut data = [0; 3];
                upload.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, *bytes);
                let status = if seq == 0 { 200 } else { 413 };
                upload
                    .write_all(
                        format!("HTTP/1.1 {status} reply\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        };
        let client = async {
            let mut client = TransportRegistry::new()
                .dial(dial(addr, Arc::new(memory(cfg))))
                .await
                .unwrap();
            client.write_all(b"abc\xff\0!").await.unwrap();
            let ack = client.flush().await.unwrap_err();
            assert!(ack.to_string().contains("413"), "{ack:?}");
            assert!(client.write_u8(0).await.is_err());
        };
        tokio::join!(peer, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stream_one_wire_grpc_is_only_a_mime_type_and_checks_status() {
    timeout(LIMIT, async {
        for no_grpc_header in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cfg = Config {
                no_grpc_header,
                ..config("stream-one")
            };
            let peer = async {
                let mut s = BufReader::new(listener.accept().await.unwrap().0);
                let post = headers(&mut s).await;
                assert!(post.starts_with("POST /tunnel/?q=one HTTP/1.1\r\n"));
                assert!(post.contains("transfer-encoding: chunked"));
                assert_eq!(
                    post.contains("content-type: application/grpc"),
                    !no_grpc_header
                );
                s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await
                    .unwrap();
                let mut raw = [0; 13];
                s.read_exact(&mut raw).await.unwrap();
                assert_eq!(&raw, b"3\r\nabc\r\n0\r\n\r\n");
                s.write_all(b"1\r\n!\r\n0\r\n\r\n").await.unwrap();
            };
            let client = async {
                let mut c = TransportRegistry::new()
                    .dial(dial(addr, Arc::new(memory(cfg))))
                    .await
                    .unwrap();
                c.write_all(b"abc").await.unwrap();
                c.shutdown().await.unwrap();
                assert_eq!(c.read_u8().await.unwrap(), b'!');
            };
            tokio::join!(peer, client);
        }
        let listener = listen(memory(config("auto"))).await;
        let mut bad = config("stream-one");
        bad.path = "wrong".into();
        assert!(matches!(
            TransportRegistry::new()
                .dial(dial(tcp(listener.local_addr()), Arc::new(memory(bad))))
                .await,
            Err(TransportError::HttpStatus(404))
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn preflight_no_sse_trusted_xff_and_stream_up_padding() {
    timeout(LIMIT, async {
        let mut cfg = memory(Config { no_sse_header: true, ..config("stream-up") });
        cfg.sockopt = Some(xrustcore_proto::xray::transport::internet::SocketConfig {
            trusted_x_forwarded_for: vec!["x-trusted".into()], ..Default::default()
        });
        let mut listener = listen(cfg).await;
        let addr = tcp(listener.local_addr());
        let (preflight, _) = exchange(
            addr,
            "OPTIONS /tunnel/ HTTP/1.1\r\nHost: edge.test\r\nOrigin: https://origin.test\r\n\
             Access-Control-Request-Method: PUT\r\nAccess-Control-Request-Headers: X-Custom\r\n\r\n",
        ).await;
        for h in [
            "200 ok",
            "access-control-allow-methods: put",
            "access-control-allow-origin: https://origin.test",
            "access-control-allow-headers: x-custom",
        ] {
            assert!(preflight.contains(h), "{preflight}");
        }
        let (get, _down) = exchange(
            addr,
            "GET /tunnel/s?x_padding=XXXXX HTTP/1.1\r\nHost: edge.test\r\n\
             X-Trusted: yes\r\nX-Forwarded-For: 192.0.2.1, 10.1.1.1\r\n\r\n",
        ).await;
        assert!(!get.contains("content-type:"));
        let mut server = listener.accept().await.unwrap();
        assert_eq!(tcp(&server.peer_addr().unwrap().unwrap()), "192.0.2.1:0".parse().unwrap());
        let (up, mut upload) = exchange(
            addr,
            "OPTIONS /tunnel/s HTTP/1.1\r\nHost: edge.test\r\n\
             Referer: http://edge.test/tunnel/?x_padding=XXXXX\r\n\
             Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ).await;
        assert!(up.contains("200 ok"));
        let mut chunk = [0; 10];
        upload.read_exact(&mut chunk).await.unwrap();
        assert_eq!(&chunk, b"5\r\nXXXXX\r\n");
        let mut body = Vec::new();
        server.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"abc");
        let (again, _) = h1(addr, "POST", "/tunnel/s?x_padding=XXXXX", "x").await;
        assert!(again.contains("409"));
    }).await.unwrap();
}

#[tokio::test]
async fn h2c_prior_knowledge_and_multiple_requests() {
    timeout(LIMIT, async {
        let mut listener = listen(memory(config("auto"))).await;
        let socket = TcpStream::connect(tcp(listener.local_addr()))
            .await
            .unwrap();
        let (mut client, driver) = h2::client::handshake(socket).await.unwrap();
        tokio::spawn(driver);
        let req = http::Request::get("http://edge.test/wrong")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(req, true).unwrap();
        assert_eq!(response.await.unwrap().status(), 404);
        let req = http::Request::post("http://edge.test/tunnel/?x_padding=12345")
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(req, false).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-padding"], "XXXXX");
        send.send_data(bytes::Bytes::from_static(b"raw"), true)
            .unwrap();
        let mut server = listener.accept().await.unwrap();
        let mut body = Vec::new();
        server.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"raw");
        server.write_all(b"reply").await.unwrap();
        assert_eq!(response.into_body().data().await.unwrap().unwrap(), "reply");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_and_close_wake_sessions_and_release_sockets() {
    timeout(LIMIT, async {
        for (mode, alpn) in [
            ("packet-up", ""),
            ("stream-up", "h2"),
            ("stream-one", "h2"),
            ("packet-up", "h3"),
            ("stream-up", "h3"),
            ("stream-one", "h3"),
        ] {
            let (server, client) = pair(config(mode), alpn);
            let mut listener = listen(server).await;
            let addr = tcp(listener.local_addr());
            let ctx = dial(addr, client.clone());
            let token = ctx.cancel.clone();
            let r = TransportRegistry::new();
            let mut c1 = r.dial(ctx).await.unwrap();
            let mut s1 = listener.accept().await.unwrap();
            token.cancel();
            assert!(c1.read_u8().await.is_err());
            assert!(c1.write_u8(1).await.is_err());
            drop(c1);
            assert!(s1.read_u8().await.is_err());
            let mut c2 = r.dial(dial(addr, client)).await.unwrap();
            let mut s2 = listener.accept().await.unwrap();
            c2.write_u8(42).await.unwrap();
            assert_eq!(s2.read_u8().await.unwrap(), 42);
            listener.close().await;
            assert!(s2.read_u8().await.is_err());
            assert!(s2.write_u8(0).await.is_err());
            assert!(c2.read_u8().await.is_err());
            if alpn == "h3" {
                tokio::net::UdpSocket::bind(addr).await.unwrap();
            } else {
                assert!(TcpStream::connect(addr).await.is_err());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn handshake_deadlines_and_pre_cancelled_dial() {
    let r = TransportRegistry::new();
    let mut ctx = bind(memory(config("auto")));
    ctx.handshake_timeout = Duration::from_millis(100);
    let cancel = ctx.cancel.clone();
    let mut listener = r.listen(ctx).await.unwrap();
    let addr = tcp(listener.local_addr());
    let _silent = TcpStream::connect(addr).await.unwrap();
    assert!(matches!(
        timeout(LIMIT, listener.accept()).await.unwrap(),
        Err(TransportError::TimedOut(_))
    ));
    cancel.cancel();
    assert!(matches!(
        listener.accept().await,
        Err(TransportError::Cancelled)
    ));
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut ctx = dial(
        silent.local_addr().unwrap(),
        Arc::new(memory(config("auto"))),
    );
    ctx.timeout = Duration::from_millis(100);
    assert!(matches!(
        r.dial(ctx.clone()).await,
        Err(TransportError::TimedOut(_))
    ));
    ctx.cancel.cancel();
    assert!(matches!(r.dial(ctx).await, Err(TransportError::Cancelled)));
}

#[tokio::test]
async fn malformed_and_unsupported_settings_fail_before_opening_sockets() {
    let r = TransportRegistry::new();
    for cfg in [
        config("not-a-mode"),
        Config {
            headers: [("HoSt".into(), "bad".into())].into(),
            ..Default::default()
        },
        Config {
            headers: [("X-Test".into(), "bad\r\nX: injected".into())].into(),
            ..Default::default()
        },
        Config {
            seq_key: "Content-Length".into(),
            seq_placement: "header".into(),
            ..Default::default()
        },
        Config {
            x_padding_bytes: Some(RangeConfig { from: 0, to: 5 }),
            ..Default::default()
        },
        Config {
            sc_max_each_post_bytes: fixed(-1),
            ..Default::default()
        },
        Config {
            sc_max_buffered_posts: i64::MAX,
            ..Default::default()
        },
        Config {
            xmux: Some(XmuxConfig {
                max_concurrency: fixed(2),
                max_connections: fixed(2),
                ..Default::default()
            }),
            ..Default::default()
        },
        Config {
            download_settings: Some(StreamConfig::default()),
            ..Default::default()
        },
        Config {
            h2_params: b"bad".to_vec(),
            ..Default::default()
        },
    ] {
        assert!(memory(cfg).validate_xhttp_settings().is_err());
    }
    for msg in [
        TypedMessage::pack(&tls::Config::default()),
        TypedMessage {
            r#type: "xray.transport.internet.splithttp.Config".into(),
            value: vec![0x0a, 0x7f],
        },
    ] {
        let mut m = memory(Config::default());
        m.transport_settings = Some(TransportSettings::Typed(msg));
        assert!(matches!(
            r.listen(bind(m)).await,
            Err(TransportError::TypedMessage(_))
        ));
    }
    for method in ["HEAD", "CONNECT", "GET"] {
        let mut tcp = memory(Config {
            mode: "stream-up".into(),
            uplink_http_method: method.into(),
            ..Default::default()
        });
        tcp.quic_params = Some(Default::default());
        assert_eq!(tcp.validate_xhttp_settings().is_ok(), method != "GET");
    }
    let (mut server, client) = pair(Config::default(), "h3");
    server.security_settings = client.security_settings.clone();
    assert!(matches!(
        r.listen(bind(server)).await,
        Err(TransportError::Certificate(_))
    ));
    assert!(client.validate_xhttp_settings().is_ok());
}

#[tokio::test]
async fn h3_duplex_large_data_and_half_close() {
    for mode in ["stream-one", "stream-up", "packet-up", "auto"] {
        let mut cfg = config(mode);
        cfg.sc_max_each_post_bytes = fixed(60003);
        cfg.sc_max_buffered_posts = 1;
        timeout(LIMIT, roundtrip(cfg, "h3", 1_100_103))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn orphan_ttl_does_not_expire_a_bound_get() {
    timeout(Duration::from_secs(31) + LIMIT, async {
        let mut listener = listen(memory(config("packet-up"))).await;
        let addr = tcp(listener.local_addr());
        let (_res, _bound) = h1(addr, "GET", "/tunnel/live?x_padding=12345", "").await;
        let mut first = listener.accept().await.unwrap();
        for id in ["live", "orphan"] {
            let path = format!("/tunnel/{id}/0?x_padding=12345");
            assert!(h1(addr, "POST", &path, "old").await.0.contains("200"));
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        let mut bytes = [0; 3];
        first.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"old");
        let (_res, _new) = h1(addr, "GET", "/tunnel/orphan?x_padding=12345", "").await;
        let mut second = listener.accept().await.unwrap();
        assert!(
            h1(addr, "POST", "/tunnel/orphan/0?x_padding=12345", "new")
                .await
                .0
                .contains("200")
        );
        second.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"new");
    })
    .await
    .unwrap();
}

async fn frame(peer: &mut BoxStream) -> (u8, u8, Vec<u8>) {
    let mut head = [0; 9];
    peer.read_exact(&mut head).await.unwrap();
    let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
    let mut payload = vec![0; size];
    peer.read_exact(&mut payload).await.unwrap();
    (head[3], head[4], payload)
}

// A regular h2 server would acknowledge PING before the test could observe it.
async fn idle_client(period: i64) {
    let cfg = Config {
        xmux: Some(XmuxConfig {
            h_keep_alive_period: period,
            ..Default::default()
        }),
        ..config("stream-one")
    };
    let (mut raw, client) = pair(cfg, "h2");
    raw.protocol_name = "raw".into();
    raw.transport_settings = None;
    let mut listener = listen(raw).await;
    let addr = tcp(listener.local_addr());
    let registry = TransportRegistry::new();
    let peer = async {
        let mut peer = listener.accept().await.unwrap();
        let mut preface = [0; 24];
        peer.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        assert_eq!(frame(&mut peer).await.0, 4);
        peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0])
            .await
            .unwrap();
        while frame(&mut peer).await.0 != 1 {}
        peer.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
            .await
            .unwrap(); // :status 200
        peer.flush().await.unwrap();
        peer
    };
    let (client, mut peer) = tokio::join!(registry.dial(dial(addr, client)), peer);
    let _stream = client.unwrap();
    let ping = timeout(Duration::from_millis(1800), async {
        loop {
            let (kind, flags, payload) = frame(&mut peer).await;
            if kind == 6 {
                return (flags, payload.len());
            }
        }
    })
    .await;
    if period == 0 {
        assert!(ping.is_err());
    } else {
        assert_eq!(ping.unwrap(), (0, 8));
    }
}

#[tokio::test]
async fn hray_does_not_ping_unless_configured() {
    timeout(LIMIT, async {
        tokio::join!(idle_client(0), idle_client(1));
    })
    .await
    .unwrap();
}
