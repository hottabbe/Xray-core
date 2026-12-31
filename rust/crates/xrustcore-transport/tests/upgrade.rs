use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use rcgen::generate_simple_self_signed;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{SocketConfig, TransportConfig, httpupgrade, tls, websocket},
};
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, ListenContext, Listener, MemoryStreamConfig, SecurityType, StreamAddr,
    StreamConfig, TransportError, TransportRegistry, TransportSettings,
};
use xrustcore_util::base64;

const BOTH: [&str; 2] = ["ws", "httpupgrade"];
const LIMIT: Duration = Duration::from_secs(8);
const SWITCH: &str =
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n";
const WS_REQUEST: &str = "GET / HTTP/1.1\r\nHost: test\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
const ACCEPT: &str = "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

fn config(
    protocol: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    ed: u32,
) -> MemoryStreamConfig {
    let header = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let settings = match protocol {
        "ws" => TypedMessage::pack(&websocket::Config {
            host: host.into(),
            path: path.into(),
            header,
            ed,
            ..Default::default()
        }),
        "httpupgrade" => TypedMessage::pack(&httpupgrade::Config {
            host: host.into(),
            path: path.into(),
            header,
            ed,
            ..Default::default()
        }),
        _ => panic!("unexpected protocol"),
    };
    MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: protocol.to_owned(),
        transport_settings: vec![TransportConfig {
            protocol_name: if protocol == "ws" {
                "websocket"
            } else {
                protocol
            }
            .into(),
            settings: Some(settings),
        }],
        ..Default::default()
    })
    .unwrap()
}

fn default_config(protocol: &str) -> MemoryStreamConfig {
    MemoryStreamConfig {
        protocol_name: protocol.into(),
        ..Default::default()
    }
}

fn addr(listener: &dyn Listener) -> SocketAddr {
    match listener.local_addr() {
        StreamAddr::Ip(a) => *a,
        #[cfg(unix)]
        StreamAddr::Unix(_) => panic!("expected IP"),
    }
}

fn bind(config: MemoryStreamConfig) -> ListenContext {
    ListenContext::new(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(config),
        CancellationToken::new(),
    )
}

async fn listen(config: MemoryStreamConfig) -> Box<dyn Listener> {
    TransportRegistry::new().listen(bind(config)).await.unwrap()
}

fn dial(addr: SocketAddr, config: MemoryStreamConfig) -> DialContext {
    DialContext::new(
        addr.to_string().parse().unwrap(),
        Arc::new(config),
        CancellationToken::new(),
    )
}

async fn pair(listener: &mut dyn Listener, config: MemoryStreamConfig) -> (BoxStream, BoxStream) {
    let ctx = dial(addr(listener), config);
    let registry = TransportRegistry::new();
    tokio::try_join!(registry.dial(ctx), listener.accept()).unwrap()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn upgraded_streams_keep_the_accepted_sockets_original_destination() {
    use xrustcore_proto::xray::transport::internet::socket_config::TProxyMode;

    timeout(LIMIT, async {
        for protocol in BOTH {
            let mut config = default_config(protocol);
            config.sockopt = Some(SocketConfig {
                tproxy: TProxyMode::TProxy.into(),
                receive_original_dest_address: true,
                ..Default::default()
            });
            let mut listener = listen(config).await;
            let bound = addr(&*listener);
            let (_client, server) = pair(&mut *listener, default_config(protocol)).await;
            assert_eq!(
                server.original_destination(),
                Some(bound.to_string().parse().unwrap())
            );
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

// Read exactly the handshake so any data arriving in the same packet is still
// visible to the wire assertions below.
async fn head(peer: &mut TcpStream) -> String {
    let mut bytes = vec![];
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(peer.read_u8().await.unwrap());
        assert!(bytes.len() <= 12288);
    }
    String::from_utf8(bytes).unwrap()
}

async fn echo(client: BoxStream, mut server: BoxStream) {
    let payload: Vec<u8> = (0..=255).cycle().take(530_123).collect();
    let (mut read, mut write) = client.split();
    let mut received = vec![0; payload.len()];
    let sender = async {
        write.write_all(&payload).await.unwrap();
        write.flush().await.unwrap();
    };
    let relay = async {
        let mut buf = [0; 3019];
        let mut remaining = payload.len();
        while remaining != 0 {
            let n = server.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            server.write_all(&buf[..n]).await.unwrap();
            remaining -= n;
        }
        server.flush().await.unwrap();
    };
    let (_, _, read_result) = tokio::join!(sender, relay, read.read_exact(&mut received));
    read_result.unwrap();
    assert_eq!(received, payload);
    write.shutdown().await.unwrap();
    assert_eq!(
        server.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn both_plain_large_echo_split_path_host_and_custom_headers() {
    timeout(LIMIT, async {
        for protocol in BOTH {
            let mut listener = listen(config(
                protocol,
                "edge.test",
                "abc?mode=1",
                &[("x-tag", "Test")],
                0,
            ))
            .await;
            let client = config(
                protocol,
                "EDGE.TEST:8080",
                "/abc?mode=1",
                &[("X-Tag", "Test")],
                0,
            );
            let (c, s) = pair(&mut *listener, client).await;
            let bound = addr(&*listener);
            assert!(matches!(c.peer_addr().unwrap(), Some(StreamAddr::Ip(ip)) if ip == bound));
            assert!(matches!(s.local_addr().unwrap(), Some(StreamAddr::Ip(ip)) if ip == bound));
            assert!(c.tls_info().is_none());
            drop(listener);
            echo(c, s).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn both_tls_use_http1_alpn_tls_host_fallback_and_keep_addresses() {
    timeout(LIMIT, async {
        let key = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        for protocol in BOTH {
            let mut server = config(protocol, "loop.test", "/", &[], 0);
            server.security_type = SecurityType::Tls;
            server.security_settings = Some(TypedMessage::pack(&tls::Config {
                certificate: vec![tls::Certificate {
                    certificate: key.cert.der().to_vec(),
                    key: key.signing_key.serialize_der(),
                    ..Default::default()
                }],
                ..Default::default()
            }));
            let mut client = default_config(protocol);
            client.security_type = SecurityType::Tls;
            client.security_settings = Some(TypedMessage::pack(&tls::Config {
                server_name: "loop.test".into(),
                disable_system_root: true,
                certificate: vec![tls::Certificate {
                    certificate: key.cert.der().to_vec(),
                    usage: tls::certificate::Usage::AuthorityVerify.into(),
                    ..Default::default()
                }],
                ..Default::default()
            }));
            let mut listener = listen(server).await;
            let (c, s) = pair(&mut *listener, client).await;
            assert_eq!(c.tls_info().unwrap().alpn, Some(&b"http/1.1"[..]));
            assert_eq!(s.tls_info().unwrap().server_name, Some("loop.test"));
            let source = c.local_addr().unwrap().unwrap();
            assert!(matches!((source, s.peer_addr().unwrap()), (StreamAddr::Ip(a), Some(StreamAddr::Ip(b))) if a == b));
            echo(c, s).await;
        }
    }).await.unwrap();
}

#[tokio::test]
async fn both_reject_mismatch_and_continue_accepting() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        for protocol in BOTH {
            let mut listener =
                listen(config(protocol, "a.test", "route", &[("X-Tag", "1")], 0)).await;
            for (host, path, value) in [
                ("b.test", "route", "1"),
                ("a.test", "wrong", "1"),
                ("a.test", "route", "2"),
            ] {
                let client = config(protocol, host, path, &[("X-Tag", value)], 0);
                let ctx = dial(addr(&*listener), client);
                let (client, server) = tokio::join!(registry.dial(ctx), listener.accept());
                assert!(matches!(client, Err(TransportError::HttpStatus(404))));
                assert!(matches!(server, Err(TransportError::HttpStatus(404))));
            }
            let _pair = pair(
                &mut *listener,
                config(protocol, "a.test", "route", &[("x-tag", "1")], 0),
            )
            .await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn both_require_valid_upgrade_and_bound_http_headers() {
    timeout(LIMIT, async {
        for protocol in BOTH {
            let mut listener = listen(default_config(protocol)).await;
            let request = if protocol == "ws" {
                WS_REQUEST
            } else {
                "GET / HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            };
            for (req, expected) in [
                ("GET / HTTP/1.1\r\nHost: test\r\n\r\n".to_owned(), "400"),
                (format!("{request}Host: second\r\n\r\n"), "400"),
                (format!("{request}Content-Length: 3\r\n\r\nabc"), "400"),
                (format!("{request}X-Pad: {}", "x".repeat(12_288)), "431"),
            ] {
                let mut peer = TcpStream::connect(addr(&*listener)).await.unwrap();
                peer.write_all(req.as_bytes()).await.unwrap();
                assert!(listener.accept().await.is_err());
                assert!(
                    head(&mut peer)
                        .await
                        .starts_with(&format!("HTTP/1.1 {expected}"))
                );
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn both_bad_response_status_and_missing_upgrade_are_errors() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        for protocol in BOTH {
            for reply in [
                "HTTP/1.1 403 Forbidden\r\n\r\n",
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
            ] {
                let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let ctx = dial(tcp.local_addr().unwrap(), default_config(protocol));
                let mock = async {
                    let mut peer = tcp.accept().await.unwrap().0;
                    let request = head(&mut peer).await;
                    assert!(request.contains("Host: 127.0.0.1\r\n"));
                    assert!(request.contains("Sec-Fetch-Mode: websocket\r\n"));
                    peer.write_all(reply.as_bytes()).await.unwrap();
                };
                let (result, _) = tokio::join!(registry.dial(ctx), mock);
                if reply.contains("403") {
                    assert!(matches!(result, Err(TransportError::HttpStatus(403))));
                } else {
                    assert!(matches!(result, Err(TransportError::Upgrade(_))));
                }
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn both_apply_xff_only_with_trusted_marker_and_ip() {
    for protocol in BOTH {
        let mut config_in = default_config(protocol);
        config_in.sockopt = Some(SocketConfig {
            trusted_x_forwarded_for: vec!["x-cdn".into()],
            ..Default::default()
        });
        let mut listener = listen(config_in).await;
        for (marker, xff, valid) in [
            ("X-CDN", "192.0.2.1, 198.51.100.1", true),
            ("X-Other", "192.0.2.1", false),
            ("X-CDN", "not-an-ip", false),
        ] {
            let client = config(
                protocol,
                "",
                "",
                &[(marker, "ok"), ("X-Forwarded-For", xff)],
                0,
            );
            let (_c, s) = pair(&mut *listener, client).await;
            let peer = s.peer_addr().unwrap();
            assert_eq!(
                matches!(peer, Some(StreamAddr::Ip(a)) if a.to_string() == "192.0.2.1:0"),
                valid
            );
        }
    }
}

#[tokio::test]
async fn both_reject_invalid_settings_before_bind() {
    let registry = TransportRegistry::new();
    for protocol in BOTH {
        for (host, path, key, value) in [
            ("a\r\nX: b", "/", "X", "ok"),
            ("test", "/\n", "X", "ok"),
            ("test", "/", "X: Bad", "ok"),
            ("test", "/", "X", "ok\r\nBad: yes"),
            ("test", "/", "Transfer-Encoding", "chunked"),
        ] {
            let c = config(protocol, host, path, &[(key, value)], 0);
            assert!(matches!(
                registry.listen(bind(c)).await,
                Err(TransportError::InvalidConfig(_))
            ));
        }
        let mut c = default_config(protocol);
        c.transport_settings = Some(TransportSettings::Typed(TypedMessage::pack(
            &tls::Config::default(),
        )));
        assert!(matches!(
            registry.listen(bind(c)).await,
            Err(TransportError::TypedMessage(_))
        ));
        let mut c = config(protocol, "", "", &[], 0);
        if let Some(TransportSettings::Typed(settings)) = &mut c.transport_settings {
            settings.value = vec![0xff];
        }
        assert!(matches!(
            registry.listen(bind(c)).await,
            Err(TransportError::TypedMessage(_))
        ));
    }
}

#[tokio::test]
async fn both_handle_concurrent_handshakes_timeout_and_cancel() {
    timeout(LIMIT, async {
        let registry = TransportRegistry::new();
        for protocol in BOTH {
            let mut ctx = bind(default_config(protocol));
            ctx.handshake_timeout = Duration::from_millis(300);
            let cancel = ctx.cancel.clone();
            let mut listener = registry.listen(ctx).await.unwrap();
            let mut idle = TcpStream::connect(addr(&*listener)).await.unwrap();
            let _pair = pair(&mut *listener, default_config(protocol)).await;
            assert!(matches!(
                listener.accept().await,
                Err(TransportError::TimedOut(_))
            ));
            assert!(idle.read_u8().await.is_err());
            let mut idle = TcpStream::connect(addr(&*listener)).await.unwrap();
            let (result, _) = tokio::join!(listener.accept(), async {
                tokio::task::yield_now().await;
                cancel.cancel();
            });
            assert!(matches!(result, Err(TransportError::Cancelled)));
            assert!(idle.read_u8().await.is_err());
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut ctx = dial(tcp.local_addr().unwrap(), default_config(protocol));
            ctx.timeout = Duration::from_millis(50);
            assert!(matches!(
                registry.dial(ctx).await,
                Err(TransportError::TimedOut(_))
            ));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn httpupgrade_ed_writes_before_response_and_keeps_raw_tail() {
    timeout(LIMIT, async {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = config(
            "httpupgrade",
            "test:443",
            "r?q=t",
            &[
                ("User-Agent", "Custom"),
                ("x-CaSe", "VaLuE"),
                ("Sec-WebSocket-Key", "my-key"),
            ],
            1,
        );
        let mut client = TransportRegistry::new()
            .dial(dial(tcp.local_addr().unwrap(), c))
            .await
            .unwrap();
        client.write_all(b"first").await.unwrap();
        let mut mock = tcp.accept().await.unwrap().0;
        let request = head(&mut mock).await;
        assert!(request.starts_with("GET /r%3Fq=t HTTP/1.1\r\nHost: test:443\r\n"));
        assert!(request.contains("Sec-WebSocket-Version: 13\r\n"));
        assert!(request.contains("Sec-WebSocket-Key: my-key\r\n"));
        assert!(!request.contains("Sec-WebSocket-Protocol"));
        assert!(request.contains("x-CaSe: VaLuE\r\n"));
        let mut data = [0; 5];
        mock.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"first");
        mock.write_all(SWITCH.as_bytes()).await.unwrap();
        mock.write_all(b"\r\n\x81\x00abc").await.unwrap();
        client.read_exact(&mut data[..1]).await.unwrap();
        client.read_exact(&mut data[1..]).await.unwrap();
        assert_eq!(&data, b"\x81\x00abc");
        client.shutdown().await.unwrap();
        assert!(mock.read_u8().await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn httpupgrade_ed_does_not_expose_payload_after_failed_response() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctx = dial(
        tcp.local_addr().unwrap(),
        config("httpupgrade", "", "", &[], 1024),
    );
    let mut client = TransportRegistry::new().dial(ctx).await.unwrap();
    let mut mock = tcp.accept().await.unwrap().0;
    let _ = head(&mut mock).await;
    mock.write_all(b"HTTP/1.1 404 Not Found\r\n\r\nhidden")
        .await
        .unwrap();
    assert!(
        client
            .read_u8()
            .await
            .unwrap_err()
            .to_string()
            .contains("404")
    );
    assert!(client.read_u8().await.is_err());
    assert!(client.write_all(b"closed").await.is_err());
}

#[tokio::test]
async fn httpupgrade_server_accept_key_optional_and_request_tail_preserved() {
    timeout(LIMIT, async {
        let mut listener = listen(default_config("httpupgrade")).await;
        for key in ["", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"] {
            let mut peer = TcpStream::connect(addr(&*listener)).await.unwrap();
            let request = format!("GET /?query HTTP/1.1\r\nHost: example\r\nUpgrade: WebSocket\r\nConnection: UpGRADE\r\n{key}\r\ndata");
            let client = async {
                for part in request.as_bytes().chunks(7) {
                    peer.write_all(part).await.unwrap();
                    tokio::task::yield_now().await;
                }
                let reply = head(&mut peer).await;
                assert!(reply.starts_with(SWITCH));
                assert_eq!(reply.contains(ACCEPT), !key.is_empty());
                peer.write_all(b"tail").await.unwrap();
            };
            let (_, result) = tokio::join!(client, listener.accept());
            let mut server = result.unwrap();
            let mut data = [0; 8];
            server.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"datatail");
        }
    }).await.unwrap();
}

fn masked(op: u8, data: &[u8]) -> Vec<u8> {
    assert!(data.len() < 126);
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut bytes = vec![op, 0x80 | data.len() as u8];
    bytes.extend_from_slice(&mask);
    bytes.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    bytes
}

async fn client_frame(peer: &mut TcpStream, opcode: u8) -> Vec<u8> {
    assert_eq!(peer.read_u8().await.unwrap(), opcode);
    let len = peer.read_u8().await.unwrap();
    assert_eq!(len & 0x80, 0x80);
    let mut key = [0; 4];
    peer.read_exact(&mut key).await.unwrap();
    let mut payload = vec![0; (len & 0x7f) as usize];
    peer.read_exact(&mut payload).await.unwrap();
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= key[i % 4];
    }
    payload
}

async fn raw_ws(listener: &mut dyn Listener) -> (TcpStream, BoxStream) {
    let mut peer = TcpStream::connect(addr(listener)).await.unwrap();
    peer.write_all(format!("{WS_REQUEST}\r\n").as_bytes())
        .await
        .unwrap();
    let server = listener.accept().await.unwrap();
    assert!(head(&mut peer).await.contains(ACCEPT));
    (peer, server)
}

#[tokio::test]
async fn ws_delay_dial_ed_is_all_or_nothing_and_subsequent_frames_are_masked() {
    timeout(LIMIT, async {
        for ed in [2, 1] {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cfg = config("ws", "host", "ws?q=1", &[("X-Tag", "demo")], ed);
            let mut client = TransportRegistry::new()
                .dial(dial(tcp.local_addr().unwrap(), cfg))
                .await
                .unwrap();
            assert!(client.local_addr().unwrap().is_none());
            assert!(client.peer_addr().unwrap().is_none());
            client.flush().await.unwrap();
            let payload = [0xfb, 0xff];
            client.write_all(&payload).await.unwrap();
            client.write_all(b"next").await.unwrap();
            let mut peer = tcp.accept().await.unwrap().0;
            let request = head(&mut peer).await;
            assert!(request.starts_with("GET /ws?q=1 HTTP/1.1\r\nHost: host\r\n"));
            assert!(request.contains("X-Tag: demo\r\n"));
            assert_eq!(request.contains("Sec-WebSocket-Protocol:"), ed == 2);
            let protocol = if ed == 2 {
                "Sec-WebSocket-Protocol: -_8\r\n"
            } else {
                ""
            };
            assert!(request.contains(protocol));
            let key = request
                .lines()
                .find_map(|s| s.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap();
            assert_eq!(base64::STANDARD.decode(key).unwrap().len(), 16);
            let tag = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, tag.as_bytes());
            let accept = base64::STANDARD.encode(hash.as_ref());
            let mut reply =
                format!("{SWITCH}Sec-WebSocket-Accept: {accept}\r\n{protocol}\r\n").into_bytes();
            reply.extend_from_slice(b"\x82\x02ok");
            peer.write_all(&reply).await.unwrap();
            client.flush().await.unwrap();
            assert!(client.local_addr().unwrap().is_some());
            assert!(client.peer_addr().unwrap().is_some());
            if ed == 1 {
                assert_eq!(client_frame(&mut peer, 0x82).await, payload);
            }
            assert_eq!(client_frame(&mut peer, 0x82).await, b"next");
            assert_eq!(client.read_u16().await.unwrap(), u16::from_be_bytes(*b"ok"));
            client.shutdown().await.unwrap();
            assert_eq!(client_frame(&mut peer, 0x88).await, 1000u16.to_be_bytes());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ws_server_early_data_before_fragmented_binary_empty_and_text_messages() {
    timeout(LIMIT, async {
        let mut listener = listen(default_config("ws")).await;
        let mut peer = TcpStream::connect(addr(&*listener)).await.unwrap();
        let mut request = format!("{WS_REQUEST}Sec-WebSocket-Protocol: +/8=\r\n\r\n").into_bytes();
        request.extend(masked(0x82, b""));
        request.extend(masked(0x02, b"ab"));
        request.extend(masked(0x89, b"ping"));
        request.extend(masked(0x80, b"cd"));
        request.extend(masked(0x81, b"end"));
        peer.write_all(&request).await.unwrap();
        let mut server = listener.accept().await.unwrap();
        let reply = head(&mut peer).await;
        assert!(reply.contains("Sec-WebSocket-Protocol: +/8=\r\n"));
        let mut payload = [0; 9];
        for byte in &mut payload {
            *byte = server.read_u8().await.unwrap();
        }
        assert_eq!(&payload, b"\xfb\xffabcdend");
        let mut pong = [0; 6];
        peer.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"\x8a\x04ping");
        peer.write_all(&masked(0x88, b"")).await.unwrap();
        assert_eq!(server.read(&mut payload).await.unwrap(), 0);
        assert_eq!(peer.read_u16().await.unwrap(), 0x8800);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ws_heartbeat_works_while_idle_and_abnormal_close_is_an_error() {
    timeout(LIMIT, async {
        let mut cfg = default_config("ws");
        cfg.transport_settings = Some(TransportSettings::Typed(TypedMessage::pack(
            &websocket::Config {
                heartbeat_period: 1,
                ..Default::default()
            },
        )));
        let mut listener = listen(cfg).await;
        let (mut peer, mut s) = raw_ws(&mut *listener).await;
        assert_eq!(peer.read_u16().await.unwrap(), 0x8900);
        peer.write_all(&masked(0x8a, b"")).await.unwrap();
        peer.write_all(&masked(0x88, &1008u16.to_be_bytes()))
            .await
            .unwrap();
        let err = s.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(err.to_string().contains("1008"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ws_rejects_bad_accept_bad_key_unmasked_or_over_limit_frames() {
    timeout(LIMIT, async {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let registry = TransportRegistry::new();
        let ctx = dial(tcp.local_addr().unwrap(), default_config("ws"));
        let mock = async {
            let mut peer = tcp.accept().await.unwrap().0;
            let _ = head(&mut peer).await;
            peer.write_all(format!("{SWITCH}Sec-WebSocket-Accept: wrong\r\n\r\n").as_bytes())
                .await
                .unwrap();
        };
        let (result, _) = tokio::join!(registry.dial(ctx), mock);
        assert!(matches!(result, Err(TransportError::Upgrade(_))));
        let mut listener = listen(default_config("ws")).await;
        let mut peer = TcpStream::connect(addr(&*listener)).await.unwrap();
        let req = WS_REQUEST.replace("dGhlIHNhbXBsZSBub25jZQ==", "wrong");
        peer.write_all(format!("{req}\r\n").as_bytes())
            .await
            .unwrap();
        assert!(matches!(
            listener.accept().await,
            Err(TransportError::Upgrade(_))
        ));
        assert!(head(&mut peer).await.starts_with("HTTP/1.1 400"));
        for (bad, code) in [
            (b"\x82\x02ab".as_slice(), 1002),
            (
                b"\x82\xff\x00\x00\x00\x00\x00\x40\x00\x01\x11\x22\x33\x44",
                1009,
            ),
            (&masked(0x81, &[0xff]), 1007),
        ] {
            let (mut peer, mut s) = raw_ws(&mut *listener).await;
            peer.write_all(bad).await.unwrap();
            assert_eq!(
                s.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(peer.read_u16().await.unwrap(), 0x8802);
            assert_eq!(peer.read_u16().await.unwrap(), code);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ws_deferred_read_wakes_on_cancellation_or_failed_handshake() {
    timeout(LIMIT, async {
        for cancel in [true, false] {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ctx = dial(tcp.local_addr().unwrap(), config("ws", "", "", &[], 128));
            let token = ctx.cancel.clone();
            let stream = TransportRegistry::new().dial(ctx).await.unwrap();
            let (mut r, mut w) = stream.split();
            let trigger = async {
                tokio::task::yield_now().await;
                if cancel {
                    token.cancel();
                } else {
                    w.write_all(b"abc").await.unwrap();
                    let mut peer = tcp.accept().await.unwrap().0;
                    let _ = head(&mut peer).await;
                    peer.write_all(b"HTTP/1.1 401 Unauthorized\r\n\r\n")
                        .await
                        .unwrap();
                    assert!(w.flush().await.is_err());
                }
            };
            let (result, _) = tokio::join!(r.read_u8(), trigger);
            let err = result.unwrap_err();
            if cancel {
                assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
            } else {
                assert!(err.to_string().contains("401"));
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn both_early_data_roundtrip_with_read_pending_before_write() {
    timeout(LIMIT, async {
        for protocol in BOTH {
            let mut listener = listen(default_config(protocol)).await;
            let client = config(protocol, "", "", &[], 2048);
            let stream = TransportRegistry::new()
                .dial(dial(addr(&*listener), client))
                .await
                .unwrap();
            let (mut r, mut w) = stream.split();
            let send = async {
                tokio::task::yield_now().await;
                w.write_all(b"early").await.unwrap();
                w.write_all(b"later").await.unwrap();
                w.flush().await.unwrap();
            };
            let server = async {
                let mut s = listener.accept().await.unwrap();
                let mut bytes = [0; 10];
                s.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"earlylater");
                s.write_all(b"ok").await.unwrap();
                s.flush().await.unwrap();
                s.shutdown().await.unwrap();
            };
            let (reply, _, _) = tokio::join!(r.read_u16(), send, server);
            assert_eq!(reply.unwrap(), u16::from_be_bytes(*b"ok"));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn httpupgrade_lazy_response_resumes_partial_read_and_times_out() {
    timeout(LIMIT, async {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut ctx = dial(
            tcp.local_addr().unwrap(),
            config("httpupgrade", "", "", &[], 1),
        );
        ctx.timeout = Duration::from_millis(200);
        for complete in [true, false] {
            let mut client = TransportRegistry::new().dial(ctx.clone()).await.unwrap();
            let mut peer = tcp.accept().await.unwrap().0;
            let _ = head(&mut peer).await;
            peer.write_all(SWITCH.as_bytes()).await.unwrap();
            assert!(
                timeout(Duration::from_millis(10), client.read_u8())
                    .await
                    .is_err()
            );
            if complete {
                peer.write_all(b"\r\n\xab").await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), 0xab);
            } else {
                assert_eq!(
                    client.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::TimedOut
                );
            }
        }
    })
    .await
    .unwrap();
}
