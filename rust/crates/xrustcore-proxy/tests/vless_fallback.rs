use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::proxy::vless::inbound as proto_inbound;
use xrustcore_proxy::{
    BoxStream, DirectConnector, FallbackConfig, FallbackConnector, FallbackError, FallbackMetadata,
    FallbackRequest, FallbackTable, FallbackTarget, ProxyError, ProxyProtocolVersion,
    vless::{
        Addons, PROXY_V2_SIGNATURE, RequestCommand, RequestHeader, Uuid, VLESS_VERSION, VlessError,
        XRV_FLOW,
        client::{VlessClientConfig, connect_vless, connect_vless_udp},
        connect_vless_mux, encode_request_header, http_request_path,
        server::{
            VlessServerConfig, VlessUser, handle_vless_with_fallback,
            handle_vless_with_fallback_connector,
        },
    },
};

const WAIT: Duration = Duration::from_secs(5);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn server_config() -> VlessServerConfig {
    VlessServerConfig::new(vec![VlessUser::new(user_id())])
}

fn client_config() -> VlessClientConfig {
    VlessClientConfig::new(user_id()).with_timeout(WAIT)
}

fn tcp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn udp_destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn fallback_tcp(name: &str, alpn: &str, path: &str, port: u16) -> FallbackConfig {
    FallbackConfig::tcp(name, alpn, path, format!("127.0.0.1:{port}"), 0).unwrap()
}

fn fallback_to_address(
    name: &str,
    alpn: &str,
    path: &str,
    address: SocketAddr,
    xver: u64,
) -> FallbackConfig {
    FallbackConfig::tcp(
        name,
        alpn,
        path,
        format!("{}:{}", address.ip(), address.port()),
        xver,
    )
    .unwrap()
}

fn selected_port(table: &FallbackTable, name: &str, alpn: &str, path: &str) -> u16 {
    let request = FallbackRequest::new(name, alpn, path);
    match &table.select(&request).unwrap().target {
        FallbackTarget::Tcp(destination) => destination.port.get(),
        FallbackTarget::Unix(path) => panic!("unexpected Unix target {path}"),
    }
}

async fn join<T>(task: JoinHandle<T>) -> T {
    timeout(WAIT, task).await.unwrap().unwrap()
}

async fn start_echo_target() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                if stream.read_to_end(&mut data).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&data).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, task)
}

async fn start_responder(
    response: &'static [u8],
) -> (SocketAddr, JoinHandle<()>, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&received);
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorder = Arc::clone(&recorder);
            tokio::spawn(async move {
                let mut data = Vec::new();
                if stream.read_to_end(&mut data).await.is_err() {
                    return;
                }
                recorder.lock().unwrap().push(data);
                let _ = stream.write_all(response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, task, received)
}

async fn start_http_fallback(
    body: &'static [u8],
) -> (SocketAddr, JoinHandle<()>, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&received);
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorder = Arc::clone(&recorder);
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buffer = [0u8; 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            data.extend_from_slice(&buffer[..read]);
                            if data.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                recorder.lock().unwrap().push(data);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, task, received)
}

async fn start_proxy(
    fallback: FallbackTable,
    metas: Vec<FallbackMetadata>,
) -> (SocketAddr, JoinHandle<Vec<Result<(), ProxyError>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut workers = Vec::with_capacity(metas.len());
        for meta in metas {
            let (stream, _) = listener.accept().await.unwrap();
            let fallback = fallback.clone();
            let config = server_config();
            workers.push(tokio::spawn(async move {
                handle_vless_with_fallback(
                    stream,
                    Arc::new(DirectConnector::default()),
                    &config,
                    &fallback,
                    meta,
                )
                .await
            }));
        }
        let mut results = Vec::with_capacity(workers.len());
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        results
    });
    (address, task)
}

async fn raw_exchange(proxy: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(request).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

#[tokio::test]
async fn fallback_config_parsing_and_validation() {
    let numeric = FallbackConfig::parse("", "", "", "", "80", 0).unwrap();
    assert_eq!(
        numeric.target,
        FallbackTarget::Tcp(
            Destination::new(
                Network::Tcp,
                Address::Domain("localhost".into()),
                Port::new(80)
            )
            .unwrap()
        )
    );
    assert_eq!(numeric.xver, ProxyProtocolVersion::None);

    let tcp =
        FallbackConfig::parse("example.com", "h2", "/ws", "tcp", "127.0.0.1:8080", 1).unwrap();
    assert_eq!(
        tcp.target,
        FallbackTarget::Tcp(
            Destination::new(
                Network::Tcp,
                Address::Ipv4("127.0.0.1".parse().unwrap()),
                Port::new(8080)
            )
            .unwrap()
        )
    );
    assert_eq!(tcp.xver, ProxyProtocolVersion::V1);
    assert_eq!(tcp.name, "example.com");
    assert_eq!(tcp.alpn, "h2");
    assert_eq!(tcp.path, "/ws");

    let tcp_url = FallbackConfig::parse("", "", "", "", "tcp://127.0.0.1:8080", 2).unwrap();
    assert_eq!(tcp_url.target, tcp.target);
    assert_eq!(tcp_url.xver, ProxyProtocolVersion::V2);
    assert_eq!(tcp_url.xver.xver(), 2);
    let tcp_explicit_url =
        FallbackConfig::parse("", "", "", "tcp", "tcp://127.0.0.1:8080", 0).unwrap();
    assert_eq!(tcp_explicit_url.target, tcp.target);

    let ipv6 = FallbackConfig::parse("", "", "", "", "[::1]:8443", 0).unwrap();
    assert!(matches!(
        ipv6.target,
        FallbackTarget::Tcp(ref dest)
            if dest.address == Address::Ipv6("::1".parse().unwrap())
                && dest.port == Port::new(8443)
    ));

    let unix_explicit = FallbackConfig::parse("", "", "", "unix", "/tmp/socket", 0).unwrap();
    assert_eq!(
        unix_explicit.target,
        FallbackTarget::Unix("/tmp/socket".into())
    );
    let unix_inferred = FallbackConfig::parse("", "", "", "", "/tmp/socket", 0).unwrap();
    assert_eq!(unix_inferred.target, unix_explicit.target);
    let unix_abstract = FallbackConfig::parse("", "", "", "", "@/tmp/socket", 0).unwrap();
    assert_eq!(
        unix_abstract.target,
        FallbackTarget::Unix("@/tmp/socket".into())
    );
    let unix_url = FallbackConfig::parse("", "", "", "", "unix:///tmp/socket", 0).unwrap();
    assert_eq!(unix_url.target, unix_explicit.target);
    let unix_short_url = FallbackConfig::parse("", "", "", "", "unix:/tmp/socket", 0).unwrap();
    assert_eq!(unix_short_url.target, unix_explicit.target);
    let unix_explicit_url =
        FallbackConfig::parse("", "", "", "unix", "unix:///tmp/socket", 0).unwrap();
    assert_eq!(unix_explicit_url.target, unix_explicit.target);

    for xver in 0..=2 {
        let config = FallbackConfig::unix("", "", "", "/tmp/socket", xver).unwrap();
        assert_eq!(config.xver.xver(), xver);
    }

    for (name, alpn, path, kind, dest, xver, expected) in [
        (
            "",
            "",
            "ws",
            "tcp",
            "127.0.0.1:80",
            0,
            FallbackError::InvalidPath,
        ),
        (
            "",
            "",
            "",
            "tcp",
            "127.0.0.1:80",
            3,
            FallbackError::InvalidXver(3),
        ),
        (
            "",
            "",
            "",
            "tcp",
            "127.0.0.1:80",
            u64::MAX,
            FallbackError::InvalidXver(u64::MAX),
        ),
        ("", "", "", "", "", 0, FallbackError::InvalidDestination),
        (
            "",
            "",
            "",
            "",
            "serve-ws-none",
            0,
            FallbackError::UnsupportedType("serve".into()),
        ),
        (
            "",
            "",
            "",
            "serve",
            "serve-ws-none",
            0,
            FallbackError::UnsupportedType("serve".into()),
        ),
        (
            "",
            "",
            "",
            "h2c",
            "127.0.0.1:80",
            0,
            FallbackError::UnsupportedType("h2c".into()),
        ),
        (
            "",
            "",
            "",
            "udp",
            "127.0.0.1:80",
            0,
            FallbackError::UnsupportedType("udp".into()),
        ),
        (
            "",
            "",
            "",
            "tcp",
            "unix:///tmp/socket",
            0,
            FallbackError::TypeConflict {
                declared: "tcp".into(),
                scheme: "unix".into(),
            },
        ),
        (
            "",
            "",
            "",
            "tcp",
            "localhost",
            0,
            FallbackError::InvalidDestination,
        ),
        (
            "",
            "",
            "",
            "tcp",
            "localhost:notaport",
            0,
            FallbackError::InvalidDestination,
        ),
        (
            "",
            "",
            "",
            "tcp",
            "localhost:0",
            0,
            FallbackError::InvalidDestination,
        ),
        (
            "",
            "",
            "",
            "tcp",
            ":80",
            0,
            FallbackError::InvalidDestination,
        ),
        (
            "",
            "",
            "",
            "tcp",
            "::1:80",
            0,
            FallbackError::InvalidDestination,
        ),
        ("", "", "", "unix", "", 0, FallbackError::InvalidDestination),
        (
            "",
            "",
            "",
            "",
            "unix://",
            0,
            FallbackError::InvalidDestination,
        ),
        (
            "",
            "",
            "",
            "unix",
            "/tmp/a\0b",
            0,
            FallbackError::InvalidDestination,
        ),
        (
            "",
            "",
            "",
            "",
            "tcp://",
            0,
            FallbackError::InvalidDestination,
        ),
    ] {
        let result = FallbackConfig::parse(name, alpn, path, kind, dest, xver);
        assert_eq!(result, Err(expected), "case kind={kind:?} dest={dest:?}");
    }

    let proto = proto_inbound::Fallback {
        name: "example.com".into(),
        alpn: "h2".into(),
        path: "/ws".into(),
        r#type: "tcp".into(),
        dest: "127.0.0.1:8443".into(),
        xver: 2,
    };
    let from_proto = FallbackConfig::from_proto(&proto).unwrap();
    assert_eq!(from_proto.xver, ProxyProtocolVersion::V2);
    let table = FallbackTable::from_proto(std::slice::from_ref(&proto)).unwrap();
    assert_eq!(selected_port(&table, "EXAMPLE.COM", "H2", "/ws"), 8443);

    let bad_proto = proto_inbound::Fallback { xver: 9, ..proto };
    assert_eq!(
        FallbackConfig::from_proto(&bad_proto),
        Err(FallbackError::InvalidXver(9))
    );
}

#[tokio::test]
async fn fallback_table_matching_inheritance_and_errors() {
    let table = FallbackTable::new(vec![
        fallback_tcp("", "", "", 1000),
        fallback_tcp("", "", "/d", 1001),
        fallback_tcp("", "h2", "", 1002),
        fallback_tcp("example.com", "", "", 1010),
        fallback_tcp("example.com", "", "/ws", 1011),
        fallback_tcp("example.com", "h2", "", 1012),
        fallback_tcp("sub.example.com", "", "", 1020),
        fallback_tcp("ample.com", "", "", 1030),
    ]);

    assert_eq!(selected_port(&table, "unknown.test", "", ""), 1000);
    assert_eq!(
        selected_port(&table, "unknown.test", "http/1.1", "/missing"),
        1000
    );
    assert_eq!(
        selected_port(&table, "EXAMPLE.COM", "HTTP/1.1", "/unknown"),
        1010
    );
    assert_eq!(selected_port(&table, "example.com", "", "/ws"), 1011);
    assert_eq!(selected_port(&table, "example.com", "h2", "/"), 1012);
    assert_eq!(selected_port(&table, "example.com", "h2", "/ws"), 1011);
    assert_eq!(selected_port(&table, "example.com", "", "/d"), 1001);
    assert_eq!(selected_port(&table, "example.com", "", "/missing"), 1010);
    assert_eq!(selected_port(&table, "sub.example.com", "", "/"), 1020);
    assert_eq!(selected_port(&table, "other.example.com", "", "/"), 1010);
    assert_eq!(selected_port(&table, "xample.com", "", "/"), 1030);
    assert_eq!(selected_port(&table, "unknown.test", "h2", "/d"), 1001);

    let duplicates = FallbackTable::new(vec![
        fallback_tcp("", "", "", 2000),
        fallback_tcp("", "", "", 2001),
    ]);
    assert_eq!(selected_port(&duplicates, "", "", ""), 2001);

    let named_only = FallbackTable::new(vec![fallback_tcp("only.test", "", "", 3000)]);
    assert_eq!(selected_port(&named_only, "only.test", "", ""), 3000);
    assert_eq!(selected_port(&named_only, "sub.only.test", "", ""), 3000);
    assert!(matches!(
        named_only.select(&FallbackRequest::new("other.test", "", "")),
        Err(FallbackError::NoDefaultName)
    ));

    let alpn_only = FallbackTable::new(vec![fallback_tcp("", "h2", "", 4000)]);
    assert_eq!(selected_port(&alpn_only, "", "h2", ""), 4000);
    assert!(matches!(
        alpn_only.select(&FallbackRequest::new("", "", "")),
        Err(FallbackError::NoDefaultAlpn)
    ));

    let path_only = FallbackTable::new(vec![fallback_tcp("", "", "/only", 5000)]);
    assert_eq!(selected_port(&path_only, "", "", "/only"), 5000);
    assert!(matches!(
        path_only.select(&FallbackRequest::new("", "", "/other")),
        Err(FallbackError::NoDefaultPath)
    ));

    let empty = FallbackTable::new([]);
    assert!(empty.is_empty());
    assert!(!table.is_empty());
    assert!(matches!(
        empty.select(&FallbackRequest::default()),
        Err(FallbackError::NoDefaultName)
    ));
}

#[test]
fn http_path_parsing_matches_go_rules() {
    assert_eq!(
        http_request_path(b"GET /foo?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n").as_deref(),
        Some("/foo")
    );
    assert_eq!(
        http_request_path(b"POST /bar HTTP/1.1\r\nHost: x\r\n\r\n").as_deref(),
        Some("/bar")
    );
    assert_eq!(
        http_request_path(b"GET / HTTP/1.0\r\n\r\n").as_deref(),
        Some("/")
    );
    assert_eq!(
        http_request_path(b"GET /ws HTTP/1.1\r\nHost: x\r\n\r\n").as_deref(),
        Some("/ws")
    );
    assert_eq!(http_request_path(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), None);
    assert_eq!(http_request_path(b"GET / HTTP/1.0\r\n"), None);
    assert_eq!(
        http_request_path(b"GET /abc\r\nHost: example.test\r\n\r\n"),
        None
    );
    assert_eq!(http_request_path(b"HELLO WORLD 1234567890abcdef\r\n"), None);
    let long_path = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(100));
    assert_eq!(http_request_path(long_path.as_bytes()), None);
    let request = FallbackRequest::from_http_preface(
        "Example.com",
        "H2",
        b"GET /ws?token=1 HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert_eq!(request.name, "Example.com");
    assert_eq!(request.alpn, "H2");
    assert_eq!(request.path, "/ws");
}

#[test]
fn proxy_protocol_headers_match_go_bytes() {
    let source_v4: SocketAddr = "127.0.0.1:1234".parse().unwrap();
    let local_v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let source_v6: SocketAddr = "[::1]:1234".parse().unwrap();
    let local_v6: SocketAddr = "[::1]:443".parse().unwrap();

    assert!(
        ProxyProtocolVersion::None
            .encode_header(Some(source_v4), Some(local_v4))
            .is_empty()
    );
    assert_eq!(
        ProxyProtocolVersion::from_xver(0).unwrap(),
        ProxyProtocolVersion::None
    );
    assert_eq!(
        ProxyProtocolVersion::from_xver(1)
            .unwrap()
            .encode_header(Some(source_v4), Some(local_v4)),
        b"PROXY TCP4 127.0.0.1 127.0.0.1 1234 443\r\n".to_vec()
    );
    assert_eq!(
        ProxyProtocolVersion::V1.encode_header(Some(source_v6), Some(local_v6)),
        b"PROXY TCP6 ::1 ::1 1234 443\r\n".to_vec()
    );
    assert_eq!(
        ProxyProtocolVersion::V1.encode_header(None, None),
        b"PROXY UNKNOWN\r\n".to_vec()
    );
    assert_eq!(
        ProxyProtocolVersion::V1.encode_header(Some(source_v4), Some(local_v6)),
        b"PROXY UNKNOWN\r\n".to_vec()
    );
    assert_eq!(
        ProxyProtocolVersion::V2.encode_header(Some(source_v4), Some(local_v4)),
        vec![
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11,
            0x00, 0x0c, 127, 0, 0, 1, 127, 0, 0, 1, 0x04, 0xd2, 0x01, 0xbb,
        ]
    );
    let v6 = ProxyProtocolVersion::V2.encode_header(Some(source_v6), Some(local_v6));
    let mut expected_v6 = Vec::new();
    expected_v6.extend_from_slice(&PROXY_V2_SIGNATURE);
    expected_v6.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
    expected_v6.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    expected_v6.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    expected_v6.extend_from_slice(&1234u16.to_be_bytes());
    expected_v6.extend_from_slice(&443u16.to_be_bytes());
    assert_eq!(v6, expected_v6);
    let unknown = ProxyProtocolVersion::V2.encode_header(None, None);
    assert_eq!(&unknown[..12], &PROXY_V2_SIGNATURE);
    assert_eq!(&unknown[12..], &[0x20, 0x00, 0x00, 0x00]);
    let mapped_source: SocketAddr = "[::ffff:127.0.0.1]:1234".parse().unwrap();
    let mapped_local: SocketAddr = "[::ffff:127.0.0.1]:443".parse().unwrap();
    assert_eq!(
        ProxyProtocolVersion::V1.encode_header(Some(mapped_source), Some(mapped_local)),
        b"PROXY TCP4 127.0.0.1 127.0.0.1 1234 443\r\n".to_vec()
    );
    assert!(matches!(
        ProxyProtocolVersion::from_xver(3),
        Err(FallbackError::InvalidXver(3))
    ));
}

#[tokio::test]
async fn fallback_http_get_served_by_local_http_server() {
    let (target, target_task, received) = start_http_fallback(b"hello-fallback").await;
    let table = FallbackTable::new(vec![fallback_to_address("", "", "", target, 0)]);
    let (proxy, server_task) = start_proxy(table, vec![FallbackMetadata::default()]).await;

    let request =
        b"GET /health?probe=1 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(request).await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();

    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "unexpected response: {response:?}"
    );
    assert!(response.ends_with(b"hello-fallback"));
    drop(client);
    assert!(matches!(join(server_task).await.as_slice(), [Ok(())]));
    assert_eq!(received.lock().unwrap().as_slice(), &[request.to_vec()]);
    target_task.abort();
}

#[tokio::test]
async fn fallback_preserves_fragmented_bytes_and_half_close() {
    let (target, target_task) = start_echo_target().await;
    let table = FallbackTable::new(vec![fallback_to_address("", "", "", target, 0)]);
    let (proxy, server_task) = start_proxy(table, vec![FallbackMetadata::default()]).await;

    let request = b"GET /fragmented HTTP/1.1\r\nHost: example.test\r\n\r\nbody-bytes";
    let mut client = TcpStream::connect(proxy).await.unwrap();
    for chunk in request.chunks(5) {
        client.write_all(chunk).await.unwrap();
        client.flush().await.unwrap();
        sleep(Duration::from_millis(1)).await;
    }
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, request);
    assert!(matches!(join(server_task).await.as_slice(), [Ok(())]));
    target_task.abort();
}

#[tokio::test]
async fn fallback_triggers_for_invalid_version_unknown_uuid_and_short_headers() {
    let (target, target_task) = start_echo_target().await;
    let table = FallbackTable::new(vec![fallback_to_address("", "", "", target, 0)]);

    let unknown_uuid = {
        let mut bytes = vec![VLESS_VERSION];
        bytes.extend_from_slice(&[0xAA; 16]);
        bytes.extend_from_slice(b"not-a-known-user");
        bytes
    };
    let payloads = vec![
        b"\x01not-vless-handshake".to_vec(),
        unknown_uuid,
        vec![VLESS_VERSION, 1, 2, 3, 4],
        vec![b'G'],
        b"\x16\x03\x01\x00\x10tls-clienthello-like-bytes".to_vec(),
    ];

    let (proxy, server_task) =
        start_proxy(table, vec![FallbackMetadata::default(); payloads.len()]).await;
    let mut clients = Vec::new();
    for payload in &payloads {
        let payload = payload.clone();
        clients.push(tokio::spawn(
            async move { raw_exchange(proxy, &payload).await },
        ));
    }

    for (client, payload) in clients.into_iter().zip(payloads.iter()) {
        let response = join(client).await;
        assert_eq!(&response, payload);
    }
    let results = join(server_task).await;
    assert_eq!(results.len(), payloads.len());
    assert!(results.iter().all(Result::is_ok));
    target_task.abort();
}

#[tokio::test]
async fn valid_vless_does_not_use_fallback() {
    let (echo_target, echo_task) = start_echo_target().await;
    let (fallback_target, fallback_task, fallback_received) =
        start_responder(b"fallback-used").await;
    let table = FallbackTable::new(vec![fallback_to_address("", "", "", fallback_target, 0)]);

    // TCP, UDP and Mux commands all keep their normal behavior with a fallback
    // table configured.
    let (proxy, server_task) = start_proxy(table, vec![FallbackMetadata::default(); 3]).await;

    let tcp_proxy = proxy;
    let tcp_echo = echo_target;
    let tcp_task = tokio::spawn(async move {
        let stream = TcpStream::connect(tcp_proxy).await.unwrap();
        let mut stream = connect_vless(stream, &client_config(), tcp_destination(tcp_echo))
            .await
            .unwrap();
        stream.write_all(b"vless-tcp").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"vless-tcp");
    });

    let udp_proxy = proxy;
    let udp_echo_target = {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
                if socket.send_to(&buffer[..read], source).await.is_err() {
                    break;
                }
            }
        });
        (address, task)
    };
    let udp_address = udp_echo_target.0;
    let udp_task = tokio::spawn(async move {
        let stream = TcpStream::connect(udp_proxy).await.unwrap();
        let mut session = connect_vless_udp(stream, &client_config(), udp_destination(udp_address))
            .await
            .unwrap();
        session.send_packet(b"vless-udp").await.unwrap();
        let packet = session.recv_packet().await.unwrap();
        assert_eq!(packet, b"vless-udp");
        session.shutdown().await.unwrap();
    });

    let mux_proxy = proxy;
    let mux_echo = echo_target;
    let mux_task = tokio::spawn(async move {
        let stream = TcpStream::connect(mux_proxy).await.unwrap();
        let mux = connect_vless_mux(stream, &client_config()).await.unwrap();
        let mut logical = mux.open_stream(tcp_destination(mux_echo)).await.unwrap();
        logical.write_all(b"vless-mux").await.unwrap();
        logical.flush().await.unwrap();
        timeout(WAIT, logical.shutdown()).await.unwrap().unwrap();
        let mut reply = Vec::new();
        timeout(WAIT, logical.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"vless-mux");
        drop(logical);
        timeout(WAIT, mux.shutdown()).await.unwrap();
        drop(mux);
    });

    join(tcp_task).await;
    join(udp_task).await;
    join(mux_task).await;
    let results = join(server_task).await;
    assert_eq!(results.len(), 3);
    assert!(
        results.iter().all(Result::is_ok),
        "server results: {results:?}"
    );
    assert!(fallback_received.lock().unwrap().is_empty());

    echo_task.abort();
    fallback_task.abort();
    udp_echo_target.1.abort();
}

#[tokio::test]
async fn malformed_after_valid_uuid_and_valid_flow_errors_do_not_fallback() {
    let (fallback_target, fallback_task, fallback_received) =
        start_responder(b"fallback-used").await;
    let table = FallbackTable::new(vec![fallback_to_address("", "", "", fallback_target, 0)]);
    let target: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let mut malformed_addons = vec![VLESS_VERSION];
    malformed_addons.extend_from_slice(user_id().as_bytes());
    malformed_addons.extend_from_slice(&[1, 0x0a]);

    let mut unknown_command = vec![VLESS_VERSION];
    unknown_command.extend_from_slice(user_id().as_bytes());
    unknown_command.extend_from_slice(&[0, 0x09]);

    let vision_header = {
        let mut wire = Vec::new();
        encode_request_header(
            &RequestHeader {
                version: VLESS_VERSION,
                uuid: user_id(),
                addons: Addons {
                    flow: XRV_FLOW.to_owned(),
                    seed: Vec::new(),
                },
                command: RequestCommand::Tcp,
                destination: target.clone(),
            },
            &mut wire,
        )
        .unwrap();
        wire
    };

    let headers = vec![malformed_addons, unknown_command, vision_header];
    let (proxy, server_task) =
        start_proxy(table, vec![FallbackMetadata::default(); headers.len()]).await;
    let mut clients = Vec::new();
    for header in headers {
        clients.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy).await.unwrap();
            client.write_all(&header).await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            timeout(WAIT, client.read_to_end(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert!(reply.is_empty());
        }));
    }
    for client in clients {
        join(client).await;
    }
    let results = join(server_task).await;
    assert!(matches!(
        &results[0],
        Err(ProxyError::Vless(VlessError::Addons(_)))
    ));
    assert!(matches!(
        &results[1],
        Err(ProxyError::Vless(VlessError::UnknownCommand(0x09)))
    ));
    assert!(matches!(
        &results[2],
        Err(ProxyError::Unsupported("VLESS flow"))
    ));
    assert!(fallback_received.lock().unwrap().is_empty());
    fallback_task.abort();
}

#[tokio::test]
async fn fallback_selection_uses_name_alpn_and_path() {
    let (target_a, task_a, _) = start_responder(b"A").await;
    let (target_b, task_b, _) = start_responder(b"B").await;
    let (target_c, task_c, _) = start_responder(b"C").await;
    let (target_d, task_d, _) = start_responder(b"D").await;
    let table = FallbackTable::new(vec![
        fallback_to_address("", "", "", target_a, 0),
        fallback_to_address("example.com", "", "", target_b, 0),
        fallback_to_address("example.com", "h2", "", target_c, 0),
        fallback_to_address("example.com", "", "/ws", target_d, 0),
    ]);
    let cases = [
        (
            FallbackMetadata::new(),
            b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n".as_slice(),
            b"A".as_slice(),
        ),
        (
            FallbackMetadata::new().with_name("example.com"),
            b"GET /foo HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"B".as_slice(),
        ),
        (
            FallbackMetadata::new()
                .with_name("example.com")
                .with_alpn("h2"),
            b"GET /foo HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"C".as_slice(),
        ),
        (
            FallbackMetadata::new().with_name("example.com"),
            b"GET /ws?token=1 HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"D".as_slice(),
        ),
        (
            FallbackMetadata::new().with_name("sub.example.com"),
            b"GET /foo HTTP/1.1\r\nHost: sub.example.com\r\n\r\n".as_slice(),
            b"B".as_slice(),
        ),
        (
            FallbackMetadata::new()
                .with_name("example.com")
                .with_alpn("H2"),
            b"GET /foo HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"C".as_slice(),
        ),
    ];
    let (proxy, server_task) = start_proxy(
        table,
        cases.iter().map(|(meta, _, _)| meta.clone()).collect(),
    )
    .await;
    let mut clients = Vec::new();
    for (_, request, expected) in cases {
        let request = request.to_vec();
        let expected = expected.to_vec();
        clients.push(tokio::spawn(async move {
            let response = raw_exchange(proxy, &request).await;
            assert_eq!(response, expected);
        }));
    }
    for client in clients {
        join(client).await;
    }
    let results = join(server_task).await;
    assert!(results.iter().all(Result::is_ok));
    for task in [task_a, task_b, task_c, task_d] {
        task.abort();
    }
}

#[tokio::test]
async fn fallback_proxy_protocol_v1_v2_and_unknown() {
    let request = b"GET /proxy-protocol HTTP/1.1\r\nHost: x\r\n\r\n";
    for (xver, with_addresses) in [(1u64, true), (2, true), (1, false), (2, false)] {
        let (target, target_task, received) = start_responder(b"ok").await;
        let table = FallbackTable::new(vec![fallback_to_address("", "", "", target, xver)]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let meta = if with_addresses {
                FallbackMetadata::new()
                    .with_addresses(stream.peer_addr().ok(), stream.local_addr().ok())
            } else {
                FallbackMetadata::default()
            };
            let config = server_config();
            handle_vless_with_fallback(
                stream,
                Arc::new(DirectConnector::default()),
                &config,
                &table,
                meta,
            )
            .await
        });

        let mut client = TcpStream::connect(proxy_address).await.unwrap();
        let client_local = client.local_addr().unwrap();
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        timeout(WAIT, client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"ok");
        assert!(matches!(join(server_task).await, Ok(())));

        let mut expected = Vec::new();
        if with_addresses {
            if xver == 1 {
                expected.extend_from_slice(
                    format!(
                        "PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n",
                        client_local.port(),
                        proxy_address.port()
                    )
                    .as_bytes(),
                );
            } else {
                expected.extend_from_slice(&PROXY_V2_SIGNATURE);
                expected.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
                expected.extend_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
                expected.extend_from_slice(&client_local.port().to_be_bytes());
                expected.extend_from_slice(&proxy_address.port().to_be_bytes());
            }
        } else if xver == 1 {
            expected.extend_from_slice(b"PROXY UNKNOWN\r\n");
        } else {
            expected.extend_from_slice(&PROXY_V2_SIGNATURE);
            expected.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        }
        expected.extend_from_slice(request);
        assert_eq!(received.lock().unwrap().as_slice(), &[expected]);
        target_task.abort();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn fallback_unix_socket() {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let unique = NEXT.fetch_add(1, Ordering::SeqCst);
    let socket_path =
        std::env::temp_dir().join(format!("xr-fb-{}-{}.sock", std::process::id(), unique));
    let _ = std::fs::remove_file(&socket_path);
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&received);
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        recorder.lock().unwrap().push(data);
        stream.write_all(b"unix-ok").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let dest = format!("unix://{}", socket_path.display());
    let fallback = FallbackConfig::parse("", "", "", "", &dest, 0).unwrap();
    let table = FallbackTable::new(vec![fallback]);
    let (proxy, server_task) = start_proxy(table, vec![FallbackMetadata::default()]).await;
    let request = b"GET /unix HTTP/1.1\r\nHost: x\r\n\r\n";
    let response = raw_exchange(proxy, request).await;
    assert_eq!(response, b"unix-ok");
    assert!(matches!(join(server_task).await.as_slice(), [Ok(())]));
    join(target_task).await;
    assert_eq!(received.lock().unwrap().as_slice(), &[request.to_vec()]);
    let _ = std::fs::remove_file(&socket_path);
}

#[tokio::test]
async fn fallback_empty_table_returns_error() {
    let table = FallbackTable::new([]);
    let (proxy, server_task) = start_proxy(table, vec![FallbackMetadata::default()]).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let results = join(server_task).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Fallback(FallbackError::NoDefaultName))]
    ));
}

#[tokio::test]
async fn fallback_target_unavailable_returns_error_without_panic() {
    let reserved = TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let unavailable = reserved.local_addr().unwrap();
    drop(reserved);

    let table = FallbackTable::new(vec![fallback_to_address("", "", "", unavailable, 0)]);
    let (proxy, server_task) = start_proxy(table, vec![FallbackMetadata::default()]).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(b"GET /unavailable HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.is_empty());
    let results = join(server_task).await;
    assert!(matches!(
        results.as_slice(),
        [Err(ProxyError::Socket(_) | ProxyError::Io(_))]
    ));
}

struct RecordingFallbackConnector {
    dial: SocketAddr,
    seen: Mutex<Vec<FallbackTarget>>,
}

#[async_trait]
impl FallbackConnector for RecordingFallbackConnector {
    async fn connect(&self, target: &FallbackTarget) -> Result<BoxStream, ProxyError> {
        self.seen.lock().unwrap().push(target.clone());
        let stream = TcpStream::connect(self.dial).await?;
        Ok(Box::new(stream))
    }
}

#[tokio::test]
async fn fallback_custom_connector_is_used() {
    let (echo_target, echo_task) = start_echo_target().await;
    let configured: Destination = "tcp:127.0.0.1:9".parse().unwrap();
    let table = FallbackTable::new(vec![
        FallbackConfig::tcp("", "", "", "127.0.0.1:9", 0).unwrap(),
    ]);
    let connector = Arc::new(RecordingFallbackConnector {
        dial: echo_target,
        seen: Mutex::new(Vec::new()),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let connector_clone = Arc::clone(&connector);
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let config = server_config();
        handle_vless_with_fallback_connector(
            stream,
            Arc::new(DirectConnector::default()),
            &config,
            &table,
            connector_clone.as_ref(),
            FallbackMetadata::default(),
        )
        .await
    });
    let request = b"GET /custom HTTP/1.1\r\nHost: x\r\n\r\n";
    let response = raw_exchange(proxy, request).await;
    assert_eq!(response, request);
    assert!(matches!(join(server_task).await, Ok(())));
    let seen = connector.seen.lock().unwrap().clone();
    assert_eq!(seen, vec![FallbackTarget::Tcp(configured)]);
    echo_task.abort();
}

#[tokio::test]
async fn fallback_multiple_concurrent_connections_with_valid_vless() {
    let (echo_target, echo_task) = start_echo_target().await;
    let (fallback_target, fallback_task, fallback_received) = start_responder(b"fallback-ok").await;
    let table = FallbackTable::new(vec![fallback_to_address("", "", "", fallback_target, 0)]);
    let (proxy, server_task) = start_proxy(table, vec![FallbackMetadata::default(); 4]).await;

    let mut clients = Vec::new();
    for index in 0..2 {
        clients.push(tokio::spawn(async move {
            let stream = TcpStream::connect(proxy).await.unwrap();
            let mut stream = connect_vless(stream, &client_config(), tcp_destination(echo_target))
                .await
                .unwrap();
            let message = format!("vless-{index}");
            stream.write_all(message.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, message.as_bytes());
        }));
    }
    for index in 0..2 {
        clients.push(tokio::spawn(async move {
            let request = format!("GET /fallback/{index} HTTP/1.1\r\nHost: example.test\r\n\r\n");
            let response = raw_exchange(proxy, request.as_bytes()).await;
            assert_eq!(response, b"fallback-ok");
        }));
    }
    for client in clients {
        join(client).await;
    }
    let results = join(server_task).await;
    assert_eq!(results.len(), 4);
    assert!(
        results.iter().all(Result::is_ok),
        "server results: {results:?}"
    );
    assert_eq!(fallback_received.lock().unwrap().len(), 2);
    echo_task.abort();
    fallback_task.abort();
}
