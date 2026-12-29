use std::{collections::HashMap, future::Future, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, AddressError, Destination, Network, Port};
use xrustcore_proto::xray::{
    common::{
        net::{IpOrDomain, ip_or_domain},
        protocol::{ServerEndpoint, User},
        serial::TypedMessage,
    },
    proxy::http as proto,
};
use xrustcore_proxy::{
    DirectConnector, ProxyError,
    http::{
        BasicAuth, HttpError, HttpProxyClientConfig, HttpProxyConfigError, HttpProxyError,
        HttpRequest, MAX_HEADER_BYTES, MAX_STATUS_LINE_LEN, connect_http_proxy,
        connect_http_proxy_with_timeout, decode_request,
        server::{HttpServerConfig, handle_http},
    },
};

const WAIT: Duration = Duration::from_secs(5);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

fn tcp(address: Address, port: u16) -> Destination {
    Destination::new(Network::Tcp, address, Port::new(port)).unwrap()
}

fn domain_destination(domain: &str, port: u16) -> Destination {
    tcp(Address::Domain(domain.to_owned()), port)
}

fn destination(address: SocketAddr) -> Destination {
    tcp(address.ip().into(), address.port())
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn join<T>(worker: JoinHandle<T>) -> T {
    timeout(WAIT, worker).await.unwrap().unwrap()
}

async fn read_closed(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut bytes = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    bytes
}

async fn spawn_proxy<F, Fut>(handler: F) -> (SocketAddr, JoinHandle<()>)
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (stream, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
        handler(stream).await;
    });
    (address, worker)
}

async fn read_http_request(stream: &mut TcpStream) -> (Vec<u8>, HttpRequest) {
    let mut raw = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        timeout(WAIT, stream.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        raw.push(byte[0]);
        if raw.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let (request, consumed) = decode_request(&raw).unwrap();
    assert_eq!(consumed, raw.len());
    (raw, request)
}

fn echo_payload_after_eof(target: TcpListener) -> JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let (mut stream, _) = timeout(WAIT, target.accept()).await.unwrap().unwrap();
        let mut payload = Vec::new();
        timeout(WAIT, stream.read_to_end(&mut payload))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        payload
    })
}

#[test]
fn http_proxy_config_defaults_and_builders() {
    let config = HttpProxyClientConfig::default();
    assert_eq!(config.auth, None);
    assert!(config.headers.is_empty());
    assert_eq!(config.timeout, DEFAULT_TIMEOUT);
    assert_eq!(config.server, None);

    let server = tcp(Address::Ipv4("127.0.0.1".parse().unwrap()), 8080);
    let config = HttpProxyClientConfig::new()
        .with_credentials("user", "pass")
        .with_header("User-Agent", "xrustcore-test")
        .with_timeout(Duration::from_secs(4))
        .with_server(server.clone());
    assert_eq!(config.auth, Some(BasicAuth::new("user", "pass")));
    assert_eq!(config.headers.get("user-agent"), Some("xrustcore-test"));
    assert_eq!(config.timeout, Duration::from_secs(4));
    assert_eq!(config.server, Some(server));

    let auth = BasicAuth::new("a", "b");
    let config = HttpProxyClientConfig::new().with_auth(auth.clone());
    assert_eq!(config.auth, Some(auth));
}

#[tokio::test]
async fn http_connect_wire_format_for_domain_ipv4_ipv6_targets() {
    let targets = [
        (domain_destination("example.com", 443), "example.com:443"),
        (
            tcp(Address::Ipv4("192.0.2.1".parse().unwrap()), 8080),
            "192.0.2.1:8080",
        ),
        (
            tcp(Address::Ipv6("2001:db8::1".parse().unwrap()), 8443),
            "[2001:db8::1]:8443",
        ),
    ];
    for (target, authority) in targets {
        let expected_target = target.clone();
        let expected_authority = authority.to_owned();
        let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
            let (raw, request) = read_http_request(&mut stream).await;
            assert_eq!(request.method, "CONNECT");
            assert_eq!(request.version, xrustcore_proxy::http::HttpVersion::Http11);
            assert_eq!(
                request.headers.get("Host"),
                Some(expected_authority.as_str())
            );
            assert_eq!(request.headers.get("Proxy-Connection"), Some("Keep-Alive"));
            assert_eq!(request.headers.get("Proxy-Authorization"), None);
            assert_eq!(request.destination(Port::new(80)).unwrap(), expected_target);
            let expected_prefix =
                format!("CONNECT {expected_authority} HTTP/1.1\r\nHost: {expected_authority}\r\n");
            assert!(raw.starts_with(expected_prefix.as_bytes()));
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let _stream = connect_http_proxy(stream, &HttpProxyClientConfig::default(), target)
            .await
            .unwrap();
        join(worker).await;
    }
}

#[tokio::test]
async fn http_connect_exact_request_bytes_without_and_with_auth() {
    // No auth, domain target: exact bytes matching encode_connect_request.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let (raw, _) = read_http_request(&mut stream).await;
        assert_eq!(
            raw,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let _stream = connect_http_proxy(
        stream,
        &HttpProxyClientConfig::default(),
        domain_destination("example.com", 443),
    )
    .await
    .unwrap();
    join(worker).await;

    // Basic auth: base64(user:pass) and Proxy-Authorization header.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let (raw, request) = read_http_request(&mut stream).await;
        assert_eq!(
            raw,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: Keep-Alive\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        );
        assert_eq!(
            request.headers.get("Proxy-Authorization"),
            Some("Basic dXNlcjpwYXNz")
        );
        assert_eq!(request.basic_auth().unwrap(), Some(BasicAuth::new("user", "pass")));
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
    })
    .await;
    let config = HttpProxyClientConfig::new().with_credentials("user", "pass");
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let _stream = connect_http_proxy(stream, &config, domain_destination("example.com", 443))
        .await
        .unwrap();
    join(worker).await;

    // Passwords containing ':' are encoded whole.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let (_, request) = read_http_request(&mut stream).await;
        assert_eq!(
            request.headers.get("Proxy-Authorization"),
            Some("Basic dXNlcjpwYTpzcw==")
        );
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
    })
    .await;
    let config = HttpProxyClientConfig::new().with_credentials("user", "pa:ss");
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let _stream = connect_http_proxy(stream, &config, domain_destination("example.com", 443))
        .await
        .unwrap();
    join(worker).await;
}

#[tokio::test]
async fn http_connect_custom_headers_and_forced_proxy_connection() {
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let (_, request) = read_http_request(&mut stream).await;
        assert_eq!(request.headers.get("User-Agent"), Some("xrustcore-test/1"));
        assert_eq!(request.headers.get("X-Custom"), Some("value"));
        // Go takes Host from the CONNECT target and forces Proxy-Connection Keep-Alive.
        assert_eq!(request.headers.get("Host"), Some("example.com:443"));
        assert_eq!(request.headers.get("Proxy-Connection"), Some("Keep-Alive"));
        assert_eq!(
            request.basic_auth().unwrap(),
            Some(BasicAuth::new("user", "pass"))
        );
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
    })
    .await;
    let config = HttpProxyClientConfig::new()
        .with_credentials("user", "pass")
        .with_header("User-Agent", "xrustcore-test/1")
        .with_header("X-Custom", "value")
        .with_header("Host", "ignored.example")
        .with_header("Proxy-Connection", "close");
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let _stream = connect_http_proxy(stream, &config, domain_destination("example.com", 443))
        .await
        .unwrap();
    join(worker).await;
}

#[tokio::test]
async fn http_connect_no_auth_tunnel_echo_over_rust_server() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = echo_payload_after_eof(target);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (client, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
        handle_http(
            client,
            Arc::new(DirectConnector::default()),
            &HttpServerConfig::default(),
        )
        .await
    });
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_http_proxy(
        stream,
        &HttpProxyClientConfig::default(),
        destination(target_addr),
    )
    .await
    .unwrap();
    stream.write_all(b"http-connect-echo").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut stream).await, b"http-connect-echo");
    join(server).await.unwrap();
    assert_eq!(join(echo).await, b"http-connect-echo");
}

#[tokio::test]
async fn http_connect_basic_auth_ok_and_407_over_rust_server() {
    let accounts = HashMap::from([("user".to_owned(), "pass".to_owned())]);
    let config = HttpServerConfig {
        accounts: accounts.clone(),
        ..Default::default()
    };

    // Correct credentials: tunnel succeeds.
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = echo_payload_after_eof(target);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server_config = config.clone();
    let server = tokio::spawn(async move {
        let (client, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
        handle_http(client, Arc::new(DirectConnector::default()), &server_config).await
    });
    let client_config = HttpProxyClientConfig::new().with_credentials("user", "pass");
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_http_proxy(stream, &client_config, destination(target_addr))
        .await
        .unwrap();
    stream.write_all(b"auth-tunnel").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut stream).await, b"auth-tunnel");
    join(server).await.unwrap();
    assert_eq!(join(echo).await, b"auth-tunnel");

    // Wrong credentials: proxy answers 407 and client maps it.
    for client_config in [
        HttpProxyClientConfig::new().with_credentials("user", "wrong"),
        HttpProxyClientConfig::default(),
    ] {
        let proxy = listener().await;
        let proxy_addr = proxy.local_addr().unwrap();
        let server_config = config.clone();
        let server = tokio::spawn(async move {
            let (client, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
            handle_http(client, Arc::new(DirectConnector::default()), &server_config).await
        });
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let error = connect_http_proxy(stream, &client_config, destination(target_addr))
            .await
            .err()
            .unwrap();
        match error {
            ProxyError::HttpProxy(HttpProxyError::ProxyAuthenticationRequired { reason }) => {
                assert_eq!(reason, "Proxy Authentication Required");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(matches!(
            join(server).await,
            Err(ProxyError::Authentication)
        ));
    }
}

#[tokio::test]
async fn http_connect_status_errors_and_http10_success() {
    let cases: [(&[u8], u16, &str, HttpProxyError); 5] = [
        (
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\n\r\n",
            407,
            "Proxy Authentication Required",
            HttpProxyError::ProxyAuthenticationRequired {
                reason: "Proxy Authentication Required".into(),
            },
        ),
        (
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            403,
            "Forbidden",
            HttpProxyError::Forbidden {
                reason: "Forbidden".into(),
            },
        ),
        (
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
            502,
            "Bad Gateway",
            HttpProxyError::BadGateway {
                reason: "Bad Gateway".into(),
            },
        ),
        (
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
            503,
            "Service Unavailable",
            HttpProxyError::UnexpectedStatus {
                status: 503,
                reason: "Service Unavailable".into(),
            },
        ),
        (
            b"HTTP/1.1 204 No Content\r\n\r\n",
            204,
            "No Content",
            HttpProxyError::UnexpectedStatus {
                status: 204,
                reason: "No Content".into(),
            },
        ),
    ];
    for (response, status, reason, expected) in cases {
        let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
            let _ = read_http_request(&mut stream).await;
            stream.write_all(response).await.unwrap();
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let error = connect_http_proxy(
            stream,
            &HttpProxyClientConfig::default(),
            domain_destination("example.com", 443),
        )
        .await
        .err()
        .unwrap();
        let ProxyError::HttpProxy(actual) = &error else {
            panic!("unexpected error: {error:?}");
        };
        assert_eq!(actual, &expected);
        assert_eq!(actual.status(), status);
        assert_eq!(actual.reason(), reason);
        join(worker).await;
    }

    // HTTP/1.0 200 is accepted just like Go's http.ReadResponse.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let (_, request) = read_http_request(&mut stream).await;
        assert_eq!(request.method, "CONNECT");
        stream
            .write_all(b"HTTP/1.0 200 Connection established\r\n\r\n")
            .await
            .unwrap();
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let _stream = connect_http_proxy(
        stream,
        &HttpProxyClientConfig::default(),
        domain_destination("example.com", 443),
    )
    .await
    .unwrap();
    join(worker).await;
}

#[tokio::test]
async fn http_connect_early_data_and_large_leftover_preserved() {
    let early: Vec<u8> = (0..4096u32).map(|index| (index % 251) as u8).collect();
    let server_early = early.clone();
    let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
        let _ = read_http_request(&mut stream).await;
        let mut wire = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
        wire.extend_from_slice(&server_early);
        stream.write_all(&wire).await.unwrap();
        let mut payload = [0u8; 11];
        timeout(WAIT, stream.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&payload, b"client-data");
        stream.write_all(b"reply").await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_http_proxy(
        stream,
        &HttpProxyClientConfig::default(),
        domain_destination("example.com", 443),
    )
    .await
    .unwrap();
    let mut received = vec![0u8; early.len()];
    timeout(WAIT, stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, early);
    stream.write_all(b"client-data").await.unwrap();
    let mut reply = [0u8; 5];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reply");
    join(worker).await;
}

#[tokio::test]
async fn http_connect_fragmented_headers_and_early_data() {
    let response = b"HTTP/1.1 200 Connection Established\r\nX-Test: fragmented\r\n\r\nEARLY";
    let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
        let _ = read_http_request(&mut stream).await;
        for byte in response {
            stream.write_all(&[*byte]).await.unwrap();
            stream.flush().await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_http_proxy(
        stream,
        &HttpProxyClientConfig::default(),
        domain_destination("example.com", 443),
    )
    .await
    .unwrap();
    let mut early = [0u8; 5];
    timeout(WAIT, stream.read_exact(&mut early))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&early, b"EARLY");
    join(worker).await;
}

#[tokio::test]
async fn http_connect_malformed_and_oversized_responses() {
    let cases: [(&[u8], HttpError); 6] = [
        (b"garbage", HttpError::Truncated),
        (b"HTTP/1.1 200 OK\n\n", HttpError::InvalidLineEnding),
        (b"HTTP/1.1 abc\r\n\r\n", HttpError::InvalidStatusLine),
        (
            b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n",
            HttpError::InvalidHeaderLine,
        ),
        (
            b"HTTP/1.1 200 OK\r\nX-Bad: a\x00b\r\n\r\n",
            HttpError::InvalidHeaderValue,
        ),
        (
            b"HTTP/1.1 200 OK\r\nX-Bad: \xff\r\n\r\n",
            HttpError::InvalidHeaderValue,
        ),
    ];
    for (response, expected) in cases {
        let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
            let _ = read_http_request(&mut stream).await;
            stream.write_all(response).await.unwrap();
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let error = connect_http_proxy(
            stream,
            &HttpProxyClientConfig::default(),
            domain_destination("example.com", 443),
        )
        .await
        .err()
        .unwrap();
        assert!(
            matches!(&error, ProxyError::Http(actual) if *actual == expected),
            "{response:?}: {error:?}"
        );
        join(worker).await;
    }

    // Empty response / immediate EOF.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let _ = read_http_request(&mut stream).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_http_proxy(
        stream,
        &HttpProxyClientConfig::default(),
        domain_destination("example.com", 443),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(error, ProxyError::Http(HttpError::Truncated)));
    join(worker).await;

    // Oversized status line.
    let mut oversized_line = b"HTTP/1.1 200 ".to_vec();
    oversized_line.extend(std::iter::repeat_n(b'a', MAX_STATUS_LINE_LEN));
    oversized_line.extend_from_slice(b"\r\n\r\n");
    let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
        let _ = read_http_request(&mut stream).await;
        let _ = stream.write_all(&oversized_line).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_http_proxy(
        stream,
        &HttpProxyClientConfig::default(),
        domain_destination("example.com", 443),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ProxyError::Http(HttpError::StatusLineTooLong)
    ));
    join(worker).await;

    // Oversized header block.
    let mut oversized_headers = b"HTTP/1.1 200 OK\r\nX-Large: ".to_vec();
    oversized_headers.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES + 10));
    oversized_headers.extend_from_slice(b"\r\n\r\n");
    let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
        let _ = read_http_request(&mut stream).await;
        let _ = stream.write_all(&oversized_headers).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_http_proxy(
        stream,
        &HttpProxyClientConfig::default(),
        domain_destination("example.com", 443),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        error,
        ProxyError::Http(HttpError::HeadersTooLarge)
    ));
    join(worker).await;
}

#[tokio::test]
async fn http_connect_truncated_head_prefixes_do_not_panic() {
    let valid = b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n";
    for prefix in 0..valid.len() {
        let response = valid[..prefix].to_vec();
        let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
            let _ = read_http_request(&mut stream).await;
            stream.write_all(&response).await.unwrap();
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let result = connect_http_proxy(
            stream,
            &HttpProxyClientConfig::default(),
            domain_destination("example.com", 443),
        )
        .await;
        assert!(result.is_err(), "prefix {prefix}");
        join(worker).await;
    }
}

#[tokio::test]
async fn http_connect_timeout_override_and_cancellation() {
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let _ = read_http_request(&mut stream).await;
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = HttpProxyClientConfig::new().with_timeout(Duration::from_millis(50));
    let error = connect_http_proxy(stream, &config, domain_destination("example.com", 443))
        .await
        .err()
        .unwrap();
    assert!(matches!(error, ProxyError::Timeout("HTTP proxy handshake")));
    join(worker).await;

    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let _ = read_http_request(&mut stream).await;
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = HttpProxyClientConfig::new().with_timeout(Duration::from_secs(5));
    let error = connect_http_proxy_with_timeout(
        stream,
        &config,
        domain_destination("example.com", 443),
        Duration::from_millis(50),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(error, ProxyError::Timeout("HTTP proxy handshake")));
    join(worker).await;

    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let _ = read_http_request(&mut stream).await;
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(WAIT, stream.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = HttpProxyClientConfig::default();
    let target = domain_destination("example.com", 443);
    let task = tokio::spawn(async move { connect_http_proxy(stream, &config, target).await });
    sleep(Duration::from_millis(30)).await;
    task.abort();
    let result = timeout(WAIT, task).await.unwrap();
    assert!(result.is_err());
    assert!(result.err().unwrap().is_cancelled());
    join(worker).await;
}

#[tokio::test]
async fn http_connect_validation_errors_happen_before_io() {
    let cases: [(&str, Destination, HttpProxyClientConfig, String); 5] = [
        (
            "udp",
            Destination::new(
                Network::Udp,
                Address::Ipv4("127.0.0.1".parse().unwrap()),
                Port::new(53),
            )
            .unwrap(),
            HttpProxyClientConfig::default(),
            "HTTP proxy non-TCP destination".into(),
        ),
        (
            "unix",
            Destination::new(
                Network::Unix,
                Address::Unix("proxy.sock".into()),
                Port::new(0),
            )
            .unwrap(),
            HttpProxyClientConfig::default(),
            "HTTP proxy non-TCP destination".into(),
        ),
        (
            "bad header name",
            domain_destination("example.com", 80),
            HttpProxyClientConfig::new().with_header("Bad Header", "x"),
            "invalid HTTP header name".into(),
        ),
        (
            "bad header value",
            domain_destination("example.com", 80),
            HttpProxyClientConfig::new().with_header("X-Test", "line\r\nInjected: yes"),
            "invalid HTTP header value".into(),
        ),
        (
            "bad domain",
            domain_destination("bad domain", 80),
            HttpProxyClientConfig::default(),
            "malformed request target".into(),
        ),
    ];
    for (_name, target, config, expected_message) in cases {
        let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
            let bytes = read_closed(&mut stream).await;
            assert!(bytes.is_empty(), "unexpected request bytes: {bytes:?}");
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let error = connect_http_proxy(stream, &config, target)
            .await
            .err()
            .unwrap();
        assert!(
            error.to_string().contains(&expected_message),
            "expected {expected_message:?}, got {error:?}"
        );
        join(worker).await;
    }
}

#[tokio::test]
async fn http_connect_multiple_sequential_connections() {
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..6 {
            let (mut stream, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
            let _ = read_http_request(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut payload = Vec::new();
            timeout(WAIT, stream.read_to_end(&mut payload))
                .await
                .unwrap()
                .unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    for index in 0..6u8 {
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let mut stream = connect_http_proxy(
            stream,
            &HttpProxyClientConfig::default(),
            domain_destination("example.com", 443),
        )
        .await
        .unwrap();
        let payload = [b'h', index];
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(read_closed(&mut stream).await, payload);
    }
    join(server).await;
}

fn proto_server(address: IpOrDomain, port: u32, user: Option<User>) -> ServerEndpoint {
    ServerEndpoint {
        address: Some(address),
        port,
        user,
    }
}

fn proto_ip(bytes: Vec<u8>) -> IpOrDomain {
    IpOrDomain {
        address: Some(ip_or_domain::Address::Ip(bytes)),
    }
}

fn proto_domain(domain: &str) -> IpOrDomain {
    IpOrDomain {
        address: Some(ip_or_domain::Address::Domain(domain.into())),
    }
}

fn proto_user(username: &str, password: &str) -> User {
    User {
        level: 1,
        email: "ignored@example.com".into(),
        account: Some(TypedMessage::pack(&proto::Account {
            username: username.into(),
            password: password.into(),
        })),
    }
}

#[test]
fn http_proxy_proto_config_conversion_and_errors() {
    let config = proto::ClientConfig {
        server: Some(proto_server(
            proto_ip(vec![127, 0, 0, 1]),
            8080,
            Some(proto_user("user", "pass")),
        )),
        header: vec![
            proto::Header {
                key: "User-Agent".into(),
                value: "xrustcore".into(),
            },
            proto::Header {
                key: "X-Test".into(),
                value: "one".into(),
            },
            proto::Header {
                key: "X-Test".into(),
                value: "two".into(),
            },
        ],
    };
    let converted = HttpProxyClientConfig::try_from(&config).unwrap();
    assert_eq!(converted.auth, Some(BasicAuth::new("user", "pass")));
    assert_eq!(converted.headers.get("User-Agent"), Some("xrustcore"));
    // Later proto headers overwrite earlier values, matching Go's Header.Set.
    assert_eq!(converted.headers.get("X-Test"), Some("two"));
    assert_eq!(converted.headers.get_all("X-Test"), vec!["two"]);
    assert_eq!(
        converted.server,
        Some(tcp(Address::Ipv4("127.0.0.1".parse().unwrap()), 8080))
    );
    assert_eq!(converted.timeout, DEFAULT_TIMEOUT);
    assert_eq!(
        HttpProxyClientConfig::try_from(config.clone()).unwrap(),
        converted
    );

    let ipv6 = proto::ClientConfig {
        server: Some(proto_server(proto_ip(vec![0; 16]), 8081, None)),
        header: vec![],
    };
    let converted = HttpProxyClientConfig::try_from(&ipv6).unwrap();
    assert_eq!(converted.auth, None);
    assert_eq!(
        converted.server,
        Some(tcp(Address::Ipv6("::".parse().unwrap()), 8081))
    );
    let domain = proto::ClientConfig {
        server: Some(proto_server(proto_domain("proxy.example"), 8082, None)),
        header: vec![],
    };
    let converted = HttpProxyClientConfig::try_from(&domain).unwrap();
    assert_eq!(
        converted.server,
        Some(domain_destination("proxy.example", 8082))
    );

    assert!(matches!(
        HttpProxyClientConfig::try_from(&proto::ClientConfig::default()),
        Err(HttpProxyConfigError::MissingServer)
    ));
    let mut missing_address = config.clone();
    missing_address.server.as_mut().unwrap().address = None;
    assert!(matches!(
        HttpProxyClientConfig::try_from(&missing_address),
        Err(HttpProxyConfigError::MissingAddress)
    ));
    let mut missing_inner = config.clone();
    missing_inner.server.as_mut().unwrap().address = Some(IpOrDomain { address: None });
    assert!(matches!(
        HttpProxyClientConfig::try_from(&missing_inner),
        Err(HttpProxyConfigError::MissingAddress)
    ));
    let bad_ip = proto::ClientConfig {
        server: Some(proto_server(proto_ip(vec![1, 2, 3]), 8080, None)),
        header: vec![],
    };
    assert!(matches!(
        HttpProxyClientConfig::try_from(&bad_ip),
        Err(HttpProxyConfigError::InvalidIpLength(3))
    ));
    let zero_port = proto::ClientConfig {
        server: Some(proto_server(proto_ip(vec![127, 0, 0, 1]), 0, None)),
        header: vec![],
    };
    assert!(matches!(
        HttpProxyClientConfig::try_from(&zero_port),
        Err(HttpProxyConfigError::InvalidPort(0))
    ));
    let big_port = proto::ClientConfig {
        server: Some(proto_server(proto_ip(vec![127, 0, 0, 1]), 70_000, None)),
        header: vec![],
    };
    assert!(matches!(
        HttpProxyClientConfig::try_from(&big_port),
        Err(HttpProxyConfigError::InvalidPort(70_000))
    ));
    let missing_account = proto::ClientConfig {
        server: Some(proto_server(
            proto_ip(vec![127, 0, 0, 1]),
            8080,
            Some(User::default()),
        )),
        header: vec![],
    };
    assert!(matches!(
        HttpProxyClientConfig::try_from(&missing_account),
        Err(HttpProxyConfigError::MissingAccount)
    ));
    let wrong_account = proto::ClientConfig {
        server: Some(proto_server(
            proto_ip(vec![127, 0, 0, 1]),
            8080,
            Some(User {
                level: 0,
                email: String::new(),
                account: Some(TypedMessage::pack(
                    &xrustcore_proto::xray::proxy::socks::Account {
                        username: "u".into(),
                        password: "p".into(),
                    },
                )),
            }),
        )),
        header: vec![],
    };
    assert!(matches!(
        HttpProxyClientConfig::try_from(&wrong_account),
        Err(HttpProxyConfigError::Account(_))
    ));
    let bad_domain = proto::ClientConfig {
        server: Some(proto_server(proto_domain("bad domain"), 8080, None)),
        header: vec![],
    };
    assert!(matches!(
        HttpProxyClientConfig::try_from(&bad_domain),
        Err(HttpProxyConfigError::Address(AddressError::Address))
    ));
}
