use std::{convert::Infallible, sync::Arc};

use hyper::{Version, server::conn::http2, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::{RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;

use super::*;

const LIMIT: Duration = Duration::from_secs(3);

#[test]
fn url_backslash_is_path_data_and_cannot_replace_the_host() {
    let base = parse_url(r"https://origin.test/path\file?q=\raw").unwrap();
    assert_eq!(base.path(), "/path%5Cfile");
    assert_eq!(base.query(), Some(r"q=\raw"));
    let next = resolve_location(&base, &HeaderValue::from_static(r"\\other.test\file")).unwrap();
    assert_eq!(next.host_str(), Some("origin.test"));
    assert_eq!(next.path(), "/%5C%5Cother.test%5Cfile");
    assert!(resolve_location(&base, &HeaderValue::from_static(r"//other.test\file")).is_err());
}

#[test]
fn redirect_strips_sensitive_headers_after_leaving_the_original_domain() {
    let initial = Url::parse("https://user:pass@example.com/first").unwrap();
    let subdomain = Url::parse("https://sub.example.com/second").unwrap();
    let other = Url::parse("https://example.com.other.test/third").unwrap();
    let original = HeaderMap::from_iter([
        (
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer example"),
        ),
        (header::COOKIE, HeaderValue::from_static("a=b")),
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/dns-message"),
        ),
        (
            header::ACCEPT,
            HeaderValue::from_static("application/dns-message"),
        ),
    ]);
    let mut strip_sensitive = false;
    let same_domain = redirect_headers(
        &original,
        &initial,
        &initial,
        &subdomain,
        &mut strip_sensitive,
        false,
    )
    .unwrap();
    assert_eq!(same_domain[header::REFERER], "https://example.com/first");
    assert_eq!(same_domain[header::AUTHORIZATION], "Bearer example");
    assert_eq!(same_domain[header::COOKIE], "a=b");
    assert!(same_domain.contains_key(header::CONTENT_TYPE));

    for (prev, next) in [(&subdomain, &other), (&other, &initial)] {
        let stripped =
            redirect_headers(&original, &initial, prev, next, &mut strip_sensitive, true).unwrap();
        assert!(!stripped.contains_key(header::AUTHORIZATION));
        assert!(!stripped.contains_key(header::COOKIE));
        assert!(!stripped.contains_key(header::CONTENT_TYPE));
        assert!(stripped.contains_key(header::ACCEPT));
    }
}

#[test]
fn resolver_only_decodes_and_strips_headers_for_automatically_negotiated_gzip() {
    let mut request = HeaderMap::new();
    assert!(!resolver::request_gzip(&Method::HEAD, &mut request));
    request.insert(header::RANGE, HeaderValue::from_static("bytes=0-9"));
    assert!(!resolver::request_gzip(&Method::POST, &mut request));
    request.remove(header::RANGE);
    request.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    assert!(!resolver::request_gzip(&Method::POST, &mut request));
    request.clear();
    assert!(resolver::request_gzip(&Method::POST, &mut request));
    assert_eq!(request[header::ACCEPT_ENCODING], "gzip");

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(b"answer").unwrap();
    let compressed = encoder.finish().unwrap();
    for automatically_negotiated in [true, false] {
        let mut headers = HeaderMap::from_iter([
            (header::CONTENT_ENCODING, HeaderValue::from_static("GZIP")),
            (header::CONTENT_LENGTH, HeaderValue::from(compressed.len())),
        ]);
        let mut body = resolver::Body::new(&mut headers, automatically_negotiated, 100);
        for byte in &compressed {
            body.push(std::slice::from_ref(byte)).unwrap();
        }
        let received = body.finish().unwrap();
        if automatically_negotiated {
            assert!(headers.is_empty());
            assert_eq!(received, b"answer");
        } else {
            assert!(headers.contains_key(header::CONTENT_ENCODING));
            assert!(headers.contains_key(header::CONTENT_LENGTH));
            assert_eq!(received, compressed);
        }
    }
}

#[tokio::test]
async fn authenticated_connect_proxy_negotiates_and_verifies_origin_http2() {
    let cert = rcgen::generate_simple_self_signed(vec!["origin.test".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    #[allow(deprecated, reason = "use the workspace ring TLS provider")]
    let provider = rustls::crypto::ring::default_provider();
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let (mut client, _) = proxy.accept().await.unwrap();
        let head = read_head(&mut client).await;
        assert!(
            head.starts_with("CONNECT origin.test:443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            head.contains("\r\nProxy-Authorization: Basic cHJveHk6cGFzcw==\r\n"),
            "{head}"
        );
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        let mut origin = TcpStream::connect(origin_addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut origin).await;
    });
    let origin = tokio::spawn(async move {
        let (socket, _) = origin.accept().await.unwrap();
        let tls = TlsAcceptor::from(Arc::new(server))
            .accept(socket)
            .await
            .unwrap();
        let _ = http2::Builder::new(TokioExecutor::new())
            .serve_connection(
                TokioIo::new(tls),
                service_fn(|request: Request<Incoming>| async move {
                    assert_eq!(request.version(), Version::HTTP_2);
                    assert_eq!(request.uri().authority().unwrap(), "origin.test");
                    let agent = request.headers().get(header::USER_AGENT);
                    match request.uri().path() {
                        "/default" => assert_eq!(agent.unwrap(), "Go-http-client/2.0"),
                        "/explicit" => assert_eq!(agent.unwrap(), "test-agent"),
                        "/empty" => assert!(agent.is_none()),
                        path => panic!("unexpected path {path}"),
                    }
                    assert_eq!(
                        request.headers()[header::AUTHORIZATION],
                        "Basic dXNlcjpzZWNyZXQ="
                    );
                    assert_eq!(request.headers()[header::ACCEPT_ENCODING], "gzip");
                    assert!(!request.headers().contains_key(header::CONNECTION));
                    assert!(!request.headers().contains_key(header::PROXY_AUTHORIZATION));
                    Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from_static(b"{}"))))
                }),
            )
            .await;
    });
    let proxies = ProxyConfig::with_proxy("", &format!("http://proxy:pass@{proxy_addr}"));
    let client = HttpClient::with_connector(
        LIMIT,
        Connector::new(LIMIT, None, proxies).with_roots(roots),
    );
    for (path, ua) in [
        ("default", None),
        ("explicit", Some("test-agent")),
        ("empty", Some("")),
    ] {
        let mut headers = HeaderMap::new();
        if let Some(ua) = ua {
            headers.insert(header::USER_AGENT, HeaderValue::from_static(ua));
        }
        let response = client
            .send(
                Url::parse(&format!("https://user:secret@origin.test/{path}")).unwrap(),
                Method::GET,
                headers,
                None,
                false,
            )
            .await
            .unwrap();
        assert_eq!(response.read(BodyLimit::Reject(1024)).await.unwrap(), b"{}");
    }
    drop(client);
    proxy.abort();
    origin.abort();
}

#[tokio::test]
async fn refused_http2_stream_replays_post_body() {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    #[allow(deprecated, reason = "use the workspace ring TLS provider")]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];

    timeout_at(Instant::now() + 2 * LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = parse_url(&format!("https://{}/", listener.local_addr().unwrap())).unwrap();
        let (finished, close) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap();
            let mut connection = ::h2::server::handshake(tls).await.unwrap();
            let (first, mut rejected) = connection.accept().await.unwrap().unwrap();
            assert_eq!(first.method(), Method::POST);
            rejected.send_reset(::h2::Reason::REFUSED_STREAM);
            drop(first);
            drop(rejected);
            let (request, mut response) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), Method::POST);
            let exchange = async {
                let mut body = request.into_body();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    data.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(data, b"replay me");
                response
                    .send_response(http::Response::new(()), true)
                    .unwrap();
            };
            tokio::pin!(exchange);
            tokio::select! {
                () = &mut exchange => {}
                _ = connection.accept() => panic!("unexpected third request"),
            }
            tokio::select! {
                _ = close => {}
                request = connection.accept() => assert!(request.is_none(), "unexpected third request"),
            }
        });
        let client = HttpClient::with_connector(
            LIMIT,
            Connector::new(LIMIT, None, ProxyConfig::default()).with_roots(roots),
        );
        let response = client
            .send(
                url,
                Method::POST,
                HeaderMap::new(),
                Some(Bytes::from_static(b"replay me")),
                false,
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        finished.send(()).unwrap();
        peer.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_proxy_reports_the_response_reason() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxies =
        ProxyConfig::with_proxy("", &format!("http://{}", listener.local_addr().unwrap()));
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert!(
            read_head(&mut socket)
                .await
                .starts_with("CONNECT origin.test:443 ")
        );
        socket
            .write_all(b"HTTP/1.1 407 VPN login required\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let client = HttpClient::with_connector(LIMIT, Connector::new(LIMIT, None, proxies));
    let result = client
        .send(
            parse_url("https://origin.test/").unwrap(),
            Method::GET,
            HeaderMap::new(),
            None,
            false,
        )
        .await;
    let error = result.err().expect("CONNECT must fail").to_string();
    assert!(error.ends_with("VPN login required"), "{error}");
    peer.await.unwrap();
}

#[tokio::test]
async fn socks_proxy_encodes_mapped_ipv4_and_rejects_empty_auth_username() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut peer, _) = proxy.accept().await.unwrap();
        let mut greeting = [0; 4];
        peer.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 2, 0, 2]);
        peer.write_all(&[5, 2]).await.unwrap();
        assert!(
            peer.read_u8().await.is_err(),
            "empty username must not be sent"
        );

        let (mut peer, _) = proxy.accept().await.unwrap();
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        peer.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 1, 0, 80]);
        peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        assert!(read_head(&mut peer).await.starts_with("GET /direct "));
        peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    });
    for (scheme, auth) in [("socks5h", ":password@"), ("socks5", "")] {
        let proxies = ProxyConfig::with_proxy(&format!("{scheme}://{auth}{addr}"), "");
        let client = HttpClient::with_connector(LIMIT, Connector::new(LIMIT, None, proxies));
        let result = client
            .send(
                parse_url("http://[::ffff:192.0.2.1]/direct").unwrap(),
                Method::GET,
                HeaderMap::new(),
                None,
                false,
            )
            .await;
        if auth.is_empty() {
            assert_eq!(result.unwrap().status(), StatusCode::NO_CONTENT);
        } else {
            let error = result.err().expect("invalid SOCKS credentials").to_string();
            assert!(error.ends_with("invalid username/password"), "{error}");
        }
    }
    peer.await.unwrap();
}

#[tokio::test]
async fn overall_deadline_covers_headers_and_body_after_redirect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert!(read_head(&mut socket).await.starts_with("GET /start "));
        socket
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /slow\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert!(read_head(&mut socket).await.starts_with("GET /slow "));
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\npartial")
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    let timeout = Duration::from_millis(200);
    let client = HttpClient::new(timeout, None);
    let response = client
        .send(
            Url::parse(&format!("http://{origin}/start")).unwrap(),
            Method::GET,
            HeaderMap::new(),
            None,
            false,
        )
        .await
        .unwrap();
    let error = response.read(BodyLimit::Reject(1024)).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    server.abort();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        assert!(read_head(&mut socket).await.starts_with("GET /stall "));
        std::future::pending::<()>().await;
    });
    let result = client
        .send(
            Url::parse(&format!("http://{origin}/stall")).unwrap(),
            Method::GET,
            HeaderMap::new(),
            None,
            false,
        )
        .await;
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
    server.abort();
}

#[tokio::test]
async fn stale_connection_retries_get_but_does_not_replay_post() {
    for (method, retry) in [(Method::GET, true), (Method::POST, false)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn({
            let method = method.clone();
            async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_head(&mut socket).await;
                let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                socket.write_all(response).await.unwrap();
                assert!(read_head(&mut socket).await.starts_with(method.as_str()));
                drop(socket);
                if retry {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    assert!(read_head(&mut socket).await.starts_with(method.as_str()));
                    socket.write_all(response).await.unwrap();
                }
            }
        });
        let client = HttpClient::new(LIMIT, None);
        client
            .send(endpoint.clone(), Method::GET, HeaderMap::new(), None, false)
            .await
            .unwrap()
            .read(BodyLimit::Discard)
            .await
            .unwrap();
        let result = client
            .send(endpoint, method, HeaderMap::new(), None, false)
            .await;
        if retry {
            assert!(result.is_ok(), "{:?}", result.err());
        } else {
            assert!(result.is_err());
        }
        tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn http1_user_agent_and_small_redirect_bodies_reuse_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!("http://{}/start", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_head(&mut socket).await;
        assert!(request.starts_with("GET /start "));
        assert!(request.contains("\r\nUser-Agent: Go-http-client/1.1\r\n"));
        let mut reply =
            b"HTTP/1.1 302 Found\r\nLocation: /chunked\r\nContent-Length: 2048\r\n\r\n".to_vec();
        reply.resize(reply.len() + 2048, b'a');
        socket.write_all(&reply).await.unwrap();
        let request = read_head(&mut socket).await;
        assert!(request.starts_with("GET /chunked "));
        assert!(request.contains("\r\nUser-Agent: Go-http-client/1.1\r\n"));
        socket.write_all(b"HTTP/1.1 302 Found\r\nLocation: /end\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n").await.unwrap();
        for (path, agent) in [
            ("/end", Some("Go-http-client/1.1")),
            ("/start", Some("explicit")),
            ("/start", None),
        ] {
            let request = read_head(&mut socket).await;
            assert!(request.starts_with(&format!("GET {path} ")));
            let agent_header = request
                .lines()
                .find(|line| line.starts_with("User-Agent: "));
            assert_eq!(
                agent_header.and_then(|line| line.strip_prefix("User-Agent: ")),
                agent
            );
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
    });
    let client = HttpClient::new(LIMIT, None);
    for ua in [None, Some("explicit"), Some("")] {
        let mut headers = HeaderMap::new();
        if let Some(ua) = ua {
            headers.insert(header::USER_AGENT, HeaderValue::from_static(ua));
        }
        let response = client
            .send(endpoint.clone(), Method::GET, headers, None, false)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.read(BodyLimit::Discard).await.unwrap().is_empty());
    }
    tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn truncate_caps_a_crossing_frame_and_decompressed_gzip() {
    for gzip in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_head(&mut socket).await;
            let mut body = b"first-rest".to_vec();
            if gzip {
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                encoder.write_all(&body).unwrap();
                body = encoder.finish().unwrap();
            }
            let encoding = if gzip {
                "Content-Encoding: gzip\r\n"
            } else {
                ""
            };
            let mut wire = format!(
                "HTTP/1.1 200 OK\r\n{encoding}Content-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            wire.extend(body);
            socket.write_all(&wire).await.unwrap();
        });
        let client = HttpClient::new(LIMIT, None);
        let response = client
            .send(endpoint, Method::GET, HeaderMap::new(), None, false)
            .await
            .unwrap();
        assert_eq!(
            response.read(BodyLimit::Truncate(5)).await.unwrap(),
            b"first"
        );
        tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
    }
}

async fn read_head(socket: &mut TcpStream) -> String {
    let mut head = Vec::new();
    loop {
        head.push(socket.read_u8().await.unwrap());
        if head.ends_with(b"\r\n\r\n") {
            return String::from_utf8(head).unwrap();
        }
        assert!(head.len() < 8192);
    }
}
