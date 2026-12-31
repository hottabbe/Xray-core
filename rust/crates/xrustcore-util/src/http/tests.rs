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
                    assert_eq!(request.uri(), "https://origin.test/config.json");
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
    let response = client
        .send(
            Url::parse("https://user:secret@origin.test/config.json").unwrap(),
            Method::GET,
            HeaderMap::new(),
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(response.read(BodyLimit::Reject(1024)).await.unwrap(), b"{}");
    drop(client);
    proxy.abort();
    origin.abort();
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
