use std::{collections::HashMap, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_proxy::{
    DirectConnector, ProxyError,
    http::{
        BasicAuth, HttpResponse, MAX_HEADER_BYTES, decode_response,
        server::{HttpServerConfig, handle_http},
    },
};

const WAIT: Duration = Duration::from_secs(3);

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn join<T>(worker: JoinHandle<T>) -> T {
    timeout(WAIT, worker).await.unwrap().unwrap()
}

fn unlistening_socket() -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    socket
}

async fn start_proxy(config: HttpServerConfig) -> (TestClient, JoinHandle<Result<(), ProxyError>>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_http(client, Arc::new(DirectConnector::default()), &config).await
    });
    let stream = TcpStream::connect(address).await.unwrap();
    (TestClient::new(stream), worker)
}

struct TestClient {
    reader: BufReader<TcpStream>,
}

impl TestClient {
    fn new(stream: TcpStream) -> Self {
        Self {
            reader: BufReader::new(stream),
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        let writer = self.reader.get_mut();
        timeout(WAIT, writer.write_all(bytes))
            .await
            .unwrap()
            .unwrap();
        timeout(WAIT, writer.flush()).await.unwrap().unwrap();
    }

    async fn shutdown(&mut self) {
        let _ = self.reader.get_mut().shutdown().await;
    }

    async fn read_to_eof(&mut self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match timeout(WAIT, self.reader.read_to_end(&mut bytes))
            .await
            .unwrap()
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(error) => panic!("read_to_eof: {error}"),
        }
        bytes
    }

    async fn read_head(&mut self) -> HttpResponse {
        let mut head = Vec::new();
        loop {
            let mut line = Vec::new();
            let read = timeout(WAIT, self.reader.read_until(b'\n', &mut line))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(read, 0, "unexpected EOF while reading response head");
            head.extend_from_slice(&line);
            if line == b"\r\n" {
                break;
            }
        }
        let (response, _) = decode_response(&head).unwrap();
        response
    }

    async fn read_body(&mut self, response: &HttpResponse) -> (Vec<u8>, Vec<(String, String)>) {
        if (100..200).contains(&response.status) || matches!(response.status, 204 | 304) {
            return (Vec::new(), Vec::new());
        }
        if response
            .headers
            .get("Transfer-Encoding")
            .is_some_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
            })
        {
            return read_chunked(&mut self.reader).await;
        }
        if let Some(length) = response.headers.get("Content-Length") {
            let length: usize = length.parse().unwrap();
            let mut body = vec![0u8; length];
            timeout(WAIT, self.reader.read_exact(&mut body))
                .await
                .unwrap()
                .unwrap();
            return (body, Vec::new());
        }
        let mut body = Vec::new();
        timeout(WAIT, self.reader.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        (body, Vec::new())
    }

    async fn read_response(&mut self) -> (HttpResponse, Vec<u8>, Vec<(String, String)>) {
        loop {
            let response = self.read_head().await;
            if (100..200).contains(&response.status) {
                continue;
            }
            let (body, trailers) = self.read_body(&response).await;
            return (response, body, trailers);
        }
    }
}

async fn read_crlf_line(reader: &mut (impl AsyncBufRead + Unpin)) -> Vec<u8> {
    let mut line = Vec::new();
    let read = timeout(WAIT, reader.read_until(b'\n', &mut line))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(read, 0, "unexpected EOF in chunked body");
    assert!(line.ends_with(b"\r\n"), "line without CRLF: {line:?}");
    line.truncate(line.len() - 2);
    line
}

async fn read_chunked(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> (Vec<u8>, Vec<(String, String)>) {
    let mut body = Vec::new();
    let mut trailers = Vec::new();
    loop {
        let line = read_crlf_line(reader).await;
        let text = String::from_utf8(line).unwrap();
        let digits = text.split(';').next().unwrap().trim();
        let size = u64::from_str_radix(digits, 16).unwrap();
        if size == 0 {
            break;
        }
        let mut chunk = vec![0u8; size as usize];
        timeout(WAIT, reader.read_exact(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        timeout(WAIT, reader.read_exact(&mut crlf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&crlf, b"\r\n");
    }
    loop {
        let line = read_crlf_line(reader).await;
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8(line).unwrap();
        let (name, value) = text.split_once(':').unwrap();
        trailers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    (body, trailers)
}

async fn read_origin_head(reader: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let read = timeout(WAIT, reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(read, 0, "unexpected EOF while reading origin request head");
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    head
}

fn header_line(head: &str, name: &str) -> Option<String> {
    for line in head.split("\r\n").skip(1) {
        if let Some((key, value)) = line.split_once(':')
            && key.eq_ignore_ascii_case(name)
        {
            return Some(value.trim().to_owned());
        }
    }
    None
}

fn assert_no_header(head: &str, name: &str) {
    assert_eq!(
        header_line(head, name),
        None,
        "unexpected {name} header in {head:?}"
    );
}

async fn respond_fixed(target: TcpListener, status: &'static str, body: &'static [u8]) {
    let (stream, _) = target.accept().await.unwrap();
    let mut reader = BufReader::new(stream);
    let _head = read_origin_head(&mut reader).await;
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let writer = reader.get_mut();
    writer.write_all(response.as_bytes()).await.unwrap();
    writer.write_all(body).await.unwrap();
}

#[tokio::test]
async fn http_keep_alive_http11_multiple_get_and_post() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(head.starts_with("GET /one HTTP/1.1\r\n"), "{head:?}");
            assert_eq!(header_line(&head, "Host"), Some(address.to_string()));
            assert_eq!(header_line(&head, "Connection").as_deref(), Some("close"));
            assert_no_header(&head, "Proxy-Connection");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-Origin: one\r\n\r\none")
                .await
                .unwrap();
        }
        {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(head.starts_with("POST /two HTTP/1.1\r\n"), "{head:?}");
            assert_eq!(header_line(&head, "Content-Length").as_deref(), Some("4"));
            let mut body = [0u8; 4];
            timeout(WAIT, reader.read_exact(&mut body))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&body, b"ping");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\npong")
                .await
                .unwrap();
        }
    });
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    client
        .send(
            format!(
                "GET http://{address}/one HTTP/1.1\r\nHost: ignored.invalid\r\nX-Test: 1\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"one");
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
    assert_eq!(response.headers.get("Proxy-Connection"), Some("keep-alive"));
    assert_eq!(response.headers.get("Keep-Alive"), Some("timeout=60"));
    assert_eq!(response.headers.get("X-Origin"), Some("one"));

    client
        .send(
            format!("POST http://{address}/two HTTP/1.1\r\nContent-Length: 4\r\n\r\nping")
                .as_bytes(),
        )
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 201);
    assert_eq!(body, b"pong");
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_keep_alive_close_and_http10_rules() {
    // HTTP/1.1 + Connection: close.
    {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let origin = tokio::spawn(respond_fixed(target, "200 OK", b"ok"));
        let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
        client
            .send(format!("GET http://{address}/ HTTP/1.1\r\nConnection: close\r\n\r\n").as_bytes())
            .await;
        let (response, body, _) = client.read_response().await;
        assert_eq!(response.status, 200);
        assert_eq!(body, b"ok");
        assert_eq!(response.headers.get("Connection"), Some("close"));

        assert!(client.read_to_eof().await.is_empty());
        join(origin).await;
        join(proxy).await.unwrap();
    }

    // HTTP/1.0 defaults to close.
    {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let origin = tokio::spawn(respond_fixed(target, "200 OK", b"ok"));
        let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
        client
            .send(format!("GET http://{address}/ HTTP/1.0\r\n\r\n").as_bytes())
            .await;
        let (response, body, _) = client.read_response().await;
        assert_eq!(response.status, 200);
        assert_eq!(body, b"ok");
        assert_eq!(response.headers.get("Connection"), Some("close"));
        assert!(client.read_to_eof().await.is_empty());
        join(origin).await;
        join(proxy).await.unwrap();
    }

    // HTTP/1.0 with Proxy-Connection: keep-alive.
    {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(head.starts_with("GET /first HTTP/1.0\r\n"), "{head:?}");
            reader
                .get_mut()
                .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nfirst")
                .await
                .unwrap();
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(head.starts_with("GET /second HTTP/1.0\r\n"), "{head:?}");
            reader
                .get_mut()
                .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
                .await
                .unwrap();
        });
        let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
        client
            .send(
                format!(
                    "GET http://{address}/first HTTP/1.0\r\nProxy-Connection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
        let (response, body, _) = client.read_response().await;
        assert_eq!(body, b"first");
        assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
        client
            .send(format!("GET http://{address}/second HTTP/1.0\r\n\r\n").as_bytes())
            .await;
        let (response, body, _) = client.read_response().await;
        assert_eq!(body, b"second");
        assert_eq!(response.headers.get("Connection"), Some("close"));
        assert!(client.read_to_eof().await.is_empty());
        join(origin).await;
        join(proxy).await.unwrap();
    }

    // HTTP/1.1 + Proxy-Connection: close.
    {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let origin = tokio::spawn(respond_fixed(target, "200 OK", b"ok"));
        let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
        client
            .send(
                format!("GET http://{address}/ HTTP/1.1\r\nProxy-Connection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await;
        let (response, body, _) = client.read_response().await;
        assert_eq!(body, b"ok");
        assert_eq!(response.headers.get("Connection"), Some("close"));
        assert!(client.read_to_eof().await.is_empty());
        join(origin).await;
        join(proxy).await.unwrap();
    }
}

#[tokio::test]
async fn http_pipelined_requests_on_one_connection() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        for expected in ["/a", "/b"] {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(
                head.starts_with(&format!("GET {expected} HTTP/1.1\r\n")),
                "{head:?}"
            );
            let body = expected.trim_start_matches('/');
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    let requests =
        format!("GET http://{address}/a HTTP/1.1\r\n\r\nGET http://{address}/b HTTP/1.1\r\n\r\n");
    client.send(requests.as_bytes()).await;
    let (first, body, _) = client.read_response().await;
    assert_eq!(first.status, 200);
    assert_eq!(body, b"a");
    let (second, body, _) = client.read_response().await;
    assert_eq!(second.status, 200);
    assert_eq!(body, b"b");
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_chunked_request_streaming_extensions_trailers_and_keep_alive() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(head.starts_with("POST /upload HTTP/1.1\r\n"), "{head:?}");
            assert_eq!(
                header_line(&head, "Transfer-Encoding")
                    .map(|value| value.to_ascii_lowercase())
                    .as_deref(),
                Some("chunked")
            );
            assert_no_header(&head, "Content-Length");
            assert_no_header(&head, "Trailer");
            let (body, trailers) = read_chunked(&mut reader).await;
            assert_eq!(body, b"hello world");
            assert_eq!(trailers, vec![("x-trail".to_owned(), "end".to_owned())]);
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        }
        {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(head.starts_with("GET /next HTTP/1.1\r\n"), "{head:?}");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
                .await
                .unwrap();
        }
    });
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    let request = format!(
        "POST http://{address}/upload HTTP/1.1\r\n\
         Transfer-Encoding: chunked\r\nTrailer: X-Trail\r\n\r\n\
         5;foo=bar\r\nhello\r\n6\r\n world\r\n0\r\nX-Trail: end\r\n\r\n"
    );
    client.send(request.as_bytes()).await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"ok");
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));

    client
        .send(format!("GET http://{address}/next HTTP/1.1\r\n\r\n").as_bytes())
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"two");
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_chunked_response_forwarded_with_trailers_and_keep_alive() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(head.starts_with("GET /chunked HTTP/1.1\r\n"), "{head:?}");
            reader
                .get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\
                      Connection: X-Hop\r\nX-Hop: gone\r\nX-Keep: yes\r\n\r\n\
                      5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-End: yes\r\n\r\n",
                )
                .await
                .unwrap();
        }
        {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            assert!(head.starts_with("GET /second HTTP/1.1\r\n"), "{head:?}");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nagain")
                .await
                .unwrap();
        }
    });
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    client
        .send(format!("GET http://{address}/chunked HTTP/1.1\r\n\r\n").as_bytes())
        .await;
    let (response, body, trailers) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"hello world");
    assert_eq!(trailers, vec![("x-end".to_owned(), "yes".to_owned())]);
    assert_eq!(response.headers.get("X-Keep"), Some("yes"));
    assert!(!response.headers.contains("X-Hop"));
    assert!(!response.headers.contains("Trailer"));
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
    assert!(
        response
            .headers
            .get("Transfer-Encoding")
            .is_some_and(|value| value.eq_ignore_ascii_case("chunked"))
    );

    client
        .send(format!("GET http://{address}/second HTTP/1.1\r\n\r\n").as_bytes())
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"again");
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_basic_auth_407_keeps_connection_then_authorized_request() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let head = read_origin_head(&mut reader).await;
        assert!(head.starts_with("GET /auth HTTP/1.1\r\n"), "{head:?}");
        assert_no_header(&head, "Proxy-Authorization");
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nauth-ok")
            .await
            .unwrap();
    });
    let config = HttpServerConfig {
        accounts: HashMap::from([("user".into(), "test-pass".into())]),
        ..Default::default()
    };
    let (mut client, proxy) = start_proxy(config.clone()).await;
    let request = format!("GET http://{address}/auth HTTP/1.1\r\n\r\n");
    client.send(request.as_bytes()).await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 407);
    assert!(body.is_empty());
    assert_eq!(
        response.headers.get("Proxy-Authenticate"),
        Some("Basic realm=\"proxy\"")
    );
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
    assert_eq!(response.headers.get("Content-Length"), Some("0"));

    let authorization = BasicAuth::new("user", "test-pass").to_header_value();
    client
        .send(
            format!(
                "GET http://{address}/auth HTTP/1.1\r\nProxy-Authorization: {authorization}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"auth-ok");
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();

    // An unauthorized request with a body cannot be kept alive safely.
    let (mut client, proxy) = start_proxy(config).await;
    client
        .send(
            format!("POST http://{address}/auth HTTP/1.1\r\nContent-Length: 4\r\n\r\nping")
                .as_bytes(),
        )
        .await;
    let (response, _, _) = client.read_response().await;
    assert_eq!(response.status, 407);
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert!(client.read_to_eof().await.is_empty());
    assert!(matches!(join(proxy).await, Err(ProxyError::Authentication)));
}

#[tokio::test]
async fn http_405_keeps_connection_alive() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(respond_fixed(target, "200 OK", b"ok"));
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    client
        .send(format!("DELETE http://{address}/ HTTP/1.1\r\n\r\n").as_bytes())
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 405);
    assert!(body.is_empty());
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
    assert!(
        response
            .headers
            .get("Allow")
            .is_some_and(|value| value.contains("CONNECT") && value.contains("GET"))
    );
    client
        .send(format!("GET http://{address}/ HTTP/1.1\r\n\r\n").as_bytes())
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"ok");
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_hop_by_hop_headers_removed_and_connection_headers_rewritten() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let head = read_origin_head(&mut reader).await;
        assert!(head.starts_with("GET / HTTP/1.1\r\n"), "{head:?}");
        for name in [
            "Proxy-Connection",
            "Proxy-Authenticate",
            "Proxy-Authorization",
            "TE",
            "Trailer",
            "Upgrade",
            "Keep-Alive",
            "X-Remove",
        ] {
            assert_no_header(&head, name);
        }
        assert_eq!(header_line(&head, "X-End").as_deref(), Some("kept"));
        assert_eq!(header_line(&head, "Connection").as_deref(), Some("close"));
        reader
            .get_mut()
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: X-Hop\r\nX-Hop: gone\r\n\
                  Proxy-Connection: close\r\nKeep-Alive: timeout=1\r\n\
                  Proxy-Authenticate: Basic realm=\"x\"\r\nTE: trailers\r\nTrailer: X-T\r\n\
                  Upgrade: h2c\r\nX-End: kept\r\n\r\nok",
            )
            .await
            .unwrap();
    });
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    let request = format!(
        "GET http://{address}/ HTTP/1.1\r\n\
         Connection: X-Remove\r\nX-Remove: secret\r\n\
         Proxy-Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n\
         Proxy-Authenticate: Basic realm=\"c\"\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\
         TE: trailers\r\nTrailer: X-C\r\nUpgrade: websocket\r\nX-End: kept\r\n\r\n"
    );
    client.send(request.as_bytes()).await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"ok");
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
    assert_eq!(response.headers.get("Proxy-Connection"), Some("keep-alive"));
    assert_eq!(response.headers.get("Keep-Alive"), Some("timeout=60"));
    assert_eq!(response.headers.get("X-End"), Some("kept"));
    for name in [
        "X-Hop",
        "Proxy-Authenticate",
        "TE",
        "Trailer",
        "Upgrade",
        "Proxy-Authorization",
    ] {
        assert!(!response.headers.contains(name), "response kept {name}");
    }
    assert!(!response.headers.contains("Transfer-Encoding"));
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_502_bad_gateway_can_keep_connection_alive() {
    let reserved = unlistening_socket();
    let reserved_address = reserved.local_addr().unwrap();
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(respond_fixed(target, "200 OK", b"up"));
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    client
        .send(format!("GET http://{reserved_address}/ HTTP/1.1\r\n\r\n").as_bytes())
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 502);
    assert!(body.is_empty());
    assert_eq!(response.headers.get("Connection"), Some("keep-alive"));
    client
        .send(format!("GET http://{address}/ HTTP/1.1\r\n\r\n").as_bytes())
        .await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"up");
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();

    // Connection: close still closes after 502 and surfaces the dial error.
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    client
        .send(
            format!("GET http://{reserved_address}/ HTTP/1.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
    let (response, _, _) = client.read_response().await;
    assert_eq!(response.status, 502);
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert!(client.read_to_eof().await.is_empty());
    assert!(matches!(join(proxy).await, Err(ProxyError::Socket(_))));
}

#[tokio::test]
async fn http_body_limits_truncated_and_malformed_chunked_upload() {
    // Content-Length larger than configured limit is rejected before dialing.
    {
        let config = HttpServerConfig {
            max_request_body_bytes: Some(4),
            ..Default::default()
        };
        let (mut client, proxy) = start_proxy(config).await;
        client
            .send(b"POST http://127.0.0.1/ HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")
            .await;
        let (response, _, _) = client.read_response().await;
        assert_eq!(response.status, 413);
        assert_eq!(response.headers.get("Connection"), Some("close"));
        assert!(client.read_to_eof().await.is_empty());
        assert!(matches!(
            join(proxy).await,
            Err(ProxyError::InvalidMessage(_))
        ));
    }

    // Chunked body exceeding the limit is rejected while streaming.
    {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let _head = read_origin_head(&mut reader).await;
            let mut rest = Vec::new();
            let _ = timeout(WAIT, reader.read_to_end(&mut rest)).await;
        });
        let config = HttpServerConfig {
            max_request_body_bytes: Some(4),
            ..Default::default()
        };
        let (mut client, proxy) = start_proxy(config).await;
        client
            .send(
                format!(
                    "POST http://{address}/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                     5\r\nhello\r\n0\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
        let (response, _, _) = client.read_response().await;
        assert_eq!(response.status, 413);
        assert_eq!(response.headers.get("Connection"), Some("close"));
        assert!(client.read_to_eof().await.is_empty());
        assert!(matches!(
            join(proxy).await,
            Err(ProxyError::InvalidMessage(_))
        ));
        join(origin).await;
    }

    // Truncated Content-Length request body returns 400 and closes.
    {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let _head = read_origin_head(&mut reader).await;
            let mut rest = Vec::new();
            let _ = timeout(WAIT, reader.read_to_end(&mut rest)).await;
        });
        let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
        client
            .send(
                format!("POST http://{address}/ HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc")
                    .as_bytes(),
            )
            .await;
        client.shutdown().await;
        let (response, _, _) = client.read_response().await;
        assert_eq!(response.status, 400);
        assert_eq!(response.headers.get("Connection"), Some("close"));
        assert!(matches!(join(proxy).await, Err(ProxyError::Io(_))));
        join(origin).await;
    }

    // Malformed chunk size and oversized chunk-size line both return 400.
    let long_chunk_line = format!("{}\r\n", "a".repeat(9000));
    for chunk_line in ["Z\r\n", long_chunk_line.as_str()] {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let _head = read_origin_head(&mut reader).await;
            let mut rest = Vec::new();
            let _ = timeout(WAIT, reader.read_to_end(&mut rest)).await;
        });
        let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
        let request = format!(
            "POST http://{address}/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{chunk_line}"
        );
        client.send(request.as_bytes()).await;
        let (response, _, _) = client.read_response().await;
        assert_eq!(response.status, 400);
        assert_eq!(response.headers.get("Connection"), Some("close"));
        assert!(matches!(
            join(proxy).await,
            Err(ProxyError::InvalidMessage(_))
        ));
        join(origin).await;
    }
}

#[tokio::test]
async fn http_expect_100_continue_is_forwarded_and_body_uploaded() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let head = read_origin_head(&mut reader).await;
        assert!(head.starts_with("POST /expect HTTP/1.1\r\n"), "{head:?}");
        assert_eq!(
            header_line(&head, "Expect").as_deref(),
            Some("100-continue")
        );
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
        let mut body = [0u8; 4];
        timeout(WAIT, reader.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&body, b"ping");
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
    });
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    client
        .send(
            format!(
                "POST http://{address}/expect HTTP/1.1\r\nExpect: 100-continue\r\n\
                 Content-Length: 4\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
    let interim = client.read_head().await;
    assert_eq!(interim.status, 100);
    let _ = client.read_body(&interim).await;
    client.send(b"ping").await;
    let (response, body, _) = client.read_response().await;
    assert_eq!(response.status, 200);
    assert_eq!(body, b"ok");
    client.shutdown().await;
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_multiple_clients_and_aborted_handler_closes_streams() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, _) = target.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let head = read_origin_head(&mut reader).await;
            let marker = header_line(&head, "X-Marker").unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{marker}",
                marker.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let config = HttpServerConfig::default();
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let (client, _) = proxy.accept().await.unwrap();
            let config = config.clone();
            tasks.push(tokio::spawn(async move {
                handle_http(client, Arc::new(DirectConnector::default()), &config).await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    });
    let mut clients = Vec::new();
    for index in 0..3 {
        let mut client = TestClient::new(TcpStream::connect(proxy_address).await.unwrap());
        client
            .send(
                format!("GET http://{address}/ HTTP/1.1\r\nX-Marker: client-{index}\r\n\r\n")
                    .as_bytes(),
            )
            .await;
        clients.push((client, format!("client-{index}")));
    }
    for (mut client, marker) in clients {
        let (response, body, _) = client.read_response().await;
        assert_eq!(response.status, 200);
        assert_eq!(body, marker.as_bytes());
        client.shutdown().await;
    }
    join(origin).await;
    join(server).await;

    // Aborting the handler closes both the client and target sockets.
    let target = listener().await;
    let target_address = target.local_addr().unwrap();
    let target_end = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut received = Vec::new();
        let _ = timeout(WAIT, stream.read_to_end(&mut received)).await;
    });
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let handler = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_http(
            client,
            Arc::new(DirectConnector::default()),
            &HttpServerConfig::default(),
        )
        .await
    });
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    client
        .write_all(format!("CONNECT {target_address} HTTP/1.1\r\n\r\npayload").as_bytes())
        .await
        .unwrap();
    let mut reply = [0u8; 12];
    timeout(WAIT, client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    // Read the remaining head bytes.
    let mut rest = Vec::new();
    timeout(WAIT, async {
        let mut byte = [0u8; 1];
        while client.read_exact(&mut byte).await.is_ok() {
            rest.push(byte[0]);
            if rest.ends_with(b"\r\n\r\n") {
                break;
            }
        }
    })
    .await
    .unwrap();
    handler.abort();
    let join_error = timeout(WAIT, handler).await.unwrap().unwrap_err();
    assert!(join_error.is_cancelled());
    let mut trailing = Vec::new();
    let _ = timeout(WAIT, client.read_to_end(&mut trailing)).await;
    join(target_end).await;
}

#[tokio::test]
async fn http_headers_too_large_still_rejected_400() {
    let oversized = format!(
        "GET http://127.0.0.1/ HTTP/1.1\r\nX: {}\r\n\r\n",
        "a".repeat(MAX_HEADER_BYTES)
    );
    let (mut client, proxy) = start_proxy(HttpServerConfig::default()).await;
    client.send(oversized.as_bytes()).await;
    let (response, _, _) = client.read_response().await;
    assert_eq!(response.status, 400);
    assert_eq!(response.headers.get("Connection"), Some("close"));
    assert!(client.read_to_eof().await.is_empty());
    assert!(matches!(join(proxy).await, Err(ProxyError::Http(_))));
}
