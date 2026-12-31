use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_net::{Destination, Network, Port};
use xrustcore_proxy::{
    DirectConnector, ProxyError,
    http::{
        BasicAuth, MAX_HEADER_BYTES, decode_response,
        server::{HttpServerConfig, handle_http},
    },
    socks::{
        Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, encode_auth, encode_request,
        server::{SocksAuth, SocksServerConfig, handle_socks5},
    },
};

const WAIT: Duration = Duration::from_secs(3);

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

async fn connect_socks(
    config: SocksServerConfig,
) -> (TcpStream, JoinHandle<Result<(), ProxyError>>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_socks5(client, Arc::new(DirectConnector::default()), &config).await
    });
    (TcpStream::connect(address).await.unwrap(), worker)
}

async fn connect_http(config: HttpServerConfig) -> (TcpStream, JoinHandle<Result<(), ProxyError>>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_http(client, Arc::new(DirectConnector::default()), &config).await
    });
    (TcpStream::connect(address).await.unwrap(), worker)
}

async fn join<T>(worker: JoinHandle<T>) -> T {
    timeout(WAIT, worker).await.unwrap().unwrap()
}

fn echo_after_eof(target: TcpListener) -> JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        payload
    })
}

async fn read<const N: usize>(stream: &mut TcpStream) -> [u8; N] {
    let mut buffer = [0; N];
    timeout(WAIT, stream.read_exact(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    buffer
}

async fn read_closed(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    bytes
}

async fn negotiate(stream: &mut TcpStream, methods: &[u8], reply: u8) {
    let mut greeting = vec![5, methods.len().try_into().unwrap()];
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting).await.unwrap();
    assert_eq!(read::<2>(stream).await, [5, reply]);
}

async fn send_socks_auth(stream: &mut TcpStream, password: &str, status: u8) {
    let auth = xrustcore_proxy::socks::SocksAuth {
        username: "user".into(),
        password: password.into(),
    };
    let mut wire = Vec::new();
    encode_auth(&auth, &mut wire).unwrap();
    stream.write_all(&wire).await.unwrap();
    assert_eq!(read::<2>(stream).await, [1, status]);
}

fn socks_config() -> SocksServerConfig {
    SocksServerConfig {
        auth: SocksAuth::UsernamePassword(HashMap::from([("user".into(), "test-pass".into())])),
        ..Default::default()
    }
}

async fn socks_echo(target: TcpListener, auth: bool) {
    let address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let config = if auth {
        socks_config()
    } else {
        SocksServerConfig::default()
    };
    let (mut client, proxy) = connect_socks(config).await;
    negotiate(&mut client, &[0, 2], if auth { 2 } else { 0 }).await;
    if auth {
        send_socks_auth(&mut client, "test-pass", 0).await;
    }
    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: destination(address),
    };
    let mut wire = Vec::new();
    encode_request(&request, &mut wire).unwrap();
    wire.extend_from_slice(b"early data");
    client.write_all(&wire).await.unwrap();

    let mut reply = read::<4>(&mut client).await.to_vec();
    match (address, reply[3]) {
        (SocketAddr::V4(_), 1) => reply.extend_from_slice(&read::<6>(&mut client).await),
        (SocketAddr::V6(_), 4) => reply.extend_from_slice(&read::<18>(&mut client).await),
        _ => panic!("unexpected address type: {reply:?}"),
    }
    let (reply, _) = decode_reply(&reply).unwrap();
    assert_eq!(reply.code, Socks5ReplyCode::Success);
    assert_eq!(reply.address, address.ip().into());
    assert_ne!(reply.port.get(), 0);

    client.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut client).await, b"early data");
    assert_eq!(join(echo).await, b"early data");
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn socks_no_auth_connect_half_close() {
    socks_echo(listener().await, false).await;
}

#[tokio::test]
async fn socks_password_connect_half_close() {
    socks_echo(listener().await, true).await;
}

#[tokio::test]
async fn socks_ipv6_loopback() {
    match TcpListener::bind("[::1]:0").await {
        Ok(target) => socks_echo(target, false).await,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
            ) => {}
        Err(error) => panic!("IPv6 bind: {error}"),
    }
}

#[tokio::test]
async fn socks_rejects_bad_password_and_missing_method() {
    let (mut client, proxy) = connect_socks(socks_config()).await;
    negotiate(&mut client, &[2], 2).await;
    send_socks_auth(&mut client, "wrong", 0xff).await;
    assert!(read_closed(&mut client).await.is_empty());
    assert!(matches!(join(proxy).await, Err(ProxyError::Authentication)));

    let (mut client, proxy) = connect_socks(socks_config()).await;
    negotiate(&mut client, &[0], 0xff).await;
    assert!(read_closed(&mut client).await.is_empty());
    assert!(matches!(join(proxy).await, Err(ProxyError::Authentication)));

    let (mut client, proxy) = connect_socks(SocksServerConfig::default()).await;
    negotiate(&mut client, &[], 0xff).await;
    assert!(read_closed(&mut client).await.is_empty());
    assert!(matches!(join(proxy).await, Err(ProxyError::Authentication)));
}

#[tokio::test]
async fn socks_rejects_unsupported_commands_and_address_type() {
    for (request, code) in [
        (&[5, 2, 0][..], 7),
        (&[5, 3, 0][..], 7),
        (&[5, 0x99, 0][..], 7),
        (&[5, 1, 0, 0x99][..], 8),
    ] {
        let (mut client, proxy) = connect_socks(SocksServerConfig::default()).await;
        negotiate(&mut client, &[0], 0).await;
        client.write_all(request).await.unwrap();
        assert_eq!(
            read::<10>(&mut client).await,
            [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert!(read_closed(&mut client).await.is_empty());
        assert!(join(proxy).await.is_err());
    }
}

fn unlistening_socket() -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    socket
}

#[tokio::test]
async fn socks_connection_refused() {
    let reserved = unlistening_socket();
    let (mut client, proxy) = connect_socks(SocksServerConfig::default()).await;
    negotiate(&mut client, &[0], 0).await;
    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: destination(reserved.local_addr().unwrap()),
    };
    let mut wire = Vec::new();
    encode_request(&request, &mut wire).unwrap();
    client.write_all(&wire).await.unwrap();
    assert_eq!(
        read::<10>(&mut client).await,
        [5, 5, 0, 1, 0, 0, 0, 0, 0, 0]
    );
    assert!(matches!(join(proxy).await, Err(ProxyError::Socket(_))));
}

#[tokio::test]
async fn socks_handshake_deadline() {
    let config = SocksServerConfig {
        handshake_timeout: Duration::from_millis(100),
        ..Default::default()
    };
    let (mut client, proxy) = connect_socks(config).await;
    client.write_all(&[5]).await.unwrap();
    assert!(matches!(
        join(proxy).await,
        Err(ProxyError::Timeout("SOCKS handshake"))
    ));
    assert!(read_closed(&mut client).await.is_empty());
}

#[tokio::test]
async fn http_connect_preserves_early_data_and_half_close() {
    for lowercase in [false, true] {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let echo = echo_after_eof(target);
        let (mut client, proxy) = connect_http(HttpServerConfig::default()).await;
        let request_line = if lowercase {
            format!("connect http://{address}/ HTTP/1.1")
        } else {
            format!("CONNECT {address} HTTP/1.1")
        };
        let request =
            format!("{request_line}\r\nHost: {address}\r\nContent-Length: 10\r\n\r\nearly data");
        client.write_all(request.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let reply = read_closed(&mut client).await;
        let (head, end) = decode_response(&reply).unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(&reply[end..], b"early data");
        assert_eq!(join(echo).await, b"early data");
        join(proxy).await.unwrap();
    }
}

#[tokio::test]
async fn http_connect_acknowledges_before_dial_failure() {
    let reserved = unlistening_socket();
    let (mut client, proxy) = connect_http(HttpServerConfig::default()).await;
    let request = format!(
        "CONNECT {} HTTP/1.1\r\n\r\n",
        reserved.local_addr().unwrap()
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let (response, _) = decode_response(&read_closed(&mut client).await).unwrap();
    assert_eq!(response.status, 200);
    assert!(matches!(join(proxy).await, Err(ProxyError::Socket(_))));
}

async fn read_origin_head(stream: &mut BufReader<TcpStream>) -> String {
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        assert_ne!(stream.read_line(&mut request).await.unwrap(), 0);
    }
    request
}

#[tokio::test]
async fn http_get_rewrites_target_and_strips_hop_headers_in_both_directions() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        assert_eq!(
            read_origin_head(&mut stream).await,
            format!(
                "GET /path?key=value HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nKeep-Alive: timeout=42\r\nX-End: kept\r\nX-Other: gone\r\n\r\n"
            )
        );
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: X-Hop\r\nConnection: X-Other\r\nX-Hop: gone\r\nX-Other: gone\r\nKeep-Alive: timeout=42\r\nX-End: kept\r\n\r\nhellonot part of body").await.unwrap();
        // The proxy must finish on Content-Length even while the target remains open.
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    });

    let config = HttpServerConfig {
        accounts: HashMap::from([("user".into(), "test-pass".into())]),
        ..Default::default()
    };
    let (mut client, proxy) = connect_http(config).await;
    let authorization = BasicAuth::new("user", "test-pass").to_header_value();
    let request = format!(
        "GET http://{address}/path?key=value HTTP/1.1\r\n\
         Host: invalid.example\r\nProxy-Authorization: {authorization}\r\n\
         Proxy-Connection: close\r\nKeep-Alive: timeout=42\r\n\
         Connection: X-Hop\r\nConnection: x-other\r\nX-Hop: gone\r\nX-Other: gone\r\nX-End: kept\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let reply = read_closed(&mut client).await;
    let (head, end) = decode_response(&reply).unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(head.headers.get("Connection"), Some("keep-alive"));
    assert_eq!(head.headers.get("Keep-Alive"), Some("timeout=60"));
    assert_eq!(head.headers.get("X-End"), Some("kept"));
    assert_eq!(head.headers.get("X-Other"), Some("gone"));
    assert!(!head.headers.contains("X-Hop"));
    assert_eq!(&reply[end..], b"hello");
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_post_origin_form_and_chunked_response() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let head = read_origin_head(&mut stream).await;
        assert!(head.starts_with("POST /events HTTP/1.1\r\n"));
        assert!(head.contains("Content-Length: 4\r\n"));
        let mut body = [0; 4];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"ping");
        stream
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </assets>\r\n\r\n\
            HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trace\r\n\r\n\
            2;test=yes\r\npo\r\n2\r\nng\r\n0\r\nX-Trace: end\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let config = HttpServerConfig {
        allow_transparent: true,
        ..Default::default()
    };
    let (mut client, proxy) = connect_http(config).await;
    let request =
        format!("POST /events HTTP/1.0\r\nHost: {address}\r\nContent-Length: 4\r\n\r\nping");
    client.write_all(request.as_bytes()).await.unwrap();
    let reply = read_closed(&mut client).await;
    let (hint, offset) = decode_response(&reply).unwrap();
    assert_eq!(hint.status, 103);
    let (head, end) = decode_response(&reply[offset..]).unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(head.headers.get("Transfer-Encoding"), Some("chunked"));
    assert_eq!(head.headers.get("Trailer"), Some("X-Trace"));
    assert_eq!(
        &reply[offset + end..],
        b"2\r\npo\r\n2\r\nng\r\n0\r\nX-Trace: end\r\n\r\n"
    );
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_final_response_does_not_cancel_incomplete_upload() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        read_origin_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let mut upload = [0; 4];
        stream.read_exact(&mut upload).await.unwrap();
        assert_eq!(&upload, b"body");
    });
    let (client, proxy) = connect_http(HttpServerConfig::default()).await;
    let mut client = BufReader::new(client);
    let request = format!("POST http://{address}/ HTTP/1.1\r\nContent-Length: 4\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let reply = timeout(WAIT, read_origin_head(&mut client)).await.unwrap();
    let (response, _) = decode_response(reply.as_bytes()).unwrap();
    assert_eq!(response.status, 413);
    client.write_all(b"body").await.unwrap();
    assert!(read_closed(client.get_mut()).await.is_empty());
    join(origin).await;
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn http_basic_auth_challenges_missing_and_invalid_credentials() {
    for header in ["", "Proxy-Authorization: Basic dXNlcjp3cm9uZw==\r\n"] {
        let config = HttpServerConfig {
            accounts: HashMap::from([("user".into(), "test-pass".into())]),
            ..Default::default()
        };
        let (mut client, proxy) = connect_http(config).await;
        let request = format!("CONNECT 127.0.0.1:1 HTTP/1.1\r\n{header}\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let (response, _) = decode_response(&read_closed(&mut client).await).unwrap();
        assert_eq!(response.status, 407);
        assert_eq!(
            response.headers.get("Proxy-Authenticate"),
            Some("Basic realm=\"proxy\"")
        );
        assert_eq!(response.headers.len(), 1);
        join(proxy).await.unwrap();
    }
}

#[tokio::test]
async fn http_rejects_invalid_and_unsupported_requests() {
    let oversized = format!(
        "GET http://127.0.0.1/ HTTP/1.1\r\nX: {}\r\n\r\n",
        "a".repeat(MAX_HEADER_BYTES)
    );
    for (request, status) in [
        ("bad\r\n\r\n", None),
        ("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", Some(400)),
        (
            "POST http://127.0.0.1/ HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            None,
        ),
        (oversized.as_str(), None),
        ("GET https://127.0.0.1/ HTTP/1.1\r\n\r\n", Some(501)),
        ("connect example.test:80 HTTP/1.1\r\n\r\n", Some(501)),
        (
            "POST http://127.0.0.1/ HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
            None,
        ),
    ] {
        let (mut client, proxy) = connect_http(HttpServerConfig::default()).await;
        client.write_all(request.as_bytes()).await.unwrap();
        let wire = read_closed(&mut client).await;
        if let Some(status) = status {
            let (response, _) = decode_response(&wire).unwrap();
            assert_eq!(response.status, status);
            assert_eq!(response.headers.contains("Proxy-Connection"), status == 400);
            join(proxy).await.unwrap();
        } else {
            assert!(wire.is_empty());
            assert!(join(proxy).await.is_err());
        }
    }
}

#[tokio::test]
async fn http_malformed_upstream_head_is_503() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (stream, _) = target.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        read_origin_head(&mut stream).await;
        stream
            .write_all(b"X\nHTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
    });
    let (mut client, proxy) = connect_http(HttpServerConfig::default()).await;
    let request = format!("GET http://{address}/ HTTP/1.1\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let (response, _) = decode_response(&read_closed(&mut client).await).unwrap();
    assert_eq!(response.status, 503);
    join(proxy).await.unwrap();
    join(origin).await;
}

#[tokio::test]
async fn http_handshake_deadline() {
    let config = HttpServerConfig {
        handshake_timeout: Duration::from_millis(100),
        ..Default::default()
    };
    let (mut client, proxy) = connect_http(config).await;
    client
        .write_all(b"GET http://127.0.0.1/ HTTP/1.1\r\n")
        .await
        .unwrap();
    assert!(read_closed(&mut client).await.is_empty());
    assert!(matches!(
        join(proxy).await,
        Err(ProxyError::Timeout("HTTP request head"))
    ));
}

#[tokio::test]
async fn http_relay_timeout_closes_both_sockets() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let origin = echo_after_eof(target);
    let config = HttpServerConfig {
        relay_timeout: Duration::from_millis(200),
        ..Default::default()
    };
    let (mut client, proxy) = connect_http(config).await;
    let request = format!("CONNECT {address} HTTP/1.1\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let (response, _) = decode_response(&read_closed(&mut client).await).unwrap();
    assert_eq!(response.status, 200);
    assert!(matches!(
        join(proxy).await,
        Err(ProxyError::Timeout("relay"))
    ));
    assert!(join(origin).await.is_empty());
}
