use super::*;
use crate::{DialContext, ListenContext, MemoryStreamConfig, finalmask::SudokuConfig, raw};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Notify,
};
use xrustcore_proto::TypedMessage;
use xrustcore_session::CancellationToken;

#[test]
fn nat_groups_filter_family_deduplicate_and_bound_expansion() {
    let local = ["127.0.0.1:42".parse().unwrap()];
    let addrs = [
        "192.0.2.3:12",
        "192.0.2.3:12",
        "192.0.2.3:10",
        "192.0.2.4:30",
        "192.0.2.4:40",
        "[::1]:10",
        "192.0.2.5:65534",
        "192.0.2.5:65535",
    ];
    let candidates = candidates(&local, addrs.map(|s| s.parse().unwrap()).into()).unwrap();
    assert_eq!(
        candidates.iter().map(SocketAddr::port).collect::<Vec<_>>(),
        [10, 11, 12, 13, 14, 15, 16, 30, 40, 65534, 65535]
    );
}

fn config(http: SocketAddr, stun: SocketAddr) -> Config {
    Config {
        scheme: "http".into(),
        host: http.ip().to_string(),
        port: http.port().to_string(),
        token: "api-token".into(),
        id: "room".into(),
        ip_mode: "v4".into(),
        stun_servers: vec![stun.to_string()],
        ..Default::default()
    }
}

#[test]
fn invalid_config_and_unsupported_gateway_mapping_are_explicit() {
    let addr = "127.0.0.1:8080".parse().unwrap();
    let c = config(addr, addr);
    for bad in [
        Config {
            scheme: "realm".into(),
            ..c.clone()
        },
        Config {
            token: "x\r\ninjected:header".into(),
            ..c.clone()
        },
        Config {
            ip_mode: "unknown".into(),
            ..c.clone()
        },
        Config {
            stun_servers: vec![],
            ..c.clone()
        },
        Config {
            stun_servers: vec!["host:0".into()],
            ..c.clone()
        },
    ] {
        assert!(Plan::new(bad).is_err());
    }
    assert!(matches!(
        Plan::new(Config {
            port_mapping: Some(crate::finalmask::PortMapping {
                enabled: true,
                ..Default::default()
            }),
            ..c
        }),
        Err(UnsupportedSetting(_))
    ));
}

async fn stun(socket: UdpSocket) {
    let mut buf = [0; 1500];
    loop {
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        let m = Message::parse(&buf[..n]).unwrap();
        assert_eq!(m.kind, BINDING);
        for id in [[0; 12], m.id] {
            let mut reply = Builder::with_id(BINDING | SUCCESS, id);
            reply.address(XOR_MAPPED, from).unwrap();
            socket
                .send_to(&reply.finish(None, true).unwrap(), from)
                .await
                .unwrap();
        }
    }
}

async fn respond(mut stream: TcpStream, value: Value) {
    let (status, data) = if value.is_null() {
        ("204 No Content", String::new())
    } else {
        ("200 OK", value.to_string())
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",
        data.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

// Minimal signaling service. Keep /connect pending until the server has
// replied on /connects/{nonce}; the service never carries application data.
async fn rendezvous(listener: TcpListener, ready: Arc<Notify>, heartbeat: Arc<Notify>) {
    let mut events: Option<TcpStream> = None;
    let mut pending = None;
    let mut nonce = String::new();
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap();
        let path = parts.next().unwrap().strip_prefix("/v1/room").unwrap();
        let mut token = String::new();
        let mut length = 0;
        loop {
            let mut field = String::new();
            reader.read_line(&mut field).await.unwrap();
            if field == "\r\n" {
                break;
            }
            let (key, value) = field.trim().split_once(": ").unwrap();
            match key.to_ascii_lowercase().as_str() {
                "authorization" => token = value.to_owned(),
                "content-length" => length = value.parse::<usize>().unwrap(),
                _ => {}
            }
        }
        assert_eq!(
            token,
            if method == "POST" && matches!(path, "" | "/connect") {
                "Bearer api-token"
            } else {
                "Bearer session"
            }
        );
        assert!(length < 4096);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).await.unwrap();
        let body = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice::<Value>(&body).unwrap()
        };
        let mut stream = reader.into_inner();
        match (method, path) {
            ("POST", "") => {
                assert_eq!(body["addresses"].as_array().unwrap().len(), 1);
                respond(stream, json!({"session_id":"session","ttl":1})).await;
            }
            ("GET", "/events") => {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: keepalive\n\nevent: ignored\ndata: {}\n\n").await.unwrap();
                events = Some(stream);
                ready.notify_one();
            }
            ("POST", "/connect") => {
                nonce = body["nonce"].as_str().unwrap().to_owned();
                assert_eq!(nonce.len(), 32);
                let event = format!("event: punch\r\ndata: {body}\r\n\r\n");
                let stream_sse = events.as_mut().unwrap();
                stream_sse.write_all(&event.as_bytes()[..15]).await.unwrap();
                tokio::task::yield_now().await;
                stream_sse.write_all(&event.as_bytes()[15..]).await.unwrap();
                pending = Some(stream);
            }
            ("POST", p) if p == format!("/connects/{nonce}") => {
                respond(stream, Value::Null).await;
                respond(pending.take().unwrap(), body).await;
            }
            ("POST", "/heartbeat") => {
                respond(stream, json!({"ttl":2})).await;
                heartbeat.notify_one();
            }
            ("DELETE", "") => {
                respond(stream, Value::Null).await;
                return;
            }
            _ => panic!("unexpected signaling request: {method} {path}"),
        }
    }
}

#[tokio::test]
async fn discovery_register_sse_punch_exchange_heartbeat_and_deregister() {
    timeout(Duration::from_secs(6), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = config(listener.local_addr().unwrap(), socket.local_addr().unwrap());
        let ready = Arc::new(Notify::new());
        let heartbeat = Arc::new(Notify::new());
        let service = tokio::spawn(rendezvous(listener, ready.clone(), heartbeat.clone()));
        let stun = tokio::spawn(stun(socket));
        let mut memory = MemoryStreamConfig::default();
        memory.finalmask.udp = vec![
            TypedMessage::pack(&SudokuConfig::default()),
            TypedMessage::pack(&cfg),
        ];
        let memory = Arc::new(memory);
        let server = raw::listen_udp(ListenContext::new(
            "udp:127.0.0.1:0".parse().unwrap(),
            memory.clone(),
            CancellationToken::new(),
        ))
        .await
        .unwrap();
        ready.notified().await;
        let addr = server.local_addr().unwrap();
        let client = raw::dial_udp(DialContext::new(
            "udp:192.0.2.1:1234".parse().unwrap(),
            memory,
            CancellationToken::new(),
        ))
        .await
        .unwrap();
        assert_eq!(client.peer_addr().unwrap(), addr);
        for data in [&b"test"[..], &vec![7; 1452]] {
            client.send(data).await.unwrap();
            let mut out = [0; 2048];
            let (n, source) = server.recv_from(&mut out).await.unwrap();
            assert_eq!(source, client.local_addr().unwrap());
            assert_eq!(&out[..n], data);
            server.send_to(data, source).await.unwrap();
            let (n, source) = client.recv_from(&mut out).await.unwrap();
            assert_eq!(source, addr);
            assert_eq!(&out[..n], data);
        }
        let mut wire = server.wire_buffer();
        client.writable().await.unwrap();
        client.try_send(addr, b"quinn".to_vec()).unwrap();
        let (n, source) = std::future::poll_fn(|cx| server.poll_recv(cx, &mut wire))
            .await
            .unwrap();
        assert_eq!(&wire[..n], b"quinn");
        server.writable().await.unwrap();
        server.try_send(source, b"ready".to_vec()).unwrap();
        let (n, peer) = std::future::poll_fn(|cx| client.poll_recv(cx, &mut wire))
            .await
            .unwrap();
        assert_eq!(&wire[..n], b"ready");
        assert_eq!(peer, addr);
        heartbeat.notified().await;
        drop(server);
        service.await.unwrap();
        UdpSocket::bind(addr).await.unwrap();
        stun.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn binding_must_match_source_and_transaction_and_respect_cancellation() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fake = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut memory = MemoryStreamConfig::default();
    memory.finalmask.udp = vec![TypedMessage::pack(&config(addr, addr))];
    let cancel = CancellationToken::new();
    let task = tokio::spawn(raw::dial_udp(DialContext::new(
        "udp:127.0.0.1:9".parse().unwrap(),
        Arc::new(memory),
        cancel.clone(),
    )));
    let mut buf = [0; 100];
    let (n, from) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let m = Message::parse(&buf[..n]).unwrap();
    let mut reply = Builder::with_id(BINDING | SUCCESS, m.id);
    reply.address(MAPPED, from).unwrap();
    let wire = reply.finish(None, false).unwrap();
    assert_eq!(Binding::parse(&wire, addr).unwrap().mapped, from);
    fake.send_to(&wire, from).await.unwrap();
    sleep(Duration::from_millis(50)).await;
    cancel.cancel();
    assert!(matches!(
        task.await.unwrap(),
        Err(TransportError::Cancelled)
    ));
}
