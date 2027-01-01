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
fn invalid_config_and_port_mapping_config_are_explicit() {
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
    assert!(
        Plan::new(Config {
            port_mapping: Some(crate::finalmask::PortMapping {
                enabled: true,
                ..Default::default()
            }),
            ..c.clone()
        })
        .is_ok()
    );
    for mapping in [
        crate::finalmask::PortMapping {
            enabled: true,
            timeout: -1,
            ..Default::default()
        },
        crate::finalmask::PortMapping {
            enabled: true,
            lifetime: -1,
            ..Default::default()
        },
    ] {
        let plan = Plan::new(Config {
            port_mapping: Some(mapping),
            ..c.clone()
        })
        .unwrap();
        assert!(plan.port_mapping.is_some());
    }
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
        let mut cfg = config(listener.local_addr().unwrap(), socket.local_addr().unwrap());
        cfg.port_mapping = Some(crate::finalmask::PortMapping {
            enabled: true,
            timeout: -1,
            ..Default::default()
        });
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
        let ctx = DialContext::new(
            "udp:192.0.2.1:1234".parse().unwrap(),
            memory,
            CancellationToken::new(),
        );
        let client = raw::dial_udp(ctx.clone()).await.unwrap();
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
        let logical = "192.0.2.1:1234".parse().unwrap();
        let chain = ctx.stream_config.finalmask.udp_chain().unwrap();
        assert!(!chain.routes_packets(&ctx));
        let packet = chain.dial_packet(&ctx, &[logical]).await.unwrap();
        packet.send_to(b"packet", logical).await.unwrap();
        let (n, src) = server.recv_from(&mut wire).await.unwrap();
        assert_eq!(&wire[..n], b"packet");
        server.send_to(b"answer", src).await.unwrap();
        assert_eq!(packet.recv_from(&mut wire).await.unwrap(), (6, addr));
        assert_eq!(&wire[..6], b"answer");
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

#[derive(Default)]
struct MappingRecords {
    register: std::sync::Mutex<Vec<Vec<SocketAddr>>>,
    connect: std::sync::Mutex<Vec<Vec<SocketAddr>>>,
    heartbeat: std::sync::Mutex<Vec<Vec<SocketAddr>>>,
}

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    timeout(Duration::from_secs(5), async {
        loop {
            if predicate() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition not reached");
}

async fn recording_rendezvous(
    listener: TcpListener,
    records: Arc<MappingRecords>,
    ready: Arc<Notify>,
) {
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
        assert!(length < 8192);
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
                let addresses: Vec<SocketAddr> =
                    serde_json::from_value(body["addresses"].clone()).unwrap();
                records.register.lock().unwrap().push(addresses);
                respond(stream, json!({"session_id":"session","ttl":1})).await;
            }
            ("GET", "/events") => {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: keepalive\n\n").await.unwrap();
                events = Some(stream);
                ready.notify_one();
            }
            ("POST", "/connect") => {
                let addresses: Vec<SocketAddr> =
                    serde_json::from_value(body["addresses"].clone()).unwrap();
                records.connect.lock().unwrap().push(addresses);
                nonce = body["nonce"].as_str().unwrap().to_owned();
                let event = format!("event: punch\r\ndata: {body}\r\n\r\n");
                events
                    .as_mut()
                    .unwrap()
                    .write_all(event.as_bytes())
                    .await
                    .unwrap();
                pending = Some(stream);
            }
            ("POST", p) if p == format!("/connects/{nonce}") => {
                respond(stream, Value::Null).await;
                respond(pending.take().unwrap(), body).await;
            }
            ("POST", "/heartbeat") => {
                if let Some(addresses) = body.get("addresses") {
                    let addresses: Vec<SocketAddr> =
                        serde_json::from_value(addresses.clone()).unwrap();
                    records.heartbeat.lock().unwrap().push(addresses);
                }
                respond(stream, json!({"ttl":1})).await;
            }
            ("DELETE", "") => {
                respond(stream, Value::Null).await;
                return;
            }
            _ => panic!("unexpected signaling request: {method} {path}"),
        }
    }
}

struct NatPmpMockState {
    external_ip: std::sync::Mutex<[u8; 4]>,
    mappings: std::sync::Mutex<std::collections::HashMap<u16, u16>>,
    deletes: std::sync::Mutex<Vec<u16>>,
    map_requests: std::sync::atomic::AtomicUsize,
}

async fn natpmp_gateway_mock(socket: UdpSocket, state: Arc<NatPmpMockState>) {
    let mut buffer = [0u8; 128];
    loop {
        let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
            break;
        };
        let request = &buffer[..length];
        if request.len() < 2 {
            continue;
        }
        let response = if request[1] == 0 && request.len() == 2 {
            let mut response = vec![0, 0x80, 0, 0];
            response.extend_from_slice(&1u32.to_be_bytes());
            response.extend_from_slice(&*state.external_ip.lock().unwrap());
            response
        } else if request[1] == 1 && request.len() == 12 {
            state
                .map_requests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let internal = u16::from_be_bytes([request[4], request[5]]);
            let suggested = u16::from_be_bytes([request[6], request[7]]);
            let lifetime = u32::from_be_bytes([request[8], request[9], request[10], request[11]]);
            let mapped = if lifetime == 0 {
                state.deletes.lock().unwrap().push(internal);
                state.mappings.lock().unwrap().remove(&internal);
                0
            } else {
                *state
                    .mappings
                    .lock()
                    .unwrap()
                    .entry(internal)
                    .or_insert_with(|| {
                        if suggested != 0 {
                            suggested
                        } else {
                            41000 + (internal % 1000)
                        }
                    })
            };
            let mut response = vec![0, 0x81, 0, 0];
            response.extend_from_slice(&1u32.to_be_bytes());
            response.extend_from_slice(&internal.to_be_bytes());
            response.extend_from_slice(&mapped.to_be_bytes());
            response.extend_from_slice(&lifetime.to_be_bytes());
            response
        } else {
            continue;
        };
        let _ = socket.send_to(&response, peer).await;
    }
}

#[tokio::test]
async fn port_mapping_discovers_maps_updates_heartbeat_and_cleans_up() {
    timeout(Duration::from_secs(8), async {
        let gateway = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let state = Arc::new(NatPmpMockState {
            external_ip: std::sync::Mutex::new([203, 0, 113, 50]),
            mappings: std::sync::Mutex::new(std::collections::HashMap::new()),
            deletes: std::sync::Mutex::new(Vec::new()),
            map_requests: std::sync::atomic::AtomicUsize::new(0),
        });
        let gateway_task = tokio::spawn(natpmp_gateway_mock(gateway, state.clone()));
        let options = super::portmap::DiscoveryOptions {
            ssdp_targets: Vec::new(),
            ssdp_wait: Duration::from_millis(10),
            natpmp_targets: vec![gateway_addr],
            default_gateway: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        };
        let _discovery = super::portmap::set_test_discovery(options);

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = config(listener.local_addr().unwrap(), socket.local_addr().unwrap());
        cfg.port_mapping = Some(crate::finalmask::PortMapping {
            enabled: true,
            timeout: 2,
            lifetime: 2,
        });
        let records = Arc::new(MappingRecords::default());
        let ready = Arc::new(Notify::new());
        let service = tokio::spawn(recording_rendezvous(
            listener,
            records.clone(),
            ready.clone(),
        ));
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
        let server_port = server.local_addr().unwrap().port();
        let client = raw::dial_udp(DialContext::new(
            "udp:192.0.2.1:1234".parse().unwrap(),
            memory,
            CancellationToken::new(),
        ))
        .await
        .unwrap();
        let client_port = client.local_addr().unwrap().port();

        wait_until(|| !records.register.lock().unwrap().is_empty()).await;
        wait_until(|| !records.connect.lock().unwrap().is_empty()).await;
        let external: IpAddr = "203.0.113.50".parse().unwrap();
        {
            let register = records.register.lock().unwrap();
            assert!(
                register
                    .iter()
                    .flatten()
                    .any(|addr| addr.ip() == external && addr.port() != 0),
                "server registration missing mapped address: {register:?}"
            );
        }
        {
            let connect = records.connect.lock().unwrap();
            assert!(
                connect
                    .iter()
                    .flatten()
                    .any(|addr| addr.ip() == external && addr.port() != 0),
                "client connect missing mapped address: {connect:?}"
            );
        }
        assert!(state.mappings.lock().unwrap().contains_key(&server_port));
        assert!(state.mappings.lock().unwrap().contains_key(&client_port));

        *state.external_ip.lock().unwrap() = [203, 0, 113, 51];
        let updated: IpAddr = "203.0.113.51".parse().unwrap();
        wait_until(|| {
            records
                .heartbeat
                .lock()
                .unwrap()
                .iter()
                .flatten()
                .any(|addr| addr.ip() == updated && addr.port() != 0)
        })
        .await;

        drop(client);
        drop(server);
        wait_until(|| {
            let deletes = state.deletes.lock().unwrap();
            deletes.contains(&server_port) && deletes.contains(&client_port)
        })
        .await;
        service.await.unwrap();
        stun.abort();
        gateway_task.abort();
    })
    .await
    .unwrap();
}
