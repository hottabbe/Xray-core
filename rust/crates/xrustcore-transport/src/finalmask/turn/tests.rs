use super::*;
use crate::{DialContext, FinalMask, raw};
use tokio::net::UdpSocket;
use tokio::time::{advance, pause, resume};
use xrustcore_proto::TypedMessage;
use xrustcore_session::CancellationToken;

#[test]
fn server_uri_and_config_limits() {
    for (input, expected) in [
        (" turn.example.com ", "udp:turn.example.com:3478"),
        ("turn:1.2.3.4:3479?transport=udp", "udp:1.2.3.4:3479"),
        ("TURN://example.org", "udp:example.org:3478"),
        ("[::1]:3478", "udp:[::1]:3478"),
        ("2001:db8::1", "udp:[2001:db8::1]:3478"),
    ] {
        assert_eq!(parse_turn_server(input).unwrap(), expected.parse().unwrap());
    }
    for s in [
        "",
        "turn:",
        "turns:example.com:5349",
        "stun:example.com:3478",
        "turn:example.com:3478?transport=tcp",
        "http://example.com:3478",
        "turn:user:pass@example.com:3478",
        "example.com:0",
        "example.com:70000",
    ] {
        assert!(parse_turn_server(s).is_err(), "{s}");
    }
    assert!(Plan::new(Config::default()).is_err());
    let mut cfg = config("127.0.0.1:3478".parse().unwrap());
    cfg.timeout = 1;
    cfg.lifetime = i64::MAX;
    cfg.idle = -1;
    let plan = Plan::new(cfg.clone()).unwrap();
    assert_eq!(plan.timeout, Duration::from_millis(500));
    assert_eq!(plan.idle, Duration::from_secs(300));
    assert_eq!(plan.lifetime, 3600);
    let msg = TypedMessage::pack(&cfg);
    let mut masks = FinalMask {
        udp: vec![msg.clone()],
        ..Default::default()
    };
    assert!(masks.udp_chain().unwrap().validate_server().is_err());
    masks.udp.push(msg.clone());
    assert!(masks.udp_chain().is_err());
    masks.tcp.push(msg);
    assert!(masks.tcp_chain().is_err());
    cfg.servers[0].password.clear();
    assert!(Plan::new(cfg).is_err());
}

fn config(addr: SocketAddr) -> Config {
    Config {
        servers: vec![Server {
            server: addr.to_string(),
            username: "user".into(),
            password: "pass".into(),
        }],
        timeout: 800,
        lifetime: 60,
        idle: 1,
        disable_channel_bind: false,
    }
}

fn dial(config: Config) -> DialContext {
    let mut memory = MemoryStreamConfig::default();
    memory.finalmask.udp = vec![TypedMessage::pack(&config)];
    DialContext::new(
        "udp:192.0.2.1:9000".parse().unwrap(),
        Arc::new(memory),
        CancellationToken::new(),
    )
}

// Lightweight TURN echo: issue the initial challenge, expire that nonce
// before the first permission, then exercise both delivery formats.
async fn relay(socket: UdpSocket, events: mpsc::Sender<u16>) {
    let key = hmac::Key::new(
        hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        &Md5::digest(b"user:test:pass"),
    );
    let mut buf = vec![0; 65536];
    let peer: SocketAddr = "192.0.2.1:9000".parse().unwrap();
    let mut permissions = Vec::new();
    let mut channels = Vec::new();
    loop {
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        let packet = &buf[..n];
        if packet[0] == 0x40 {
            let id = u16::from_be_bytes([packet[0], packet[1]]);
            assert!(channels.contains(&id));
            assert_eq!(n % 4, 0);
            socket.send_to(&[0x40, 0, 0xff, 0xff], from).await.unwrap();
            socket.send_to(&[0x40, 99, 0, 1, 0], from).await.unwrap();
            socket.send_to(packet, from).await.unwrap();
            let _ = events.send(id).await;
            continue;
        }
        let m = Message::parse(packet).unwrap();
        if m.kind == SEND {
            let dest = m.address(XOR_PEER).unwrap();
            assert!(permissions.contains(&dest));
            let other = "192.0.2.1:9001".parse().unwrap();
            for addr in (dest == peer).then_some(other).into_iter().chain([dest]) {
                let mut data = Builder::new(DATA).unwrap();
                data.address(XOR_PEER, addr).unwrap();
                data.add(
                    PAYLOAD,
                    if addr == dest {
                        m.get(PAYLOAD).unwrap()
                    } else {
                        b"wrong"
                    },
                )
                .unwrap();
                socket
                    .send_to(&data.finish(None, true).unwrap(), from)
                    .await
                    .unwrap();
            }
            let _ = events.send(SEND).await;
            continue;
        }
        if (m.kind == ALLOCATE && m.get(USERNAME).is_none())
            || (m.kind == CREATE_PERMISSION && m.get(NONCE) == Some(b"123"))
        {
            let initial = m.kind == ALLOCATE;
            let mut error = Builder::with_id(m.kind | ERROR, m.id);
            error
                .add(ERROR_CODE, &[0, 0, 4, if initial { 1 } else { 38 }])
                .unwrap();
            if initial {
                error.add(REALM, b"test").unwrap();
            }
            error
                .add(NONCE, if initial { b"123" } else { b"456" })
                .unwrap();
            socket
                .send_to(&error.finish(None, true).unwrap(), from)
                .await
                .unwrap();
            continue;
        }
        assert_eq!(m.get(USERNAME).unwrap(), b"user");
        assert_eq!(m.get(REALM).unwrap(), b"test");
        let mut reply = Builder::with_id(m.kind | SUCCESS, m.id);
        match m.kind {
            ALLOCATE => {
                assert_eq!(m.get(REQUESTED_TRANSPORT).unwrap(), [17, 0, 0, 0]);
                assert_eq!(m.get(LIFETIME).unwrap(), 60u32.to_be_bytes());
                reply
                    .address(XOR_RELAYED, "127.0.0.1:49100".parse().unwrap())
                    .unwrap();
                // A success for another transaction must not terminate the wait.
                let unrelated = Builder::new(ALLOCATE | SUCCESS)
                    .unwrap()
                    .finish(None, false)
                    .unwrap();
                socket.send_to(&unrelated, from).await.unwrap();
            }
            CREATE_PERMISSION | CHANNEL_BIND => {
                assert!(m.authenticated(&key));
                assert_eq!(m.get(NONCE).unwrap(), b"456");
                let target = m.address(XOR_PEER).unwrap();
                if m.kind == CHANNEL_BIND {
                    assert!(permissions.contains(&target));
                    let channel = m.get(CHANNEL_NUMBER).unwrap();
                    channels.push(u16::from_be_bytes([channel[0], channel[1]]));
                } else {
                    permissions.push(target);
                }
            }
            REFRESH => {
                assert!(m.authenticated(&key));
                if m.get(LIFETIME).unwrap() == [0; 4] {
                    let _ = events.send(0).await;
                    return;
                }
            }
            _ => panic!("unexpected TURN request"),
        }
        socket
            .send_to(&reply.finish(Some(&key), true).unwrap(), from)
            .await
            .unwrap();
        let _ = events.send(m.kind).await;
    }
}

#[tokio::test]
async fn packet_allocation_reports_rebinding_and_routes_two_independent_channels() {
    timeout(Duration::from_secs(5), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctx = dial(config(server.local_addr().unwrap()));
        let (tx, mut rx) = mpsc::channel(32);
        let task = tokio::spawn(relay(server, tx));
        let first = "192.0.2.1:9000".parse().unwrap();
        let second = "192.0.2.1:9001".parse().unwrap();
        let chain = ctx.stream_config.finalmask.udp_chain().unwrap();
        let client = chain.dial_packet(&ctx, &[first]).await.unwrap();
        assert_eq!(rx.recv().await, Some(ALLOCATE));
        let mut buf = [0; 32];
        for peer in [first, second] {
            for i in 0..4 {
                client.send_to(b"ping", peer).await.unwrap();
                if i == 0 {
                    assert_eq!(rx.recv().await, Some(CREATE_PERMISSION));
                }
                assert_eq!(rx.recv().await, Some(SEND));
                if peer == first {
                    // This source was never written to, but the relay's
                    // permission for the first IP enables the new port.
                    assert_eq!(client.recv_from(&mut buf).await.unwrap(), (5, second));
                    assert_eq!(&buf[..5], b"wrong");
                }
                assert_eq!(client.recv_from(&mut buf).await.unwrap(), (4, peer));
                assert_eq!(&buf[..4], b"ping");
            }
            assert_eq!(rx.recv().await, Some(CHANNEL_BIND));
        }
        for (addr, id) in [(second, CHANNEL + 1), (first, CHANNEL)] {
            client.send_to(b"channel", addr).await.unwrap();
            assert_eq!(rx.recv().await, Some(id));
            assert_eq!(client.recv_from(&mut buf).await.unwrap(), (7, addr));
            assert_eq!(&buf[..7], b"channel");
        }
        drop(client);
        assert_eq!(rx.recv().await, Some(0));
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn authentication_failover_shared_allocation_channel_refresh_and_idle() {
    timeout(Duration::from_secs(51), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = config(server.local_addr().unwrap());
        let (tx, mut rx) = mpsc::channel(32);
        let task = tokio::spawn(relay(server, tx));
        let mut bad = c.servers[0].clone();
        bad.password = "incorrect".into();
        c.servers.insert(0, bad);
        let ctx = dial(c);
        let (a, b) =
            tokio::try_join!(raw::dial_udp(ctx.clone()), raw::dial_udp(ctx.clone())).unwrap();
        assert_eq!(a.local_addr().unwrap(), "127.0.0.1:49100".parse().unwrap());
        assert_eq!(a.local_addr().unwrap(), b.local_addr().unwrap());
        for expected in [ALLOCATE, ALLOCATE, CREATE_PERMISSION] {
            assert_eq!(rx.recv().await, Some(expected));
        }
        let mut buf = [0; 64];
        for _ in 0..4 {
            a.send(b"indication").await.unwrap();
            assert_eq!(rx.recv().await, Some(SEND));
            for socket in [&a, &b] {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, socket.peer_addr().unwrap());
                assert_eq!(&buf[..n], b"indication");
            }
        }
        assert_eq!(rx.recv().await, Some(CHANNEL_BIND));
        drop(a);
        for _ in 0..5 {
            b.send(b"bound").await.unwrap();
            let n = b.recv_from(&mut buf).await.unwrap().0;
            assert_eq!(&buf[..n], b"bound");
            if rx.recv().await == Some(CHANNEL) {
                break;
            }
        }
        // Exercise the non-blocking path used by Quinn as well.
        b.writable().await.unwrap();
        b.try_send(b.peer_addr().unwrap(), b"one".to_vec()).unwrap();
        assert_eq!(rx.recv().await, Some(CHANNEL));
        let (n, peer) = std::future::poll_fn(|cx| b.poll_recv(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(peer, b.peer_addr().unwrap());
        assert_eq!(&buf[..n], b"one");
        // Move only the protocol clock, not the UDP loopback.
        pause();
        advance(Duration::from_secs(41)).await;
        resume();
        assert_eq!(rx.recv().await, Some(REFRESH));
        drop(b);
        assert_eq!(rx.recv().await, Some(0));
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disabled_channel_bind_and_wrong_credentials() {
    timeout(Duration::from_secs(4), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = config(socket.local_addr().unwrap());
        let (tx, mut rx) = mpsc::channel(32);
        let task = tokio::spawn(relay(socket, tx));
        c.disable_channel_bind = true;
        let mut wrong = c.clone();
        wrong.servers[0].password = "wrong".into();
        assert!(matches!(
            raw::dial_udp(dial(wrong)).await,
            Err(InvalidMask("bad TURN MESSAGE-INTEGRITY"))
        ));
        let io = raw::dial_udp(dial(c)).await.unwrap();
        for expected in [ALLOCATE, ALLOCATE, CREATE_PERMISSION] {
            assert_eq!(rx.recv().await, Some(expected));
        }
        for _ in 0..8 {
            io.send(b"x").await.unwrap();
            assert_eq!(io.recv_from(&mut [0; 4]).await.unwrap().0, 1);
            assert_eq!(rx.recv().await, Some(SEND));
        }
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_allocation_stops_retransmits() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ctx = dial(config(silent.local_addr().unwrap()));
    let cancel = ctx.cancel.clone();
    let task = tokio::spawn(raw::dial_udp(ctx));
    timeout(Duration::from_secs(2), silent.recv_from(&mut [0; 256]))
        .await
        .unwrap()
        .unwrap();
    cancel.cancel();
    assert!(matches!(
        task.await.unwrap(),
        Err(TransportError::Cancelled)
    ));
    assert!(
        timeout(Duration::from_millis(450), silent.recv_from(&mut [0; 256]))
            .await
            .is_err()
    );
}
