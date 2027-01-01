use std::{
    future::Future,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_net::{Address, AddressError, Destination, Network, Port, dial_udp};
use xrustcore_proxy::{
    BoxStream, ProxyError,
    socks::{
        Socks5ClientConfig, Socks5ReplyCode, Socks5UdpClient, SocksAuth, SocksCommand, SocksError,
        SocksReply, SocksRequest, connect_socks5_udp, connect_socks5_udp_with_stream,
        connect_socks5_udp_with_timeout, decode_auth, decode_greeting, decode_request,
        decode_udp_packet, encode_reply, encode_udp_packet,
    },
};

const WAIT: Duration = Duration::from_secs(5);

fn udp_dest(address: SocketAddr) -> Destination {
    Destination::new(
        Network::Udp,
        Address::from(address.ip()),
        Port::new(address.port()),
    )
    .unwrap()
}

fn domain_dest(domain: &str, port: u16) -> Destination {
    Destination::new(
        Network::Udp,
        Address::Domain(domain.to_owned()),
        Port::new(port),
    )
    .unwrap()
}

fn encode_datagram(source: &Destination, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_udp_packet(source, payload, &mut wire).unwrap();
    wire
}

fn success_reply(address: Address, port: u16) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_reply(
        &SocksReply {
            code: Socks5ReplyCode::Success,
            address,
            port: Port::new(port),
        },
        &mut wire,
    )
    .unwrap();
    wire
}

async fn join<T>(worker: JoinHandle<T>) -> T {
    timeout(WAIT, worker).await.unwrap().unwrap()
}

async fn spawn_proxy_on<F, Fut>(bind: &str, handler: F) -> (SocketAddr, JoinHandle<()>)
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(bind).await.unwrap();
    let address = listener.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (stream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        handler(stream).await;
    });
    (address, worker)
}

async fn spawn_proxy<F, Fut>(handler: F) -> (SocketAddr, JoinHandle<()>)
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    spawn_proxy_on("127.0.0.1:0", handler).await
}

async fn write_flush(stream: &mut TcpStream, wire: &[u8]) {
    timeout(WAIT, stream.write_all(wire))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, stream.flush()).await.unwrap().unwrap();
}

async fn read_greeting(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0u8; 2];
    timeout(WAIT, stream.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(header[0], 5);
    let mut raw = header.to_vec();
    let mut methods = vec![0u8; usize::from(header[1])];
    timeout(WAIT, stream.read_exact(&mut methods))
        .await
        .unwrap()
        .unwrap();
    raw.extend_from_slice(&methods);
    let (decoded, consumed) = decode_greeting(&raw).unwrap();
    assert_eq!(consumed, raw.len());
    assert_eq!(decoded, methods);
    decoded
}

async fn read_auth_frame(stream: &mut TcpStream) -> SocksAuth {
    let mut head = [0u8; 2];
    timeout(WAIT, stream.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    let mut raw = head.to_vec();
    let mut username = vec![0u8; usize::from(head[1])];
    timeout(WAIT, stream.read_exact(&mut username))
        .await
        .unwrap()
        .unwrap();
    raw.extend_from_slice(&username);
    let mut plen = [0u8; 1];
    timeout(WAIT, stream.read_exact(&mut plen))
        .await
        .unwrap()
        .unwrap();
    raw.push(plen[0]);
    let mut password = vec![0u8; usize::from(plen[0])];
    timeout(WAIT, stream.read_exact(&mut password))
        .await
        .unwrap()
        .unwrap();
    raw.extend_from_slice(&password);
    let (auth, consumed) = decode_auth(&raw).unwrap();
    assert_eq!(consumed, raw.len());
    auth
}

async fn read_request_raw(stream: &mut TcpStream) -> Vec<u8> {
    let mut raw = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        timeout(WAIT, stream.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        raw.push(byte[0]);
        if let Ok((_, consumed)) = decode_request(&raw)
            && consumed == raw.len()
        {
            return raw;
        }
    }
}

/// Server-side handshake for UDP ASSOCIATE, asserting the exact Go-compatible
/// wildcard request bytes (`0.0.0.0:0`).
async fn accept_associate(stream: &mut TcpStream, auth: Option<&SocksAuth>) -> SocksRequest {
    let methods = read_greeting(stream).await;
    match auth {
        None => {
            assert_eq!(methods, vec![0x00]);
            write_flush(stream, &[5, 0]).await;
        }
        Some(expected) => {
            assert_eq!(methods, vec![0x02]);
            write_flush(stream, &[5, 2]).await;
            let received = read_auth_frame(stream).await;
            assert_eq!(&received, expected);
            write_flush(stream, &[1, 0]).await;
        }
    }
    let raw = read_request_raw(stream).await;
    let (request, consumed) = decode_request(&raw).unwrap();
    assert_eq!(consumed, raw.len());
    assert_eq!(raw, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    let wildcard = Destination::new(
        Network::Udp,
        Address::Ipv4(Ipv4Addr::UNSPECIFIED),
        Port::new(0),
    )
    .unwrap();
    assert_eq!(request.command, SocksCommand::UdpAssociate);
    assert_eq!(request.destination, wildcard);
    request
}

async fn send_reply_success(stream: &mut TcpStream, address: Address, port: u16) {
    write_flush(stream, &success_reply(address, port)).await;
}

async fn udp_echo_on(bind: &str) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind(bind).await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 9000];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            if socket.send_to(&buffer[..size], peer).await.is_err() {
                break;
            }
        }
    });
    (address, task)
}

async fn forward_to_target(target: &Destination, payload: &[u8]) -> Option<(Destination, Vec<u8>)> {
    let socket = timeout(WAIT, dial_udp(target)).await.ok()?.ok()?;
    socket.send(payload).await.ok()?;
    let mut buffer = vec![0u8; 9000];
    let (size, source) = timeout(WAIT, socket.recv_from(&mut buffer))
        .await
        .ok()?
        .ok()?;
    let source = Destination::new(
        Network::Udp,
        Address::from(source.ip()),
        Port::new(source.port()),
    )
    .ok()?;
    buffer.truncate(size);
    Some((source, buffer))
}

async fn relay_echo(mut control: TcpStream, relay: UdpSocket) {
    let mut buffer = vec![0u8; 9000];
    let mut control_byte = [0u8; 1];
    loop {
        tokio::select! {
            result = control.read(&mut control_byte) => {
                match result {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            result = relay.recv_from(&mut buffer) => {
                let Ok((size, client)) = result else {
                    break;
                };
                let Ok((target, payload)) = decode_udp_packet(&buffer[..size]) else {
                    continue;
                };
                let payload = payload.to_vec();
                let Some((source, response)) = forward_to_target(&target, &payload).await else {
                    continue;
                };
                let wire = encode_datagram(&source, &response);
                let _ = relay.send_to(&wire, client).await;
            }
        }
    }
}

fn expect_recv_error(result: Result<(Destination, Vec<u8>), ProxyError>) -> ProxyError {
    match result {
        Err(error) => error,
        Ok((destination, payload)) => {
            panic!(
                "expected recv error, got {destination} with {} bytes",
                payload.len()
            )
        }
    }
}

async fn expect_reply_error(reply: Vec<u8>) -> ProxyError {
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        write_flush(&mut control, &reply).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap_err();
    join(server).await;
    error
}

#[tokio::test]
async fn no_auth_associate_wire_format_echo_targets_packets_and_limits() {
    // The relay resolves `localhost` by taking the first system address. Bind
    // the echo peer on the same family so IPv6-first resolvers do not connect
    // to an unbound loopback address.
    let first = timeout(WAIT, xrustcore_net::system_lookup("localhost", 0))
        .await
        .unwrap()
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let echo_bind = if first.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    };
    let (echo1, echo1_task) = udp_echo_on(echo_bind).await;
    let (echo2, echo2_task) = udp_echo_on("127.0.0.1:0").await;
    let (relay_tx, relay_rx) = oneshot::channel();
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let _ = relay_tx.send(relay_addr);
        send_reply_success(
            &mut control,
            Address::from(relay_addr.ip()),
            relay_addr.port(),
        )
        .await;
        relay_echo(control, relay).await;
    })
    .await;

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    let relay_addr = timeout(WAIT, relay_rx).await.unwrap().unwrap();
    assert_eq!(client.relay_addr(), relay_addr);
    let local = client.local_addr().unwrap();
    assert!(local.is_ipv4());
    assert!(local.ip().is_unspecified());

    let target1 = udp_dest(echo1);
    let target2 = udp_dest(echo2);

    client.send_to(&target1, b"hello").await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(source, target1);
    assert_eq!(payload, b"hello");

    client.send_to(target2.clone(), b"second").await.unwrap();
    let mut buffer = [0u8; 64];
    let (size, source) = timeout(WAIT, client.recv_from_buf(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"second");
    assert_eq!(source, target2);

    let domain_target = domain_dest("localhost", echo1.port());
    client.send_to(&domain_target, b"domain").await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(payload, b"domain");
    assert_eq!(source.network, Network::Udp);
    assert_eq!(source.port, Port::new(echo1.port()));
    match source.address {
        Address::Ipv4(ip) => assert!(ip.is_loopback()),
        Address::Ipv6(ip) => assert!(ip.is_loopback()),
        other => panic!("unexpected source address {other}"),
    }

    for index in 0..6u8 {
        let target = if index % 2 == 0 { &target1 } else { &target2 };
        let payload = [index; 8];
        client.send_to(target, &payload).await.unwrap();
        let (source, received) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
        assert_eq!(received, payload);
        assert_eq!(source, *target);
    }

    // The target header is 10 bytes for IPv4 or 22 for IPv6, so the largest
    // payload fits exactly into the 8192-byte SOCKS5 UDP limit and the next
    // byte is rejected.
    let header_len = match target1.address {
        Address::Ipv4(_) => 10,
        Address::Ipv6(_) => 22,
        _ => unreachable!(),
    };
    let max_payload_len = 8192 - header_len;
    let max_payload = vec![0xAB; max_payload_len];
    client.send_to(&target1, &max_payload).await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(source, target1);
    assert_eq!(payload, max_payload);
    let error = client
        .send_to(&target1, &vec![0xCD; max_payload_len + 1])
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpPacketTooLarge(8193))
        ),
        "{error}"
    );

    let tcp_target = Destination::new(
        Network::Tcp,
        Address::from(echo1.ip()),
        Port::new(echo1.port()),
    )
    .unwrap();
    let error = client.send_to(&tcp_target, b"nope").await.unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::NetworkMismatch(Network::Tcp))
    ));
    let long_domain = Destination::new(
        Network::Udp,
        Address::Domain("a".repeat(256)),
        Port::new(53),
    )
    .unwrap();
    let error = client.send_to(&long_domain, b"nope").await.unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::Address(AddressError::DomainLength))
    ));

    client.send_to(&target1, b"buffer-check").await.unwrap();
    let mut tiny = [0u8; 4];
    let error = timeout(WAIT, client.recv_from_buf(&mut tiny))
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, ProxyError::InvalidMessage(_)), "{error}");

    client.close();
    assert!(client.is_closed());
    join(server).await;
    echo1_task.abort();
    echo2_task.abort();
}

#[tokio::test]
async fn password_auth_associate_echo() {
    let (echo_addr, echo_task) = udp_echo_on("127.0.0.1:0").await;
    let expected_auth = SocksAuth {
        username: "alice".into(),
        password: "p@ss:word".into(),
    };
    let (relay_tx, relay_rx) = oneshot::channel();
    let server_auth = expected_auth.clone();
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, Some(&server_auth)).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let _ = relay_tx.send(relay_addr);
        send_reply_success(
            &mut control,
            Address::from(relay_addr.ip()),
            relay_addr.port(),
        )
        .await;
        relay_echo(control, relay).await;
    })
    .await;

    let config = Socks5ClientConfig::new().with_auth(expected_auth);
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_socks5_udp(stream, &config, proxy_addr)
        .await
        .unwrap();
    let relay_addr = timeout(WAIT, relay_rx).await.unwrap().unwrap();
    assert_eq!(client.relay_addr(), relay_addr);

    let target = udp_dest(echo_addr);
    client.send_to(&target, b"auth-udp").await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(payload, b"auth-udp");
    assert_eq!(source, target);

    client.close();
    join(server).await;
    echo_task.abort();
}

#[tokio::test]
async fn auth_failures_and_method_selection_errors() {
    // Wrong password rejected by the server.
    let (proxy_addr, server) = spawn_proxy(|mut control| async move {
        let methods = read_greeting(&mut control).await;
        assert_eq!(methods, vec![0x02]);
        write_flush(&mut control, &[5, 2]).await;
        let auth = read_auth_frame(&mut control).await;
        assert_eq!(auth.username, "alice");
        assert_eq!(auth.password, "wrong");
        write_flush(&mut control, &[1, 0xFF]).await;
    })
    .await;
    let config = Socks5ClientConfig::new().with_credentials("alice", "wrong");
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_socks5_udp(stream, &config, proxy_addr)
        .await
        .unwrap_err();
    assert!(
        matches!(error, ProxyError::Socks(SocksError::AuthenticationFailed)),
        "{error}"
    );
    join(server).await;

    // No acceptable authentication method.
    let (proxy_addr, server) = spawn_proxy(|mut control| async move {
        let methods = read_greeting(&mut control).await;
        assert_eq!(methods, vec![0x00]);
        write_flush(&mut control, &[5, 0xFF]).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap_err();
    assert!(
        matches!(error, ProxyError::Socks(SocksError::NoAcceptableAuthMethod)),
        "{error}"
    );
    join(server).await;

    // Server selects a method the client did not offer.
    let (proxy_addr, server) = spawn_proxy(|mut control| async move {
        let methods = read_greeting(&mut control).await;
        assert_eq!(methods, vec![0x00]);
        write_flush(&mut control, &[5, 2]).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UnexpectedAuthMethod(2))
        ),
        "{error}"
    );
    join(server).await;
}

#[tokio::test]
async fn bnd_unspecified_ipv4_uses_proxy_address() {
    let (echo_addr, echo_task) = udp_echo_on("127.0.0.1:0").await;
    let (relay_tx, relay_rx) = oneshot::channel();
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let _ = relay_tx.send(relay_addr);
        send_reply_success(
            &mut control,
            Address::Ipv4(Ipv4Addr::UNSPECIFIED),
            relay_addr.port(),
        )
        .await;
        relay_echo(control, relay).await;
    })
    .await;

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    let relay_addr = timeout(WAIT, relay_rx).await.unwrap().unwrap();
    assert_eq!(
        client.relay_addr(),
        SocketAddr::new(proxy_addr.ip(), relay_addr.port())
    );
    let target = udp_dest(echo_addr);
    client.send_to(&target, b"fallback-v4").await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(payload, b"fallback-v4");
    assert_eq!(source, target);

    client.close();
    join(server).await;
    echo_task.abort();
}

#[tokio::test]
async fn ipv6_bnd_ipv6_target_and_unspecified_fallback() {
    let (echo6_addr, echo6_task) = udp_echo_on("[::1]:0").await;
    let target6 = udp_dest(echo6_addr);

    // Concrete IPv6 BND reply over an IPv4 control connection.
    let (relay_tx, relay_rx) = oneshot::channel();
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        let relay = UdpSocket::bind("[::1]:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let _ = relay_tx.send(relay_addr);
        send_reply_success(
            &mut control,
            Address::from(relay_addr.ip()),
            relay_addr.port(),
        )
        .await;
        relay_echo(control, relay).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    let relay_addr = timeout(WAIT, relay_rx).await.unwrap().unwrap();
    assert_eq!(client.relay_addr(), relay_addr);
    let local = client.local_addr().unwrap();
    assert!(local.is_ipv6());
    assert!(local.ip().is_unspecified());
    client.send_to(&target6, b"ipv6-bnd").await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(payload, b"ipv6-bnd");
    assert_eq!(source, target6);
    client.close();
    join(server).await;

    // Unspecified IPv6 BND (::) falls back to the IPv6 proxy address.
    let (relay_tx, relay_rx) = oneshot::channel();
    let (proxy6_addr, server) = spawn_proxy_on("[::1]:0", move |mut control| async move {
        accept_associate(&mut control, None).await;
        let relay = UdpSocket::bind("[::1]:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let _ = relay_tx.send(relay_addr);
        send_reply_success(
            &mut control,
            Address::Ipv6(Ipv6Addr::UNSPECIFIED),
            relay_addr.port(),
        )
        .await;
        relay_echo(control, relay).await;
    })
    .await;
    let stream = TcpStream::connect(proxy6_addr).await.unwrap();
    let mut client =
        connect_socks5_udp_with_stream(stream, &Socks5ClientConfig::default(), proxy6_addr)
            .await
            .unwrap();
    let relay_addr = timeout(WAIT, relay_rx).await.unwrap().unwrap();
    assert_eq!(
        client.relay_addr(),
        SocketAddr::new(proxy6_addr.ip(), relay_addr.port())
    );
    client.send_to(&target6, b"ipv6-fallback").await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(payload, b"ipv6-fallback");
    assert_eq!(source, target6);
    client.close();
    join(server).await;

    echo6_task.abort();
}

#[tokio::test]
async fn bnd_domain_reply_is_resolved_and_echoed() {
    let (echo_addr, echo_task) = udp_echo_on("127.0.0.1:0").await;
    let (relay_tx, relay_rx) = oneshot::channel();
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        let first = timeout(WAIT, xrustcore_net::system_lookup("localhost", 1))
            .await
            .unwrap()
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let relay = match first {
            SocketAddr::V4(_) => UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            SocketAddr::V6(_) => UdpSocket::bind("[::1]:0").await.unwrap(),
        };
        let relay_addr = relay.local_addr().unwrap();
        let _ = relay_tx.send(relay_addr);
        send_reply_success(
            &mut control,
            Address::Domain("localhost".into()),
            relay_addr.port(),
        )
        .await;
        relay_echo(control, relay).await;
    })
    .await;

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    let relay_addr = timeout(WAIT, relay_rx).await.unwrap().unwrap();
    assert_eq!(client.relay_addr().port(), relay_addr.port());
    assert!(client.relay_addr().ip().is_loopback());

    let target = udp_dest(echo_addr);
    client.send_to(&target, b"domain-bnd").await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(payload, b"domain-bnd");
    assert_eq!(source, target);

    client.close();
    join(server).await;
    echo_task.abort();
}

#[tokio::test]
async fn fragmented_malformed_and_oversized_datagrams_are_reported() {
    let reply_source = Destination::new(
        Network::Udp,
        Address::Ipv4(Ipv4Addr::new(192, 0, 2, 10)),
        Port::new(5353),
    )
    .unwrap();
    let server_reply_source = reply_source.clone();
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        send_reply_success(
            &mut control,
            Address::from(relay_addr.ip()),
            relay_addr.port(),
        )
        .await;

        let mut buffer = vec![0u8; 9000];
        let (size, client) = timeout(WAIT, relay.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert!(size > 0);

        let mut fragmented = encode_datagram(&server_reply_source, b"frag");
        fragmented[2] = 1;
        relay.send_to(&fragmented, client).await.unwrap();
        relay.send_to(&[0u8], client).await.unwrap();
        let mut bad_rsv = encode_datagram(&server_reply_source, b"rsv");
        bad_rsv[0] = 1;
        relay.send_to(&bad_rsv, client).await.unwrap();
        relay
            .send_to(&[0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0], client)
            .await
            .unwrap();
        relay
            .send_to(&[0, 0, 0, 0x03, 5, b'a', b'b'], client)
            .await
            .unwrap();
        relay
            .send_to(&[0, 0, 0, 0x01, 127, 0, 0, 1, 0], client)
            .await
            .unwrap();
        let mut oversized = encode_datagram(&server_reply_source, &[0x55; 8182]);
        assert_eq!(oversized.len(), 8192);
        oversized.push(0x00);
        assert_eq!(oversized.len(), 8193);
        relay.send_to(&oversized, client).await.unwrap();
        relay
            .send_to(&encode_datagram(&server_reply_source, b"ok"), client)
            .await
            .unwrap();
        relay
            .send_to(&encode_datagram(&server_reply_source, b"hello"), client)
            .await
            .unwrap();

        let mut rest = Vec::new();
        let _ = timeout(WAIT, control.read_to_end(&mut rest)).await;
    })
    .await;

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    let trigger = Destination::new(
        Network::Udp,
        Address::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        Port::new(53),
    )
    .unwrap();
    client.send_to(&trigger, b"trigger").await.unwrap();

    let error = expect_recv_error(timeout(WAIT, client.recv_from()).await.unwrap());
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpFragmentUnsupported(1))
        ),
        "{error}"
    );
    let error = expect_recv_error(timeout(WAIT, client.recv_from()).await.unwrap());
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpHeader("truncated header"))
        ),
        "{error}"
    );
    let error = expect_recv_error(timeout(WAIT, client.recv_from()).await.unwrap());
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpHeader("reserved bytes must be zero"))
        ),
        "{error}"
    );
    let error = expect_recv_error(timeout(WAIT, client.recv_from()).await.unwrap());
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpHeader("unsupported address type"))
        ),
        "{error}"
    );
    let error = expect_recv_error(timeout(WAIT, client.recv_from()).await.unwrap());
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpHeader("truncated address"))
        ),
        "{error}"
    );
    let error = expect_recv_error(timeout(WAIT, client.recv_from()).await.unwrap());
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpHeader("truncated address"))
        ),
        "{error}"
    );
    let error = expect_recv_error(timeout(WAIT, client.recv_from()).await.unwrap());
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpPacketTooLarge(8193))
        ),
        "{error}"
    );

    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(source, reply_source);
    assert_eq!(payload, b"ok");

    let mut tiny = [0u8; 2];
    let error = timeout(WAIT, client.recv_from_buf(&mut tiny))
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, ProxyError::InvalidMessage(_)), "{error}");

    client.close();
    join(server).await;
}

#[tokio::test]
async fn packets_not_from_relay_address_are_ignored() {
    let real_source = Destination::new(
        Network::Udp,
        Address::Ipv4(Ipv4Addr::new(192, 0, 2, 20)),
        Port::new(4000),
    )
    .unwrap();
    let server_real_source = real_source.clone();
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        send_reply_success(
            &mut control,
            Address::from(relay_addr.ip()),
            relay_addr.port(),
        )
        .await;
        let mut buffer = [0u8; 128];
        let (_, client_addr) = timeout(WAIT, relay.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let wire = encode_datagram(&server_real_source, b"real");
        relay.send_to(&wire, client_addr).await.unwrap();
        let mut rest = Vec::new();
        let _ = timeout(WAIT, control.read_to_end(&mut rest)).await;
    })
    .await;

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    let local_addr = client.local_addr().unwrap();

    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rogue_source = Destination::new(
        Network::Udp,
        Address::Ipv4(Ipv4Addr::new(192, 0, 2, 30)),
        Port::new(9999),
    )
    .unwrap();
    let rogue_wire = encode_datagram(&rogue_source, b"rogue");
    rogue.send_to(&rogue_wire, local_addr).await.unwrap();
    sleep(Duration::from_millis(30)).await;

    let trigger = udp_dest(SocketAddr::from(([127, 0, 0, 1], 53)));
    client.send_to(&trigger, b"trigger").await.unwrap();
    let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
    assert_eq!(payload, b"real");
    assert_eq!(source, real_source);

    client.close();
    join(server).await;
}

#[tokio::test]
async fn rejected_and_malformed_associate_replies() {
    let mut failure = Vec::new();
    encode_reply(
        &SocksReply {
            code: Socks5ReplyCode::CommandNotSupported,
            address: Address::Ipv4(Ipv4Addr::UNSPECIFIED),
            port: Port::new(0),
        },
        &mut failure,
    )
    .unwrap();
    let error = expect_reply_error(failure).await;
    assert!(
        matches!(error, ProxyError::Socks(SocksError::CommandNotSupported)),
        "{error}"
    );

    let error = expect_reply_error(vec![5, 0x09, 0]).await;
    assert!(
        matches!(error, ProxyError::Socks(SocksError::InvalidReplyCode(0x09))),
        "{error}"
    );

    let error = expect_reply_error(vec![4, 0, 0]).await;
    assert!(
        matches!(error, ProxyError::Socks(SocksError::InvalidVersion(4))),
        "{error}"
    );

    let error = expect_reply_error(vec![5, 0, 1]).await;
    assert!(
        matches!(error, ProxyError::Socks(SocksError::InvalidReserved(1))),
        "{error}"
    );

    let error = expect_reply_error(vec![5, 0, 0, 0x09]).await;
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::Address(AddressError::Type(0x09)))
        ),
        "{error}"
    );

    let error = expect_reply_error(vec![5, 0, 0, 1, 127, 0]).await;
    assert!(matches!(error, ProxyError::Io(_)), "{error}");

    let error = expect_reply_error(success_reply(Address::Ipv4(Ipv4Addr::LOCALHOST), 0)).await;
    assert!(
        matches!(
            error,
            ProxyError::Socks(SocksError::UdpReply("bound port is zero"))
        ),
        "{error}"
    );
}

#[tokio::test]
async fn handshake_timeout_and_cancellation_close_control() {
    // Explicit timeout override; server reads the greeting but never replies.
    let (proxy_addr, server) = spawn_proxy(|mut control| async move {
        let mut buffer = [0u8; 8];
        let _ = timeout(WAIT, control.read(&mut buffer)).await;
        let mut rest = Vec::new();
        let _ = timeout(WAIT, control.read_to_end(&mut rest)).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_timeout(Duration::from_secs(30));
    let error =
        connect_socks5_udp_with_timeout(stream, &config, proxy_addr, Duration::from_millis(50))
            .await
            .unwrap_err();
    assert!(
        matches!(error, ProxyError::Timeout("SOCKS5 handshake")),
        "{error}"
    );
    join(server).await;

    // Cancellation by dropping the handshake future closes the control stream.
    let (proxy_addr, server) = spawn_proxy(|mut control| async move {
        let mut rest = Vec::new();
        let _ = timeout(WAIT, control.read_to_end(&mut rest)).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_timeout(Duration::from_secs(30));
    let outcome = tokio::select! {
        result = connect_socks5_udp(stream, &config, proxy_addr) => Some(result.is_ok()),
        () = sleep(Duration::from_millis(50)) => None,
    };
    assert!(outcome.is_none(), "handshake unexpectedly completed");
    join(server).await;
}

async fn spawn_control_eof_server(
    closed_tx: Option<oneshot::Sender<()>>,
) -> (SocketAddr, JoinHandle<()>) {
    spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        send_reply_success(
            &mut control,
            Address::from(relay_addr.ip()),
            relay_addr.port(),
        )
        .await;
        let mut rest = Vec::new();
        let _ = timeout(WAIT, control.read_to_end(&mut rest)).await;
        drop(relay);
        if let Some(tx) = closed_tx {
            let _ = tx.send(());
        }
    })
    .await
}

#[tokio::test]
async fn close_shutdown_and_drop_release_udp_and_control() {
    // close()
    let (closed_tx, closed_rx) = oneshot::channel();
    let (proxy_addr, server) = spawn_control_eof_server(Some(closed_tx)).await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    let target = udp_dest(SocketAddr::from(([127, 0, 0, 1], 9)));
    assert_ne!(client.local_addr().unwrap().port(), 0);
    client.close();
    assert!(client.is_closed());
    timeout(WAIT, closed_rx).await.unwrap().unwrap();
    join(server).await;
    assert!(matches!(
        client.local_addr(),
        Err(error) if error.kind() == io::ErrorKind::NotConnected
    ));
    let error = client.send_to(&target, b"closed").await.unwrap_err();
    assert!(
        matches!(&error, ProxyError::Io(error) if error.kind() == io::ErrorKind::NotConnected),
        "{error}"
    );
    let error = client.recv_from().await.unwrap_err();
    assert!(
        matches!(&error, ProxyError::Io(error) if error.kind() == io::ErrorKind::NotConnected),
        "{error}"
    );

    // shutdown()
    let (proxy_addr, server) = spawn_control_eof_server(None).await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    join(server).await;

    // Drop
    let (proxy_addr, server) = spawn_control_eof_server(None).await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let client = connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
        .await
        .unwrap();
    drop(client);
    join(server).await;
}

#[tokio::test]
async fn client_is_send_sync_and_supports_concurrent_send_recv() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Socks5UdpClient<TcpStream>>();

    let (echo_addr, echo_task) = udp_echo_on("127.0.0.1:0").await;
    let target = udp_dest(echo_addr);
    let (proxy_addr, server) = spawn_proxy(move |mut control| async move {
        accept_associate(&mut control, None).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        send_reply_success(
            &mut control,
            Address::from(relay_addr.ip()),
            relay_addr.port(),
        )
        .await;
        relay_echo(control, relay).await;
    })
    .await;

    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut client = Arc::new(
        connect_socks5_udp(stream, &Socks5ClientConfig::default(), proxy_addr)
            .await
            .unwrap(),
    );
    let sender = Arc::clone(&client);
    let send_target = target.clone();
    let sender_task = tokio::spawn(async move {
        for index in 0..6u8 {
            sender.send_to(&send_target, &[index; 16]).await.unwrap();
        }
    });

    let mut received = Vec::new();
    for _ in 0..6 {
        let (source, payload) = timeout(WAIT, client.recv_from()).await.unwrap().unwrap();
        assert_eq!(source, target);
        received.push(payload);
    }
    sender_task.await.unwrap();
    received.sort();
    let expected: Vec<Vec<u8>> = (0..6u8).map(|index| vec![index; 16]).collect();
    assert_eq!(received, expected);

    Arc::get_mut(&mut client).unwrap().close();
    join(server).await;
    echo_task.abort();
}

#[allow(dead_code)]
async fn box_stream_signature_is_supported(
    stream: BoxStream,
    config: &Socks5ClientConfig,
    proxy_addr: SocketAddr,
) -> Result<Socks5UdpClient<BoxStream>, ProxyError> {
    connect_socks5_udp(stream, config, proxy_addr).await
}
