use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, ProxyError,
    socks::{
        Socks4Command, Socks4Reply, Socks4ReplyCode, Socks4Request, Socks5ReplyCode, SocksCommand,
        SocksError, SocksRequest,
        client::{connect_socks4, connect_socks4_with_timeout, connect_socks4a},
        decode_socks4_reply, encode_greeting, encode_request, encode_socks4_request,
        server::{
            SocksAuth as ServerAuth, SocksServerConfig, handle_socks_auto,
            handle_socks_auto_with_udp, handle_socks4,
        },
    },
};

const WAIT: Duration = Duration::from_secs(3);

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Tcp, address.ip().into(), Port::new(address.port())).unwrap()
}

fn domain_destination(domain: &str, port: u16) -> Destination {
    Destination::new(
        Network::Tcp,
        Address::Domain(domain.to_owned()),
        Port::new(port),
    )
    .unwrap()
}

async fn join<T>(worker: JoinHandle<T>) -> T {
    timeout(WAIT, worker).await.unwrap().unwrap()
}

async fn read_exact<const N: usize>(stream: &mut TcpStream) -> [u8; N] {
    let mut buffer = [0; N];
    timeout(WAIT, stream.read_exact(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    buffer
}

async fn read_closed(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    match timeout(WAIT, stream.read_to_end(&mut bytes)).await.unwrap() {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("read_closed: {error}"),
    }
    bytes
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

async fn connect_socks4_proxy(
    config: SocksServerConfig,
) -> (TcpStream, JoinHandle<Result<(), ProxyError>>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_socks4(client, Arc::new(DirectConnector::default()), &config).await
    });
    (TcpStream::connect(address).await.unwrap(), worker)
}

async fn connect_auto_proxy(
    config: SocksServerConfig,
) -> (TcpStream, JoinHandle<Result<(), ProxyError>>) {
    let proxy = listener().await;
    let address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_socks_auto(client, Arc::new(DirectConnector::default()), &config).await
    });
    (TcpStream::connect(address).await.unwrap(), worker)
}

fn socks4_request(destination: &Destination, user_id: &str) -> Vec<u8> {
    let request = Socks4Request {
        command: Socks4Command::Connect,
        destination: destination.clone(),
        user_id: user_id.to_owned(),
    };
    let mut wire = Vec::new();
    encode_socks4_request(&request, &mut wire).unwrap();
    wire
}

#[tokio::test]
async fn socks4_connect_ipv4_echo_early_data_and_reply() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let (mut client, proxy) = connect_socks4_proxy(SocksServerConfig::default()).await;
    let mut wire = socks4_request(&destination(address), "alice");
    wire.extend_from_slice(b"early data");
    client.write_all(&wire).await.unwrap();

    let reply = read_exact::<8>(&mut client).await;
    assert_eq!(reply, [0x00, 0x5a, 0, 0, 0, 0, 0, 0]);
    let (decoded, consumed) = decode_socks4_reply(&reply).unwrap();
    assert_eq!(consumed, 8);
    assert_eq!(
        decoded,
        Socks4Reply {
            code: Socks4ReplyCode::Granted,
            address: std::net::Ipv4Addr::UNSPECIFIED,
            port: Port::new(0),
        }
    );

    client.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut client).await, b"early data");
    assert_eq!(join(echo).await, b"early data");
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn socks4a_domain_connect_is_parsed_and_forwarded() {
    let target = listener().await;
    let target_address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let seen = Arc::new(Mutex::new(None));
    let calls = Arc::new(AtomicUsize::new(0));

    struct RedirectConnector {
        target: SocketAddr,
        seen: Arc<Mutex<Option<Destination>>>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Connector for RedirectConnector {
        async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.seen.lock().unwrap() = Some(dest);
            let stream = TcpStream::connect(self.target).await?;
            Ok(Box::new(stream))
        }
    }

    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let connector = Arc::new(RedirectConnector {
        target: target_address,
        seen: seen.clone(),
        calls: calls.clone(),
    });
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_socks4(client, connector, &SocksServerConfig::default()).await
    });
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    let mut wire = socks4_request(
        &domain_destination("example.invalid", target_address.port()),
        "bob",
    );
    assert_eq!(wire.get(4..8), Some(&[0, 0, 0, 1][..]));
    wire.extend_from_slice(b"hello 4a");
    client.write_all(&wire).await.unwrap();
    assert_eq!(read_exact::<8>(&mut client).await[1], 0x5a);
    client.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut client).await, b"hello 4a");
    assert_eq!(join(echo).await, b"hello 4a");
    join(worker).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        seen.lock().unwrap().as_ref().map(|dest| &dest.address),
        Some(&Address::Domain("example.invalid".into()))
    );
}

#[tokio::test]
async fn socks4_rejects_bind_unknown_command_and_auth_required() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = calls.clone();

    struct CountingConnector(Arc<AtomicUsize>);
    #[async_trait]
    impl Connector for CountingConnector {
        async fn connect(&self, _dest: Destination) -> Result<BoxStream, ProxyError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ProxyError::Unsupported("must not dial"))
        }
    }
    let connector = Arc::new(CountingConnector(calls_clone));

    let worker = tokio::spawn(async move {
        let config = SocksServerConfig::default();
        for _ in 0..2 {
            let (client, _) = proxy.accept().await.unwrap();
            let _ = handle_socks4(client, connector.clone(), &config).await;
        }
    });

    // BIND command 0x02.
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    let mut wire = socks4_request(&destination(address), "u");
    wire[1] = 0x02;
    client.write_all(&wire).await.unwrap();
    assert_eq!(read_exact::<8>(&mut client).await[1], 0x5b);
    assert!(read_closed(&mut client).await.is_empty());

    // Unknown command 0x09.
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    let mut wire = socks4_request(&destination(address), "u");
    wire[1] = 0x09;
    client.write_all(&wire).await.unwrap();
    assert_eq!(read_exact::<8>(&mut client).await[1], 0x5b);
    assert!(read_closed(&mut client).await.is_empty());
    join(worker).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Username/password auth rejects SOCKS4 before reading the rest.
    let config = SocksServerConfig {
        auth: ServerAuth::UsernamePassword(HashMap::from([("user".into(), "pass".into())])),
        ..Default::default()
    };
    let (mut client, proxy) = connect_socks4_proxy(config).await;
    client.write_all(&[4, 1]).await.unwrap();
    assert_eq!(read_exact::<8>(&mut client).await[1], 0x5b);
    assert!(read_closed(&mut client).await.is_empty());
    assert!(matches!(join(proxy).await, Err(ProxyError::Authentication)));
}

#[tokio::test]
async fn socks4_accepts_arbitrary_user_id_including_limits() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let (mut client, proxy) = connect_socks4_proxy(SocksServerConfig::default()).await;
    let user_id = "x".repeat(255);
    let mut wire = socks4_request(&destination(address), &user_id);
    wire.extend_from_slice(b"ok");
    client.write_all(&wire).await.unwrap();
    assert_eq!(read_exact::<8>(&mut client).await[1], 0x5a);
    client.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut client).await, b"ok");
    assert_eq!(join(echo).await, b"ok");
    join(proxy).await.unwrap();
}

#[tokio::test]
async fn socks4_malformed_and_truncated_requests_do_not_panic() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![4],
        vec![4, 1, 0, 80],
        // IPv4 request without a NUL-terminated user id.
        vec![4, 1, 0, 80, 127, 0, 0, 1, b'u'],
        // SOCKS4a marker with empty domain.
        vec![4, 1, 0, 80, 0, 0, 0, 1, 0, 0],
        // SOCKS4a domain without NUL.
        vec![4, 1, 0, 80, 0, 0, 0, 1, 0, b'a', b'b'],
        // Invalid UTF-8 domain / user id.
        vec![4, 1, 0, 80, 0, 0, 0, 1, 0xff, 0],
        // Overlong user id.
        {
            let mut raw = vec![4, 1, 0, 80, 127, 0, 0, 1];
            raw.extend(std::iter::repeat_n(b'u', 256));
            raw.push(0);
            raw
        },
    ];
    for case in cases {
        let (mut client, proxy) = connect_socks4_proxy(SocksServerConfig::default()).await;
        if !case.is_empty() {
            client.write_all(&case).await.unwrap();
        }
        client.shutdown().await.unwrap();
        assert!(join(proxy).await.is_err(), "case {case:?}");
        assert!(read_closed(&mut client).await.is_empty());
    }
}

#[tokio::test]
async fn socks4_dial_failure_returns_rejected() {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let reserved = socket.local_addr().unwrap();
    let (mut client, proxy) = connect_socks4_proxy(SocksServerConfig::default()).await;
    client
        .write_all(&socks4_request(&destination(reserved), "u"))
        .await
        .unwrap();
    assert_eq!(read_exact::<8>(&mut client).await[1], 0x5b);
    assert!(read_closed(&mut client).await.is_empty());
    assert!(matches!(join(proxy).await, Err(ProxyError::Socket(_))));
}

#[tokio::test]
async fn socks4_handshake_and_relay_timeouts() {
    let config = SocksServerConfig {
        handshake_timeout: Duration::from_millis(100),
        ..Default::default()
    };
    let (mut client, proxy) = connect_socks4_proxy(config).await;
    client.write_all(&[4, 1]).await.unwrap();
    assert!(matches!(
        join(proxy).await,
        Err(ProxyError::Timeout("SOCKS handshake"))
    ));
    assert!(read_closed(&mut client).await.is_empty());

    let target = listener().await;
    let address = target.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte).await;
        stream
    });
    let config = SocksServerConfig {
        relay_timeout: Duration::from_millis(150),
        ..Default::default()
    };
    let (mut client, proxy) = connect_socks4_proxy(config).await;
    client
        .write_all(&socks4_request(&destination(address), "u"))
        .await
        .unwrap();
    assert_eq!(read_exact::<8>(&mut client).await[1], 0x5a);
    assert!(matches!(
        join(proxy).await,
        Err(ProxyError::Timeout("relay"))
    ));
    let _ = join(held).await;
}

#[tokio::test]
async fn socks4_auto_detect_supports_v4_v5_and_rejects_other_versions() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let (mut client, proxy) = connect_auto_proxy(SocksServerConfig::default()).await;
    let mut wire = socks4_request(&destination(address), "auto");
    wire.extend_from_slice(b"v4");
    client.write_all(&wire).await.unwrap();
    assert_eq!(read_exact::<8>(&mut client).await[1], 0x5a);
    client.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut client).await, b"v4");
    assert_eq!(join(echo).await, b"v4");
    join(proxy).await.unwrap();

    let target = listener().await;
    let address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let (mut client, proxy) = connect_auto_proxy(SocksServerConfig::default()).await;
    let mut greeting = Vec::new();
    encode_greeting(&[0], &mut greeting).unwrap();
    client.write_all(&greeting).await.unwrap();
    assert_eq!(read_exact::<2>(&mut client).await, [5, 0]);
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::Connect,
            destination: destination(address),
        },
        &mut request,
    )
    .unwrap();
    request.extend_from_slice(b"v5");
    client.write_all(&request).await.unwrap();
    let reply = read_exact::<10>(&mut client).await;
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1], Socks5ReplyCode::Success.as_u8());
    let (_, consumed) = xrustcore_proxy::socks::decode_reply(&reply).unwrap();
    assert_eq!(consumed, 10);
    client.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut client).await, b"v5");
    assert_eq!(join(echo).await, b"v5");
    join(proxy).await.unwrap();

    let (mut client, proxy) = connect_auto_proxy(SocksServerConfig::default()).await;
    client.write_all(&[3]).await.unwrap();
    client.shutdown().await.unwrap();
    assert!(matches!(
        join(proxy).await,
        Err(ProxyError::Socks(SocksError::InvalidVersion(3)))
    ));
    assert!(read_closed(&mut client).await.is_empty());
}

#[tokio::test]
async fn socks4_auto_udp_alias_preserves_socks5_connect() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        let tcp = Arc::new(DirectConnector::default());
        let udp = Arc::new(xrustcore_proxy::udp::DirectUdpConnector::new());
        let config = SocksServerConfig::default();
        handle_socks_auto_with_udp(
            client,
            tcp,
            &config,
            udp,
            xrustcore_proxy::socks::server::SocksUdpConfig {
                local: "127.0.0.1:0".parse().unwrap(),
                peer: "127.0.0.1:1".parse().unwrap(),
                idle_timeout: Duration::from_secs(1),
            },
        )
        .await
    });
    let mut client = TcpStream::connect(proxy_address).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(read_exact::<2>(&mut client).await, [5, 0]);
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::Connect,
            destination: destination(address),
        },
        &mut request,
    )
    .unwrap();
    request.extend_from_slice(b"udp-alias");
    client.write_all(&request).await.unwrap();
    assert_eq!(read_exact::<10>(&mut client).await[1], 0);
    client.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut client).await, b"udp-alias");
    assert_eq!(join(echo).await, b"udp-alias");
    join(worker).await.unwrap();
}

#[tokio::test]
async fn socks4_multiple_concurrent_clients() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut payload = Vec::new();
            stream.read_to_end(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let config = SocksServerConfig::default();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (client, _) = proxy.accept().await.unwrap();
            let config = config.clone();
            tasks.push(tokio::spawn(async move {
                handle_socks4(client, Arc::new(DirectConnector::default()), &config).await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    });
    let mut clients = Vec::new();
    for index in 0..4 {
        let mut client = TcpStream::connect(proxy_address).await.unwrap();
        let mut wire = socks4_request(&destination(address), "u");
        wire.extend_from_slice(format!("client-{index}").as_bytes());
        client.write_all(&wire).await.unwrap();
        clients.push((client, index));
    }
    for (mut client, index) in clients {
        assert_eq!(read_exact::<8>(&mut client).await[1], 0x5a);
        client.shutdown().await.unwrap();
        assert_eq!(
            read_closed(&mut client).await,
            format!("client-{index}").as_bytes()
        );
    }
    join(echo).await;
    join(server).await;
}

#[tokio::test]
async fn socks4_client_helper_connects_and_surfaces_rejections() {
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_socks4(
            client,
            Arc::new(DirectConnector::default()),
            &SocksServerConfig::default(),
        )
        .await
    });
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let mut stream = connect_socks4(stream, &destination(address), "helper")
        .await
        .unwrap();
    stream.write_all(b"helper-echo").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut stream).await, b"helper-echo");
    assert_eq!(join(echo).await, b"helper-echo");
    join(worker).await.unwrap();

    // 4a helper against a server that parses the domain request.
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let echo = echo_after_eof(target);
    let proxy = listener().await;
    let proxy_address = proxy.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        handle_socks4(
            client,
            Arc::new(DirectConnector::default()),
            &SocksServerConfig::default(),
        )
        .await
    });
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let mut stream = connect_socks4a(stream, "localhost", Port::new(address.port()), "helper4a")
        .await
        .unwrap();
    stream.write_all(b"4a-echo").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut stream).await, b"4a-echo");
    assert_eq!(join(echo).await, b"4a-echo");
    join(worker).await.unwrap();

    // Rejected reply maps to Socks4Rejected.
    let fake = listener().await;
    let fake_address = fake.local_addr().unwrap();
    let fake_worker = tokio::spawn(async move {
        let (mut stream, _) = fake.accept().await.unwrap();
        let mut request = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            if stream.read_exact(&mut byte).await.is_err() {
                break;
            }
            request.push(byte[0]);
            if let Ok((_, consumed)) = xrustcore_proxy::socks::decode_socks4_request(&request)
                && consumed == request.len()
            {
                break;
            }
        }
        let mut reply = Vec::new();
        xrustcore_proxy::socks::encode_socks4_reply(
            &Socks4Reply {
                code: Socks4ReplyCode::Rejected,
                address: std::net::Ipv4Addr::UNSPECIFIED,
                port: Port::new(0),
            },
            &mut reply,
        )
        .unwrap();
        stream.write_all(&reply).await.unwrap();
    });
    let stream = TcpStream::connect(fake_address).await.unwrap();
    let error = connect_socks4(stream, &destination(address), "u")
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::Socks4Rejected(Socks4ReplyCode::Rejected))
    ));
    join(fake_worker).await;

    // Truncated reply and timeout.
    let fake = listener().await;
    let fake_address = fake.local_addr().unwrap();
    let fake_worker = tokio::spawn(async move {
        let (mut stream, _) = fake.accept().await.unwrap();
        let mut buffer = [0u8; 64];
        let _ = stream.read(&mut buffer).await;
        stream.write_all(&[0, 0x5a]).await.unwrap();
    });
    let stream = TcpStream::connect(fake_address).await.unwrap();
    assert!(
        connect_socks4(stream, &destination(address), "u")
            .await
            .is_err()
    );
    join(fake_worker).await;

    let fake = listener().await;
    let fake_address = fake.local_addr().unwrap();
    let fake_worker = tokio::spawn(async move {
        let (mut stream, _) = fake.accept().await.unwrap();
        let mut buffer = [0u8; 64];
        let _ = stream.read(&mut buffer).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let stream = TcpStream::connect(fake_address).await.unwrap();
    let error = connect_socks4_with_timeout(
        stream,
        &destination(address),
        "u",
        Duration::from_millis(50),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, ProxyError::Timeout(_)));
    join(fake_worker).await;
}
