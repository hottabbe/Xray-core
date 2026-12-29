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
    proxy::socks as proto,
};
use xrustcore_proxy::{
    DirectConnector, ProxyError,
    socks::{
        Socks5ClientConfig, Socks5ReplyCode, SocksAuth, SocksClientConfigError, SocksCommand,
        SocksError, SocksReply, SocksRequest, connect_socks5, connect_socks5_with_timeout,
        decode_auth, decode_request, encode_auth, encode_reply,
        server::{SocksAuth as ServerAuth, SocksServerConfig, handle_socks5},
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

async fn read_exact<const N: usize>(stream: &mut TcpStream) -> [u8; N] {
    let mut buffer = [0u8; N];
    timeout(WAIT, stream.read_exact(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    buffer
}

async fn read_exact_vec(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; len];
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

async fn read_socks_request(stream: &mut TcpStream) -> SocksRequest {
    let mut raw = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        timeout(WAIT, stream.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        raw.push(byte[0]);
        if let Ok((request, consumed)) = decode_request(&raw)
            && consumed == raw.len()
        {
            return request;
        }
    }
}

async fn accept_no_auth(stream: &mut TcpStream) -> SocksRequest {
    assert_eq!(read_exact::<3>(stream).await, [0x05, 0x01, 0x00]);
    stream.write_all(&[0x05, 0x00]).await.unwrap();
    read_socks_request(stream).await
}

async fn accept_password(stream: &mut TcpStream, expected: &SocksAuth) -> SocksRequest {
    assert_eq!(read_exact::<3>(stream).await, [0x05, 0x01, 0x02]);
    stream.write_all(&[0x05, 0x02]).await.unwrap();
    let mut expected_wire = Vec::new();
    encode_auth(expected, &mut expected_wire).unwrap();
    let actual = read_exact_vec(stream, expected_wire.len()).await;
    assert_eq!(actual, expected_wire);
    let (decoded, consumed) = decode_auth(&actual).unwrap();
    assert_eq!(consumed, actual.len());
    assert_eq!(&decoded, expected);
    stream.write_all(&[0x01, 0x00]).await.unwrap();
    read_socks_request(stream).await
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
fn socks5_config_defaults_and_builders() {
    let config = Socks5ClientConfig::default();
    assert_eq!(config.auth, None);
    assert_eq!(config.timeout, DEFAULT_TIMEOUT);
    assert_eq!(config.server, None);

    let server = tcp(Address::Ipv4("127.0.0.1".parse().unwrap()), 1080);
    let config = Socks5ClientConfig::new()
        .with_credentials("alice", "secret")
        .with_timeout(Duration::from_secs(3))
        .with_server(server.clone());
    assert_eq!(
        config.auth,
        Some(SocksAuth {
            username: "alice".into(),
            password: "secret".into(),
        })
    );
    assert_eq!(config.timeout, Duration::from_secs(3));
    assert_eq!(config.server, Some(server));

    let auth = SocksAuth {
        username: "bob".into(),
        password: "pw".into(),
    };
    let with_auth = Socks5ClientConfig::new().with_auth(auth.clone());
    assert_eq!(with_auth.auth, Some(auth));
}

#[tokio::test]
async fn socks5_no_auth_ipv4_ipv6_domain_wire_format() {
    let targets = [
        (
            tcp(Address::Ipv4("127.0.0.1".parse().unwrap()), 8080),
            Address::Ipv4("127.0.0.1".parse().unwrap()),
            1080,
        ),
        (
            tcp(Address::Ipv6("2001:db8::1".parse().unwrap()), 443),
            Address::Ipv6("::1".parse().unwrap()),
            1081,
        ),
        (
            domain_destination("example.com", 443),
            Address::Domain("bnd.example".into()),
            1082,
        ),
    ];
    for (target, reply_address, reply_port) in targets {
        let expected = target.clone();
        let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
            let request = accept_no_auth(&mut stream).await;
            assert_eq!(
                request,
                SocksRequest {
                    command: SocksCommand::Connect,
                    destination: expected,
                }
            );
            stream
                .write_all(&success_reply(reply_address, reply_port))
                .await
                .unwrap();
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let _stream = connect_socks5(stream, &Socks5ClientConfig::default(), target)
            .await
            .unwrap();
        join(worker).await;
    }
}

#[tokio::test]
async fn socks5_no_auth_domain_tunnel_echo_over_rust_server() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = echo_payload_after_eof(target);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (client, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
        handle_socks5(
            client,
            Arc::new(DirectConnector::default()),
            &SocksServerConfig::default(),
        )
        .await
    });
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_socks5(
        stream,
        &Socks5ClientConfig::default(),
        domain_destination("localhost", target_addr.port()),
    )
    .await
    .unwrap();
    stream.write_all(b"hello socks5").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut stream).await, b"hello socks5");
    join(server).await.unwrap();
    assert_eq!(join(echo).await, b"hello socks5");
}

#[tokio::test]
async fn socks5_auth_success_and_wire_format() {
    // Verify the exact RFC 1929 frame against a mock proxy.
    let target = domain_destination("example.com", 443);
    let expected = target.clone();
    let auth = SocksAuth {
        username: "alice".into(),
        password: "p@ss:word".into(),
    };
    let expected_auth = auth.clone();
    let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
        let request = accept_password(&mut stream, &expected_auth).await;
        assert_eq!(request.destination, expected);
        stream
            .write_all(&success_reply(
                Address::Ipv4("127.0.0.1".parse().unwrap()),
                1080,
            ))
            .await
            .unwrap();
    })
    .await;
    let config = Socks5ClientConfig::new().with_auth(auth);
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let _stream = connect_socks5(stream, &config, target).await.unwrap();
    join(worker).await;
}

#[tokio::test]
async fn socks5_auth_tunnel_echo_over_rust_server() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let echo = echo_payload_after_eof(target);
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = SocksServerConfig {
        auth: ServerAuth::UsernamePassword(HashMap::from([("alice".into(), "secret".into())])),
        ..Default::default()
    };
    let server = tokio::spawn(async move {
        let (client, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
        handle_socks5(client, Arc::new(DirectConnector::default()), &config).await
    });
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let client_config = Socks5ClientConfig::new().with_credentials("alice", "secret");
    let mut stream = connect_socks5(stream, &client_config, destination(target_addr))
        .await
        .unwrap();
    stream.write_all(b"auth-echo").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(read_closed(&mut stream).await, b"auth-echo");
    join(server).await.unwrap();
    assert_eq!(join(echo).await, b"auth-echo");
}

#[tokio::test]
async fn socks5_wrong_password_rejected_by_rust_server() {
    let target = listener().await;
    let target_addr = target.local_addr().unwrap();
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let config = SocksServerConfig {
        auth: ServerAuth::UsernamePassword(HashMap::from([("alice".into(), "secret".into())])),
        ..Default::default()
    };
    let server = tokio::spawn(async move {
        let (client, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
        handle_socks5(client, Arc::new(DirectConnector::default()), &config).await
    });
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let client_config = Socks5ClientConfig::new().with_credentials("alice", "wrong");
    let error = connect_socks5(stream, &client_config, destination(target_addr))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::AuthenticationFailed)
    ));
    assert!(matches!(
        join(server).await,
        Err(ProxyError::Authentication)
    ));
}

#[tokio::test]
async fn socks5_auth_failure_and_method_selection_errors() {
    // Wrong password (0xFF auth status).
    let (addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x02]);
        stream.write_all(&[0x05, 0x02]).await.unwrap();
        let mut prefix = [0u8; 2];
        timeout(WAIT, stream.read_exact(&mut prefix))
            .await
            .unwrap()
            .unwrap();
        let username_len = usize::from(prefix[1]);
        let _username = read_exact_vec(&mut stream, username_len).await;
        let plen = read_exact::<1>(&mut stream).await[0];
        let _password = read_exact_vec(&mut stream, usize::from(plen)).await;
        stream.write_all(&[0x01, 0xff]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_credentials("user", "bad");
    let error = connect_socks5(stream, &config, domain_destination("example.com", 80))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::AuthenticationFailed)
    ));
    join(worker).await;

    // Unknown RFC 1929 status.
    let (addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x02]);
        stream.write_all(&[0x05, 0x02]).await.unwrap();
        let mut prefix = [0u8; 2];
        timeout(WAIT, stream.read_exact(&mut prefix))
            .await
            .unwrap()
            .unwrap();
        let _username = read_exact_vec(&mut stream, usize::from(prefix[1])).await;
        let plen = read_exact::<1>(&mut stream).await[0];
        let _password = read_exact_vec(&mut stream, usize::from(plen)).await;
        stream.write_all(&[0x01, 0x01]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_credentials("user", "pw");
    let error = connect_socks5(stream, &config, domain_destination("example.com", 80))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::InvalidAuthStatus(0x01))
    ));
    join(worker).await;

    // Bad RFC 1929 reply version.
    let (addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x02]);
        stream.write_all(&[0x05, 0x02]).await.unwrap();
        let mut prefix = [0u8; 2];
        timeout(WAIT, stream.read_exact(&mut prefix))
            .await
            .unwrap()
            .unwrap();
        let _username = read_exact_vec(&mut stream, usize::from(prefix[1])).await;
        let plen = read_exact::<1>(&mut stream).await[0];
        let _password = read_exact_vec(&mut stream, usize::from(plen)).await;
        stream.write_all(&[0x02, 0x00]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_credentials("user", "pw");
    let error = connect_socks5(stream, &config, domain_destination("example.com", 80))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::InvalidVersion(0x02))
    ));
    join(worker).await;

    // No acceptable method.
    let (addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0xff]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let error = connect_socks5(
        stream,
        &Socks5ClientConfig::default(),
        domain_destination("example.com", 80),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::NoAcceptableAuthMethod)
    ));
    join(worker).await;

    // Server selects username/password although no-auth was offered.
    let (addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0x02]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let error = connect_socks5(
        stream,
        &Socks5ClientConfig::default(),
        domain_destination("example.com", 80),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::UnexpectedAuthMethod(0x02))
    ));
    join(worker).await;

    // Server selects no-auth although username/password was requested.
    let (addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x02]);
        stream.write_all(&[0x05, 0x00]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_credentials("user", "pw");
    let error = connect_socks5(stream, &config, domain_destination("example.com", 80))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::UnexpectedAuthMethod(0x00))
    ));
    join(worker).await;

    // Unknown method byte.
    let (addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0x03]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let error = connect_socks5(
        stream,
        &Socks5ClientConfig::default(),
        domain_destination("example.com", 80),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::InvalidAuthMethod(0x03))
    ));
    join(worker).await;

    // Bad method selection version.
    let (addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x04, 0x00]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let error = connect_socks5(
        stream,
        &Socks5ClientConfig::default(),
        domain_destination("example.com", 80),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::InvalidVersion(0x04))
    ));
    join(worker).await;
}

#[tokio::test]
async fn socks5_reply_codes_map_to_errors() {
    let cases = [
        (Socks5ReplyCode::GeneralFailure, SocksError::GeneralFailure),
        (
            Socks5ReplyCode::ConnectionNotAllowed,
            SocksError::ConnectionNotAllowed,
        ),
        (
            Socks5ReplyCode::NetworkUnreachable,
            SocksError::NetworkUnreachable,
        ),
        (
            Socks5ReplyCode::HostUnreachable,
            SocksError::HostUnreachable,
        ),
        (
            Socks5ReplyCode::ConnectionRefused,
            SocksError::ConnectionRefused,
        ),
        (Socks5ReplyCode::TtlExpired, SocksError::TtlExpired),
        (
            Socks5ReplyCode::CommandNotSupported,
            SocksError::CommandNotSupported,
        ),
        (
            Socks5ReplyCode::AddressTypeNotSupported,
            SocksError::AddressTypeNotSupported,
        ),
    ];
    for (code, expected) in cases {
        let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
            let _request = accept_no_auth(&mut stream).await;
            let mut reply = Vec::new();
            encode_reply(
                &SocksReply {
                    code,
                    address: Address::Ipv4("0.0.0.0".parse().unwrap()),
                    port: Port::new(0),
                },
                &mut reply,
            )
            .unwrap();
            stream.write_all(&reply).await.unwrap();
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let error = connect_socks5(
            stream,
            &Socks5ClientConfig::default(),
            domain_destination("example.com", 80),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, ProxyError::Socks(ref actual) if *actual == expected),
            "code {code:?}: {error:?}"
        );
        join(worker).await;
    }

    // A failure reply only needs the first 3 bytes; the address may be absent.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let _request = accept_no_auth(&mut stream).await;
        stream.write_all(&[0x05, 0x05, 0x00]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_socks5(
        stream,
        &Socks5ClientConfig::default(),
        domain_destination("example.com", 80),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::ConnectionRefused)
    ));
    join(worker).await;

    // Undefined reply code.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let _request = accept_no_auth(&mut stream).await;
        stream.write_all(&[0x05, 0x09, 0x00]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let error = connect_socks5(
        stream,
        &Socks5ClientConfig::default(),
        domain_destination("example.com", 80),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Socks(SocksError::InvalidReplyCode(0x09))
    ));
    join(worker).await;
}

#[tokio::test]
async fn socks5_early_data_after_reply_is_preserved() {
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let _request = accept_no_auth(&mut stream).await;
        let mut reply = success_reply(Address::Ipv4("127.0.0.1".parse().unwrap()), 1080);
        reply.extend_from_slice(b"EARLY-SERVER-BANNER");
        stream.write_all(&reply).await.unwrap();
        let payload = read_exact_vec(&mut stream, 6).await;
        assert_eq!(payload, b"client");
        stream.write_all(b"ok").await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut stream = connect_socks5(
        stream,
        &Socks5ClientConfig::default(),
        domain_destination("example.com", 443),
    )
    .await
    .unwrap();
    let banner = read_exact_vec(&mut stream, b"EARLY-SERVER-BANNER".len()).await;
    assert_eq!(banner, b"EARLY-SERVER-BANNER");
    stream.write_all(b"client").await.unwrap();
    assert_eq!(read_exact::<2>(&mut stream).await, *b"ok");
    join(worker).await;
}

#[tokio::test]
async fn socks5_fragmented_handshake_with_auth() {
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        let greeting = read_exact::<3>(&mut stream).await;
        assert_eq!(greeting, [0x05, 0x01, 0x02]);
        for byte in [0x05u8, 0x02] {
            stream.write_all(&[byte]).await.unwrap();
            stream.flush().await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut auth = Vec::new();
        encode_auth(
            &SocksAuth {
                username: "frag".into(),
                password: "ment".into(),
            },
            &mut auth,
        )
        .unwrap();
        let actual = read_exact_vec(&mut stream, auth.len()).await;
        assert_eq!(actual, auth);
        for byte in [0x01u8, 0x00] {
            stream.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        let request = read_socks_request(&mut stream).await;
        assert_eq!(request.command, SocksCommand::Connect);
        let reply = success_reply(Address::Domain("fragmented.example".into()), 8443);
        for byte in reply {
            stream.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_credentials("frag", "ment");
    let _stream = connect_socks5(stream, &config, domain_destination("example.com", 443))
        .await
        .unwrap();
    join(worker).await;
}

#[tokio::test]
async fn socks5_timeout_override_and_cancellation() {
    // Timeout while waiting for method selection.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x00]);
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_timeout(Duration::from_millis(50));
    let error = connect_socks5(stream, &config, domain_destination("example.com", 80))
        .await
        .unwrap_err();
    assert!(matches!(error, ProxyError::Timeout("SOCKS5 handshake")));
    join(worker).await;

    // Explicit timeout override beats the config's longer timeout.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x00]);
        let mut byte = [0u8; 1];
        let _ = stream.read(&mut byte).await;
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let config = Socks5ClientConfig::new().with_timeout(Duration::from_secs(5));
    let error = connect_socks5_with_timeout(
        stream,
        &config,
        domain_destination("example.com", 80),
        Duration::from_millis(50),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, ProxyError::Timeout("SOCKS5 handshake")));
    join(worker).await;

    // Dropping/aborting the future closes the stream and leaves no task behind.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x00]);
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
    let config = Socks5ClientConfig::default();
    let target = domain_destination("example.com", 80);
    let task = tokio::spawn(async move { connect_socks5(stream, &config, target).await });
    sleep(Duration::from_millis(30)).await;
    task.abort();
    let result = timeout(WAIT, task).await.unwrap();
    assert!(result.is_err());
    assert!(result.unwrap_err().is_cancelled());
    join(worker).await;
}

#[tokio::test]
async fn socks5_truncated_and_malformed_replies_do_not_panic() {
    let valid_reply = success_reply(Address::Ipv4("127.0.0.1".parse().unwrap()), 1080);
    for prefix in 0..valid_reply.len() {
        let reply = valid_reply.clone();
        let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
            let _request = accept_no_auth(&mut stream).await;
            stream.write_all(&reply[..prefix]).await.unwrap();
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let result = connect_socks5(
            stream,
            &Socks5ClientConfig::default(),
            domain_destination("example.com", 80),
        )
        .await;
        assert!(result.is_err(), "prefix {prefix}");
        join(worker).await;
    }

    let malformed_replies: [(&[u8], SocksError); 4] = [
        (
            &[0x04, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38],
            SocksError::InvalidVersion(0x04),
        ),
        (
            &[0x05, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0x04, 0x38],
            SocksError::InvalidReserved(0x01),
        ),
        (
            &[0x05, 0x00, 0x00, 0x05, 127, 0, 0, 1, 0x04, 0x38],
            SocksError::Address(AddressError::Type(0x05)),
        ),
        (
            &[0x05, 0x00, 0x00, 0x03, 10, b'a', b'b'],
            SocksError::Address(AddressError::Truncated),
        ),
    ];
    for (reply, expected) in malformed_replies {
        let reply = reply.to_vec();
        let truncated_domain = reply.len() == 7;
        let debug_reply = reply.clone();
        let (proxy_addr, worker) = spawn_proxy(move |mut stream| async move {
            let _request = accept_no_auth(&mut stream).await;
            stream.write_all(&reply).await.unwrap();
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let error = connect_socks5(
            stream,
            &Socks5ClientConfig::default(),
            domain_destination("example.com", 80),
        )
        .await
        .unwrap_err();
        if truncated_domain {
            // The client rejects the truncated domain as an I/O EOF while
            // reading the declared address bytes.
            assert!(matches!(error, ProxyError::Io(_)), "{error:?}");
        } else {
            assert!(
                matches!(error, ProxyError::Socks(ref actual) if *actual == expected),
                "{debug_reply:?}: {error:?}"
            );
        }
        join(worker).await;
    }

    // Truncated method selection and EOF directly after the greeting.
    let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
        assert_eq!(read_exact::<3>(&mut stream).await, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05]).await.unwrap();
    })
    .await;
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    assert!(
        connect_socks5(
            stream,
            &Socks5ClientConfig::default(),
            domain_destination("example.com", 80),
        )
        .await
        .is_err()
    );
    join(worker).await;
}

#[tokio::test]
async fn socks5_validation_errors_happen_before_io() {
    // Invalid targets/credentials must not send any handshake bytes.
    let cases: Vec<(Socks5ClientConfig, Result<Destination, ()>, SocksError)> = vec![
        (
            Socks5ClientConfig::default(),
            Ok(Destination::new(
                Network::Udp,
                Address::Ipv4("127.0.0.1".parse().unwrap()),
                Port::new(53),
            )
            .unwrap()),
            SocksError::NetworkMismatch(Network::Udp),
        ),
        (
            Socks5ClientConfig::default(),
            Ok(Destination::new(
                Network::Unix,
                Address::Unix("proxy.sock".into()),
                Port::new(0),
            )
            .unwrap()),
            SocksError::NetworkMismatch(Network::Unix),
        ),
        (
            Socks5ClientConfig::default(),
            Ok(domain_destination(&"a".repeat(256), 80)),
            SocksError::Address(AddressError::DomainLength),
        ),
        (
            Socks5ClientConfig::new().with_credentials("u".repeat(256), "p"),
            Ok(domain_destination("example.com", 80)),
            SocksError::UsernameTooLong(256),
        ),
        (
            Socks5ClientConfig::new().with_credentials("u", "p".repeat(256)),
            Ok(domain_destination("example.com", 80)),
            SocksError::PasswordTooLong(256),
        ),
    ];
    for (config, target, expected) in cases {
        let target = target.unwrap();
        let (proxy_addr, worker) = spawn_proxy(|mut stream| async move {
            let bytes = read_closed(&mut stream).await;
            assert!(bytes.is_empty(), "unexpected handshake bytes: {bytes:?}");
        })
        .await;
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let error = connect_socks5(stream, &config, target).await.unwrap_err();
        assert!(
            matches!(error, ProxyError::Socks(ref actual) if *actual == expected),
            "{error:?}"
        );
        join(worker).await;
    }
}

#[tokio::test]
async fn socks5_multiple_sequential_connections() {
    let proxy = listener().await;
    let proxy_addr = proxy.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut stream, _) = timeout(WAIT, proxy.accept()).await.unwrap().unwrap();
            let _request = accept_no_auth(&mut stream).await;
            stream
                .write_all(&success_reply(
                    Address::Ipv4("127.0.0.1".parse().unwrap()),
                    1080,
                ))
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
    for index in 0..4u8 {
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let mut stream = connect_socks5(
            stream,
            &Socks5ClientConfig::default(),
            domain_destination("example.com", 80),
        )
        .await
        .unwrap();
        let payload = [b'x', index];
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
fn socks5_proto_config_conversion_and_errors() {
    let config = proto::ClientConfig {
        server: Some(proto_server(
            proto_ip(vec![127, 0, 0, 1]),
            1080,
            Some(proto_user("alice", "secret")),
        )),
    };
    let converted = Socks5ClientConfig::try_from(&config).unwrap();
    assert_eq!(
        converted.auth,
        Some(SocksAuth {
            username: "alice".into(),
            password: "secret".into(),
        })
    );
    assert_eq!(
        converted.server,
        Some(tcp(Address::Ipv4("127.0.0.1".parse().unwrap()), 1080))
    );
    assert_eq!(converted.timeout, DEFAULT_TIMEOUT);
    assert_eq!(
        Socks5ClientConfig::try_from(config.clone()).unwrap(),
        converted
    );

    // IPv6 without authentication, and a domain endpoint.
    let ipv6 = proto::ClientConfig {
        server: Some(proto_server(proto_ip(vec![0; 16]), 1081, None)),
    };
    let converted = Socks5ClientConfig::try_from(&ipv6).unwrap();
    assert_eq!(converted.auth, None);
    assert_eq!(
        converted.server,
        Some(tcp(Address::Ipv6("::".parse().unwrap()), 1081))
    );
    let domain = proto::ClientConfig {
        server: Some(proto_server(proto_domain("proxy.example"), 1082, None)),
    };
    let converted = Socks5ClientConfig::try_from(&domain).unwrap();
    assert_eq!(
        converted.server,
        Some(domain_destination("proxy.example", 1082))
    );

    assert!(matches!(
        Socks5ClientConfig::try_from(&proto::ClientConfig { server: None }),
        Err(SocksClientConfigError::MissingServer)
    ));
    let mut missing_address = config.clone();
    missing_address.server.as_mut().unwrap().address = None;
    assert!(matches!(
        Socks5ClientConfig::try_from(&missing_address),
        Err(SocksClientConfigError::MissingAddress)
    ));
    let mut missing_inner = config.clone();
    missing_inner.server.as_mut().unwrap().address = Some(IpOrDomain { address: None });
    assert!(matches!(
        Socks5ClientConfig::try_from(&missing_inner),
        Err(SocksClientConfigError::MissingAddress)
    ));
    let bad_ip = proto::ClientConfig {
        server: Some(proto_server(proto_ip(vec![1, 2, 3]), 1080, None)),
    };
    assert!(matches!(
        Socks5ClientConfig::try_from(&bad_ip),
        Err(SocksClientConfigError::InvalidIpLength(3))
    ));
    let zero_port = proto::ClientConfig {
        server: Some(proto_server(proto_ip(vec![127, 0, 0, 1]), 0, None)),
    };
    assert!(matches!(
        Socks5ClientConfig::try_from(&zero_port),
        Err(SocksClientConfigError::InvalidPort(0))
    ));
    let big_port = proto::ClientConfig {
        server: Some(proto_server(proto_ip(vec![127, 0, 0, 1]), 70_000, None)),
    };
    assert!(matches!(
        Socks5ClientConfig::try_from(&big_port),
        Err(SocksClientConfigError::InvalidPort(70_000))
    ));
    let missing_account = proto::ClientConfig {
        server: Some(proto_server(
            proto_ip(vec![127, 0, 0, 1]),
            1080,
            Some(User::default()),
        )),
    };
    assert!(matches!(
        Socks5ClientConfig::try_from(&missing_account),
        Err(SocksClientConfigError::MissingAccount)
    ));
    let wrong_account = proto::ClientConfig {
        server: Some(proto_server(
            proto_ip(vec![127, 0, 0, 1]),
            1080,
            Some(User {
                level: 0,
                email: String::new(),
                account: Some(TypedMessage::pack(
                    &xrustcore_proto::xray::proxy::http::Account {
                        username: "u".into(),
                        password: "p".into(),
                    },
                )),
            }),
        )),
    };
    assert!(matches!(
        Socks5ClientConfig::try_from(&wrong_account),
        Err(SocksClientConfigError::Account(_))
    ));
    let bad_domain = proto::ClientConfig {
        server: Some(proto_server(proto_domain("bad domain"), 1080, None)),
    };
    assert!(matches!(
        Socks5ClientConfig::try_from(&bad_domain),
        Err(SocksClientConfigError::Address(AddressError::Address))
    ));
}
