use std::{error::Error, io, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xrustcore_net::{
    Address, AddressFamilyPreference, Destination, DialOptions, DomainStrategy, ListenOptions,
    Network, Port, SocketError, dial_tcp, dial_udp, listen_tcp, listen_udp,
};

type TestResult = Result<(), Box<dyn Error>>;
const LIMIT: Duration = Duration::from_secs(3);

async fn tcp_echo(listener: TcpListener, dial: &Destination) -> TestResult {
    let mut client = dial_tcp(dial, LIMIT).await?;
    let (mut server, _) = timeout(LIMIT, listener.accept()).await??;
    timeout(LIMIT, async {
        client.write_all(b"echo").await?;
        let mut data = [0; 4];
        server.read_exact(&mut data).await?;
        server.write_all(&data).await?;
        client.read_exact(&mut data).await?;
        assert_eq!(&data, b"echo");
        io::Result::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn tcp_ipv4_echo() -> TestResult {
    let listener = listen_tcp(&"127.0.0.1:0".parse()?).await?;
    let dial = listener.local_addr()?.to_string().parse()?;
    tcp_echo(listener, &dial).await
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tcp_applies_keepalive_to_outbound_and_accepted_sockets() -> TestResult {
    use socket2::SockRef;
    use xrustcore_net::hray_tcp_keepalive;

    let bind = "127.0.0.1:0".parse()?;
    let listener = listen_tcp(&bind).await?;
    let destination = listener.local_addr()?.to_string().parse()?;
    let client = dial_tcp(&destination, LIMIT).await?;
    let (server, _) = timeout(LIMIT, listener.accept()).await??;
    for socket in [SockRef::from(&client), SockRef::from(&server)] {
        assert!(socket.keepalive()?);
        assert_eq!(socket.tcp_keepalive_time()?, Duration::from_secs(120));
        assert_eq!(socket.tcp_keepalive_interval()?, Duration::from_secs(60));
    }
    let disabled = hray_tcp_keepalive(Some(-1), None)?;
    let listener = ListenOptions::default()
        .listen_tcp_with_keepalive(&bind, disabled)
        .await?;
    let destination = listener.local_addr()?.to_string().parse()?;
    let client = DialOptions {
        connect_timeout: LIMIT,
        ..DialOptions::default()
    }
    .dial_tcp_with_keepalive(&destination, hray_tcp_keepalive(Some(90), Some(20))?)
    .await?;
    let (server, _) = timeout(LIMIT, listener.accept()).await??;
    let client = SockRef::from(&client);
    assert!(client.keepalive()?);
    assert_eq!(client.tcp_keepalive_time()?, Duration::from_secs(90));
    assert_eq!(client.tcp_keepalive_interval()?, Duration::from_secs(20));
    assert!(!SockRef::from(&server).keepalive()?);
    Ok(())
}

#[tokio::test]
async fn tcp_ipv6_echo_and_v6only_setting() -> TestResult {
    match TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await {
        Ok(_) => {}
        Err(error) => {
            eprintln!("skipping IPv6 loopback test: {error}");
            return Ok(());
        }
    }
    let bind = "[::1]:0".parse()?;
    let listener = ListenOptions { ipv6_only: true }.listen_tcp(&bind).await?;
    assert!(socket2::SockRef::from(&listener).only_v6()?);
    let dial = listener.local_addr()?.to_string().parse()?;
    tcp_echo(listener, &dial).await
}

#[tokio::test]
async fn tcp_resolves_localhost_with_ipv4_only() -> TestResult {
    let listener = listen_tcp(&"127.0.0.1:0".parse()?).await?;
    let dial = format!("localhost:{}", listener.local_addr()?.port()).parse()?;
    let stream = DialOptions {
        address_family: AddressFamilyPreference::Ipv4Only,
        domain_strategy: DomainStrategy::IpOnDemand,
        ..DialOptions::default()
    }
    .dial_tcp(&dial)
    .await?;
    assert_eq!(stream.peer_addr()?, listener.local_addr()?);
    Ok(())
}

#[tokio::test]
async fn udp_echo_with_connected_sender() -> TestResult {
    let server = listen_udp(&"udp:127.0.0.1:0".parse()?).await?;
    let dial = format!("udp:{}", server.local_addr()?).parse()?;
    let client = dial_udp(&dial).await?;
    assert_eq!(client.peer_addr()?, server.local_addr()?);
    timeout(LIMIT, async {
        assert_eq!(client.send(b"ping").await?, 4);
        let mut data = [0; 8];
        let (size, peer) = server.recv_from(&mut data).await?;
        assert_eq!(&data[..size], b"ping");
        assert_eq!(peer, client.local_addr()?);
        assert_eq!(server.send_to(b"pong", peer).await?, 4);
        let size = client.recv(&mut data).await?;
        assert_eq!(&data[..size], b"pong");
        io::Result::Ok(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_endpoints_before_doing_io() -> TestResult {
    let wrong_network = "udp:127.0.0.1:1".parse()?;
    let no_port = "127.0.0.1:0".parse()?;
    let bad_domain = Destination {
        network: Network::Tcp,
        address: Address::Domain("localhost\0invalid".to_owned()),
        port: Port::new(1),
    };
    let bad_family = Destination {
        address: Address::Unix("/tmp/unused.sock".to_owned()),
        ..bad_domain.clone()
    };
    for dest in [wrong_network, no_port, bad_domain, bad_family] {
        assert!(matches!(
            dial_tcp(&dest, LIMIT).await,
            Err(SocketError::InvalidEndpoint { .. })
        ));
    }
    assert!("udp:127.0.0.1:65536".parse::<Destination>().is_err());
    assert!("127.0.0.1:-1".parse::<Destination>().is_err());
    assert!("[::1:80".parse::<Destination>().is_err());
    assert!(matches!(
        listen_udp(&"127.0.0.1:0".parse()?).await,
        Err(SocketError::InvalidEndpoint { .. })
    ));
    let dial = "[::1]:1".parse()?;
    assert!(matches!(
        DialOptions {
            address_family: AddressFamilyPreference::Ipv4Only,
            ..DialOptions::default()
        }
        .dial_tcp(&dial)
        .await,
        Err(SocketError::NoAddresses(_))
    ));
    Ok(())
}

#[tokio::test]
async fn tcp_zero_timeout_does_not_connect() -> TestResult {
    let listener = listen_tcp(&"127.0.0.1:0".parse()?).await?;
    let dial = listener.local_addr()?.to_string().parse()?;
    let result: Result<TcpStream, _> = dial_tcp(&dial, Duration::ZERO).await;
    assert!(matches!(result, Err(SocketError::TimedOut { .. })));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn unix_echo_and_caller_owned_cleanup() -> TestResult {
    use std::{fs, os::unix::fs::FileTypeExt};
    use xrustcore_net::{dial_unix, listen_unix};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("socket");
    fs::write(&path, b"existing file")?;
    assert!(listen_unix(&path).is_err());
    assert_eq!(fs::read(&path)?, b"existing file");
    fs::remove_file(&path)?;

    let listener = listen_unix(&path)?;
    assert!(listen_unix(&path).is_err());
    let mut client = dial_unix(&path).await?;
    let (mut server, _) = timeout(LIMIT, listener.accept()).await??;
    timeout(LIMIT, async {
        client.write_all(b"echo").await?;
        let mut echo = [0; 4];
        server.read_exact(&mut echo).await?;
        server.write_all(&echo).await?;
        client.read_exact(&mut echo).await?;
        assert_eq!(&echo, b"echo");
        io::Result::Ok(())
    })
    .await??;
    drop(listener);
    assert!(listen_unix(&path).is_err());
    assert!(fs::symlink_metadata(&path)?.file_type().is_socket());
    dir.close()?;
    assert!(!path.exists());
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn unix_abstract_socket_is_released_on_drop() -> TestResult {
    use xrustcore_net::{dial_unix, listen_unix};

    let name = format!("@xrustcore-net-{}", std::process::id());
    let listener = listen_unix(&name)?;
    let _client = dial_unix(&name).await?;
    let _server = timeout(LIMIT, listener.accept()).await??;
    drop(listener);
    let _reopened = listen_unix(&name)?;
    Ok(())
}
