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
    let listener = ListenOptions {
        ipv6_only: true,
        ..ListenOptions::default()
    }
    .listen_tcp(&bind)
    .await?;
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

#[test]
fn socket_options_validation_and_tfo_mapping() {
    use xrustcore_net::{CustomSockopt, Network, SocketError, SocketOptions, TproxyMode};

    let mut options = SocketOptions::default();
    assert_eq!(options.tfo_value(), -1);
    options.tcp_fast_open = -5;
    assert_eq!(options.tfo_value(), 0);
    options.tcp_fast_open = 256;
    assert_eq!(options.tfo_value(), 256);
    for (listener, outbound) in [(true, false), (false, true)] {
        let result = options.validate(Network::Tcp, listener, outbound);
        if cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )) {
            assert!(result.is_ok());
        } else {
            assert!(matches!(
                result,
                Err(SocketError::UnsupportedOption {
                    option: "tcpFastOpen"
                })
            ));
        }
    }
    assert!(options.validate(Network::Udp, true, false).is_ok());

    let clamp = SocketOptions {
        tcp_window_clamp: 65_535,
        ..Default::default()
    };
    assert!(clamp.validate(Network::Tcp, true, false).is_ok());
    assert!(clamp.validate(Network::Tcp, false, true).is_ok());
    assert!(clamp.validate(Network::Udp, false, true).is_ok());

    let foreign_custom = SocketOptions {
        custom_sockopt: vec![CustomSockopt {
            system: "not-this-os".into(),
            network: "tcp".into(),
            opt: "1".into(),
            value: "1".into(),
            kind: "int".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(foreign_custom.validate(Network::Tcp, false, true).is_ok());
    if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )) {
        let mut custom = foreign_custom;
        custom.custom_sockopt[0].system.clear();
        assert!(custom.has_applicable_custom_sockopt(Network::Tcp));
        assert!(custom.validate(Network::Tcp, false, true).is_ok());
        custom.custom_sockopt[0].opt.clear();
        assert!(matches!(
            custom.validate(Network::Tcp, false, true),
            Err(SocketError::InvalidOption {
                option: "customSockopt",
                ..
            })
        ));
        assert!(!custom.has_applicable_custom_sockopt(Network::Unix));
        assert!(custom.validate(Network::Unix, true, false).is_ok());
        custom.custom_sockopt[0].opt = "1".into();
        custom.custom_sockopt[0].kind = "str".into();
        let result = custom.validate(Network::Tcp, false, true);
        if cfg!(windows) {
            assert!(matches!(
                result,
                Err(SocketError::UnsupportedOption {
                    option: "customSockopt"
                })
            ));
        } else {
            assert!(result.is_ok());
        }
    }

    let keepalive = SocketOptions {
        tcp_keepalive_idle: -1,
        tcp_keepalive_interval: 30,
        ..Default::default()
    };
    assert!(matches!(
        keepalive.validate(Network::Tcp, true, false),
        Err(SocketError::InvalidOption {
            option: "tcpKeepAliveIdle",
            ..
        })
    ));
    let tproxy = SocketOptions {
        tproxy: TproxyMode::Tproxy,
        ..Default::default()
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    assert!(matches!(
        tproxy.validate(Network::Tcp, true, false),
        Err(SocketError::UnsupportedOption { option: "tproxy" })
    ));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(tproxy.validate(Network::Tcp, true, false).is_ok());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn custom_sockopt_selects_the_actual_network_and_system() -> TestResult {
    use nix::libc::{IP_MULTICAST_TTL, IPPROTO_IP, SO_BROADCAST, SOL_SOCKET};
    use socket2::SockRef;
    use xrustcore_net::{CustomSockopt, SocketOptions};

    let mut listen = ListenOptions {
        socket: SocketOptions {
            custom_sockopt: [
                ("LINUX", "tcp4", ""),
                ("android", "tcp4", ""),
                ("linux", "tcp6", ""),
                ("linux", "tcp42", ""),
            ]
            .into_iter()
            .map(|(system, network, opt)| CustomSockopt {
                system: system.into(),
                network: network.into(),
                opt: opt.into(),
                kind: "int".into(),
                ..Default::default()
            })
            .collect(),
            ..Default::default()
        },
        ..Default::default()
    };
    listen.socket.custom_sockopt.push(CustomSockopt {
        system: "linux".into(),
        network: "udp4".into(),
        level: format!("+{SOL_SOCKET}"),
        opt: SO_BROADCAST.to_string(),
        value: "+1".into(),
        kind: "int".into(),
    });
    listen.socket.custom_sockopt.push(CustomSockopt {
        network: "udp".into(),
        level: IPPROTO_IP.to_string(),
        opt: IP_MULTICAST_TTL.to_string(),
        // Linux reads the first byte for a three-byte option. A fourth NUL
        // would make it read an out-of-range C int instead.
        value: "A\0B".into(),
        kind: "str".into(),
        ..Default::default()
    });
    let tcp = listen.listen_tcp(&"127.0.0.1:0".parse()?).await?;
    let udp = listen.listen_udp(&"udp:127.0.0.1:0".parse()?).await?;
    assert!(SockRef::from(&udp).broadcast()?);
    assert_eq!(udp.multicast_ttl_v4()?, u32::from(b'A'));
    let dial = DialOptions {
        socket: listen.socket.clone(),
        ..Default::default()
    };
    let dest = tcp.local_addr()?.to_string().parse()?;
    let _client = dial.dial_tcp(&dest).await?;
    let udp = dial.bind_udp_for_peer(udp.local_addr()?)?;
    assert!(SockRef::from(&udp).broadcast()?);
    assert_eq!(udp.multicast_ttl_v4()?, u32::from(b'A'));
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn malformed_custom_sockopt_is_rejected_before_binding_or_connecting() -> TestResult {
    use nix::libc::TCP_USER_TIMEOUT;
    use xrustcore_net::{CustomSockopt, SocketOptions};

    let first = CustomSockopt {
        network: "tcp4".into(),
        opt: TCP_USER_TIMEOUT.to_string(),
        value: "5000".into(),
        kind: "int".into(),
        ..Default::default()
    };
    let bind = "127.0.0.1:0".parse()?;
    let listener = listen_tcp(&bind).await?;
    let dest = listener.local_addr()?.to_string().parse()?;
    for (level, opt, value, kind, message) in [
        ("", "", "1", "int", "No opt!"),
        ("0x6", "1", "1", "int", "invalid level"),
        ("6", " 1", "1", "int", "invalid opt"),
        ("6", "1", "", "int", "invalid value"),
        ("6", "1", "9223372036854775808", "int", "invalid value"),
        ("6", "1", "1", "Int", "unknown CustomSockopt type"),
    ] {
        let socket = SocketOptions {
            custom_sockopt: vec![
                first.clone(),
                CustomSockopt {
                    network: "tcp4".into(),
                    level: level.into(),
                    opt: opt.into(),
                    value: value.into(),
                    kind: kind.into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let dial = DialOptions {
            socket: socket.clone(),
            ..Default::default()
        };
        let listen = ListenOptions {
            socket,
            ..Default::default()
        };
        for error in [
            listen.listen_tcp(&bind).await.unwrap_err(),
            dial.dial_tcp(&dest).await.unwrap_err(),
        ] {
            assert!(
                matches!(error, SocketError::InvalidOption { option: "customSockopt", reason }
                if reason.contains(message))
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn custom_sockopt_applies_in_order_and_stops_on_kernel_error() -> TestResult {
    use nix::libc::{IPPROTO_TCP, SO_KEEPALIVE, SOL_SOCKET, TCP_CONGESTION, TCP_USER_TIMEOUT};
    use socket2::SockRef;
    use xrustcore_net::{CustomSockopt, SocketOptions};

    let socket = SocketOptions {
        tcp_keepalive_idle: -1,
        tcp_user_timeout: 5000,
        custom_sockopt: [
            ("tcp", SOL_SOCKET, SO_KEEPALIVE, "int", "1"),
            ("tcp", IPPROTO_TCP, TCP_USER_TIMEOUT, "int", "7000"),
            ("tcp4", IPPROTO_TCP, TCP_USER_TIMEOUT, "int", "+8000"),
            ("", IPPROTO_TCP, TCP_CONGESTION, "str", "reno"),
            // This parses as a signed integer, but is not a TCP option.
            ("tcp4", IPPROTO_TCP, -1, "int", "0"),
            ("tcp4", IPPROTO_TCP, TCP_USER_TIMEOUT, "int", "9000"),
        ]
        .into_iter()
        .map(|(network, level, opt, kind, value)| CustomSockopt {
            network: network.into(),
            level: level.to_string(),
            opt: opt.to_string(),
            value: value.into(),
            kind: kind.into(),
            ..Default::default()
        })
        .collect(),
        ..Default::default()
    };
    let listener = ListenOptions {
        socket: socket.clone(),
        ..Default::default()
    }
    .listen_tcp(&"127.0.0.1:0".parse()?)
    .await?;
    let client = DialOptions {
        socket,
        ..Default::default()
    }
    .dial_tcp(&listener.local_addr()?.to_string().parse()?)
    .await?;
    for socket in [SockRef::from(&listener), SockRef::from(&client)] {
        assert!(socket.keepalive()?);
        assert_eq!(socket.tcp_user_timeout()?, Some(Duration::from_secs(8)));
        assert!(socket.tcp_congestion()?.starts_with(b"reno"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn get_tcp_int(socket: &impl std::os::fd::AsRawFd, option: i32) -> io::Result<i32> {
    use nix::libc;

    let mut value = 0i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    // SAFETY: the live socket is borrowed and both outputs are writable.
    // getsockopt is given the actual size of the value buffer.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            (&raw mut value).cast(),
            &mut len,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    assert_eq!(len as usize, size_of::<i32>());
    Ok(value)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn listener_applies_fastopen_accept_queue() -> TestResult {
    use nix::libc::{ENOPROTOOPT, TCP_FASTOPEN};
    use xrustcore_net::SocketOptions;

    let listener = ListenOptions {
        socket: SocketOptions {
            tcp_fast_open: 17,
            ..Default::default()
        },
        ..Default::default()
    }
    .listen_tcp(&"127.0.0.1:0".parse()?)
    .await?;
    match get_tcp_int(&listener, TCP_FASTOPEN) {
        Ok(accept_queue) => assert_eq!(accept_queue, 17),
        Err(error) if error.raw_os_error() == Some(ENOPROTOOPT) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn listener_applies_tcp_socket_options() -> TestResult {
    use socket2::SockRef;
    use xrustcore_net::{ListenOptions, SocketOptions};

    let bind = "127.0.0.1:0".parse()?;
    let options = ListenOptions {
        socket: SocketOptions {
            tcp_keepalive_idle: 30,
            tcp_keepalive_interval: 7,
            tcp_congestion: Some("cubic".into()),
            tcp_window_clamp: 60000,
            tcp_user_timeout: 5000,
            tcp_max_seg: 1200,
            ..Default::default()
        },
        ..Default::default()
    };
    let listener = options.listen_tcp(&bind).await?;
    let socket = SockRef::from(&listener);
    assert!(socket.keepalive()?);
    assert_eq!(socket.tcp_keepalive_time()?, Duration::from_secs(30));
    assert_eq!(socket.tcp_keepalive_interval()?, Duration::from_secs(7));
    assert_eq!(
        socket.tcp_user_timeout()?,
        Some(Duration::from_millis(5000))
    );
    assert_eq!(socket.tcp_mss()?, 1200);
    assert_eq!(get_tcp_int(&listener, nix::libc::TCP_WINDOW_CLAMP)?, 60000);
    assert!(socket.tcp_congestion()?.starts_with(b"cubic"));

    let dest = listener.local_addr()?.to_string().parse()?;
    let _client = dial_tcp(&dest, LIMIT).await?;
    let (accepted, _) = timeout(LIMIT, listener.accept()).await??;
    let socket = SockRef::from(&accepted);
    assert!(socket.keepalive()?);
    assert_eq!(socket.tcp_keepalive_time()?, Duration::from_secs(30));
    assert_eq!(socket.tcp_keepalive_interval()?, Duration::from_secs(7));
    assert_eq!(socket.tcp_user_timeout()?, Some(Duration::from_secs(5)));
    assert!((1000..=1200).contains(&socket.tcp_mss()?));
    assert!(socket.tcp_congestion()?.starts_with(b"cubic"));

    let disabled = ListenOptions {
        socket: SocketOptions {
            tcp_keepalive_idle: -1,
            ..Default::default()
        },
        ..Default::default()
    };
    let listener = disabled.listen_tcp(&bind).await?;
    assert!(!SockRef::from(&listener).keepalive()?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn dial_applies_socket_options() -> TestResult {
    use socket2::SockRef;
    use xrustcore_net::{DialOptions, SocketOptions};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let dest: Destination = listener.local_addr()?.to_string().parse()?;

    let missing_interface = DialOptions {
        connect_timeout: LIMIT,
        socket: SocketOptions {
            interface: Some("definitely-missing0".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let error = missing_interface
        .dial_tcp(&dest)
        .await
        .expect_err("missing interface must fail the dial");
    assert!(
        error.to_string().contains("failed to bind to interface"),
        "{error}"
    );

    let can_mark = {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_mark(1).is_ok()
    };
    let options = DialOptions {
        connect_timeout: LIMIT,
        socket: SocketOptions {
            mark: if can_mark { 7 } else { 0 },
            interface: Some("lo".into()),
            tcp_fast_open: 256,
            tcp_congestion: Some("cubic".into()),
            tcp_window_clamp: 60000,
            tcp_user_timeout: 4000,
            tcp_max_seg: 1200,
            ..Default::default()
        },
        ..Default::default()
    };
    let client = options.dial_tcp(&dest).await?;
    let _ = listener.accept().await?;
    let socket = SockRef::from(&client);
    assert_eq!(socket.device()?, Some(b"lo".to_vec()));
    if can_mark {
        assert_eq!(socket.mark()?, 7);
    }
    assert_eq!(
        socket.tcp_user_timeout()?,
        Some(Duration::from_millis(4000))
    );
    assert_eq!(get_tcp_int(&client, nix::libc::TCP_WINDOW_CLAMP)?, 60000);
    let negotiated_mss = socket.tcp_mss()?;
    assert!(
        (1000..=1200).contains(&negotiated_mss),
        "unexpected negotiated MSS {negotiated_mss}"
    );
    assert!(socket.tcp_congestion()?.starts_with(b"cubic"));
    let fast_open = |socket: &TcpStream| {
        nix::sys::socket::getsockopt(socket, nix::sys::socket::sockopt::TcpFastOpenConnect)
    };
    match fast_open(&client) {
        Ok(enabled) => assert!(enabled),
        Err(nix::errno::Errno::ENOPROTOOPT) => {}
        Err(err) => return Err(err.into()),
    }

    let disabled_tfo = DialOptions {
        connect_timeout: LIMIT,
        socket: SocketOptions {
            tcp_fast_open: -1,
            ..Default::default()
        },
        ..Default::default()
    };
    let client = disabled_tfo.dial_tcp(&dest).await?;
    if let Ok(enabled) = fast_open(&client) {
        assert!(!enabled);
    }
    let _ = listener.accept().await?;

    let udp_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let udp_dest: Destination = format!("udp:{}", udp_server.local_addr()?).parse()?;
    let udp_client = DialOptions {
        connect_timeout: LIMIT,
        socket: SocketOptions {
            mark: if can_mark { 7 } else { 0 },
            interface: Some("lo".into()),
            tproxy: xrustcore_net::TproxyMode::Tproxy,
            ..Default::default()
        },
        ..Default::default()
    }
    .dial_udp(&udp_dest)
    .await?;
    let socket = SockRef::from(&udp_client);
    assert_eq!(socket.device()?, Some(b"lo".to_vec()));
    if can_mark {
        assert_eq!(socket.mark()?, 7);
        assert!(socket.ip_transparent_v4()?);
    }
    udp_client.send(b"udp").await?;
    let mut buffer = [0u8; 8];
    let (size, _) = timeout(LIMIT, udp_server.recv_from(&mut buffer)).await??;
    assert_eq!(&buffer[..size], b"udp");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_listener_reports_original_destination() -> TestResult {
    use xrustcore_net::{
        ListenOptions, SocketOptions, bind_transparent_udp, recv_udp_with_original,
    };

    let options = ListenOptions {
        socket: SocketOptions {
            receive_original_destination: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let server = options.listen_udp(&"udp:127.0.0.1:0".parse()?).await?;
    let local = server.local_addr()?;
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    client.send_to(b"orig", local).await?;
    let mut buffer = [0u8; 32];
    let (size, peer, original) =
        timeout(LIMIT, recv_udp_with_original(&server, &mut buffer)).await??;
    assert_eq!(&buffer[..size], b"orig");
    assert_eq!(peer, client.local_addr()?);
    let original = original.expect("IP_RECVORIGDSTADDR control message");
    assert_eq!(original.network, Network::Udp);
    assert_eq!(original.address, Address::from(local.ip()));
    assert_eq!(original.port.get(), local.port());

    match bind_transparent_udp("127.0.0.1:0".parse()?, 0).await {
        Ok(socket) => assert_ne!(socket.local_addr()?.port(), 0),
        Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied
                || error.raw_os_error() == Some(1) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_original_destination_with_dual_stack_packet_info() -> TestResult {
    use nix::libc::{IP_PKTINFO, IPPROTO_IP, IPPROTO_IPV6, IPV6_RECVPKTINFO};
    use xrustcore_net::{CustomSockopt, SocketOptions, recv_udp_with_original};

    if tokio::net::UdpSocket::bind("[::1]:0").await.is_err() {
        return Ok(());
    }
    let server = ListenOptions {
        ipv6_only: false,
        socket: SocketOptions {
            receive_original_destination: true,
            custom_sockopt: [(IPPROTO_IP, IP_PKTINFO), (IPPROTO_IPV6, IPV6_RECVPKTINFO)]
                .into_iter()
                .map(|(level, opt)| CustomSockopt {
                    level: level.to_string(),
                    opt: opt.to_string(),
                    kind: "int".into(),
                    value: "1".into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        },
        ..Default::default()
    }
    .listen_udp(&"udp:[::]:0".parse()?)
    .await?;
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let client = tokio::net::UdpSocket::bind(bind).await?;
        let mut target = client.local_addr()?;
        target.set_port(server.local_addr()?.port());
        client.send_to(b"packet", target).await?;
        let mut buf = [0; 32];
        let (n, peer, dst) = timeout(LIMIT, recv_udp_with_original(&server, &mut buf)).await??;
        assert_eq!(&buf[..n], b"packet");
        assert_eq!(peer.ip().to_canonical(), client.local_addr()?.ip());
        assert_eq!(dst.unwrap().socket_addr(), Some(target));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tcp_mptcp_works_when_kernel_supports_it() -> TestResult {
    use xrustcore_net::{DialOptions, ListenOptions, SocketOptions};

    let options = ListenOptions {
        socket: SocketOptions {
            tcp_mptcp: true,
            ..Default::default()
        },
        ..Default::default()
    };
    use socket2::{Domain, Protocol, SockRef, Socket, Type};
    let expected = if Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::MPTCP)).is_ok() {
        Protocol::MPTCP
    } else {
        Protocol::TCP
    };
    let listener = options.listen_tcp(&"127.0.0.1:0".parse()?).await?;
    assert_eq!(SockRef::from(&listener).protocol()?, Some(expected));
    let dest: Destination = listener.local_addr()?.to_string().parse()?;
    let dial_options = DialOptions {
        connect_timeout: LIMIT,
        socket: SocketOptions {
            tcp_mptcp: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let client = dial_options.dial_tcp(&dest).await?;
    assert_eq!(SockRef::from(&client).protocol()?, Some(expected));
    let _ = listener.accept().await?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn listener_and_dial_apply_mark_and_transparent_when_permitted() -> TestResult {
    use socket2::SockRef;
    use xrustcore_net::{ListenOptions, SocketOptions, TproxyMode};

    let can_mark = {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_mark(1).is_ok()
    };
    if !can_mark {
        eprintln!("skipping mark/tproxy test without CAP_NET_ADMIN");
        return Ok(());
    }
    let listener = ListenOptions {
        socket: SocketOptions {
            mark: 7,
            tproxy: TproxyMode::Tproxy,
            ..Default::default()
        },
        ..Default::default()
    }
    .listen_tcp(&"127.0.0.1:0".parse()?)
    .await?;
    let socket = SockRef::from(&listener);
    assert_eq!(socket.mark()?, 7);
    assert!(socket.ip_transparent_v4()?);

    let dest: Destination = listener.local_addr()?.to_string().parse()?;
    let client = DialOptions {
        connect_timeout: LIMIT,
        socket: SocketOptions {
            mark: 9,
            tproxy: TproxyMode::Tproxy,
            ..Default::default()
        },
        ..Default::default()
    }
    .dial_tcp(&dest)
    .await?;
    let socket = SockRef::from(&client);
    assert_eq!(socket.mark()?, 9);
    assert!(socket.ip_transparent_v4()?);
    let _ = listener.accept().await?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn transparent_udp_can_bind_nonlocal_and_spoof_source() -> TestResult {
    use xrustcore_net::bind_transparent_udp;

    let fake = match bind_transparent_udp("192.0.2.1:0".parse()?, 0).await {
        Ok(socket) => socket,
        Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied
                || error.raw_os_error() == Some(1) =>
        {
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let source = fake.local_addr()?;
    assert_eq!(source.ip(), "192.0.2.1".parse::<std::net::IpAddr>()?);
    fake.send_to(b"spoof", client.local_addr()?).await?;
    let mut buffer = [0u8; 16];
    let (size, peer) = timeout(LIMIT, client.recv_from(&mut buffer)).await??;
    assert_eq!(&buffer[..size], b"spoof");
    assert_eq!(peer, source);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_original_destination_ipv6_when_available() -> TestResult {
    use xrustcore_net::{ListenOptions, SocketOptions, recv_udp_with_original};

    if tokio::net::UdpSocket::bind("[::1]:0").await.is_err() {
        eprintln!("skipping IPv6 UDP original destination test");
        return Ok(());
    }
    let server = ListenOptions {
        socket: SocketOptions {
            receive_original_destination: true,
            ..Default::default()
        },
        ..Default::default()
    }
    .listen_udp(&"udp:[::1]:0".parse()?)
    .await?;
    let local = server.local_addr()?;
    let client = tokio::net::UdpSocket::bind("[::1]:0").await?;
    client.send_to(b"v6", local).await?;
    let mut buffer = [0u8; 8];
    let (size, peer, original) =
        timeout(LIMIT, recv_udp_with_original(&server, &mut buffer)).await??;
    assert_eq!(&buffer[..size], b"v6");
    assert_eq!(peer, client.local_addr()?);
    let original = original.expect("IPV6_RECVORIGDSTADDR control message");
    assert_eq!(original.address, Address::from(local.ip()));
    assert_eq!(original.port.get(), local.port());
    Ok(())
}
