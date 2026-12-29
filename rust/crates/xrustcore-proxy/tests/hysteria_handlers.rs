use std::{io::ErrorKind, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xrustcore_net::Destination;
use xrustcore_proto::{
    TypedMessage,
    xray::{
        common::{
            net::{IpOrDomain, ip_or_domain::Address},
            protocol::{ServerEndpoint, User},
        },
        proxy::hysteria::{self as proto, account::Account},
    },
};
use xrustcore_proxy::{
    BoxStream, Connector, DirectConnector, HysteriaClientConfig, HysteriaConfigError,
    HysteriaServerConfig, HysteriaUser, ProxyError, connect_hysteria,
    connect_hysteria_with_early_data, handle_hysteria,
    hysteria::{
        HysteriaError,
        protocol::{encode_tcp_request, read_tcp_request, read_tcp_response},
    },
};

const WAIT: Duration = Duration::from_secs(5);
const SHORT: Duration = Duration::from_millis(60);

fn endpoint(address: Address, port: u32) -> proto::ClientConfig {
    proto::ClientConfig {
        server: Some(ServerEndpoint {
            address: Some(IpOrDomain {
                address: Some(address),
            }),
            port,
            user: None,
        }),
    }
}

#[test]
fn client_proto_has_no_proxy_password_or_required_user() {
    for (addr, target) in [
        (Address::Domain("ExAmple.net".into()), "ExAmple.net:443"),
        (Address::Ip(vec![127, 0, 0, 1]), "127.0.0.1:443"),
        (
            Address::Ip(std::net::Ipv6Addr::LOCALHOST.octets().to_vec()),
            "[::1]:443",
        ),
    ] {
        let client = HysteriaClientConfig::try_from(endpoint(addr, 443)).unwrap();
        assert_eq!(client.server, Some(target.parse().unwrap()));
    }
    assert!(matches!(
        HysteriaClientConfig::try_from(proto::ClientConfig::default()),
        Err(HysteriaConfigError::MissingServer)
    ));
    assert!(matches!(
        HysteriaClientConfig::try_from(proto::ClientConfig {
            server: Some(Default::default())
        }),
        Err(HysteriaConfigError::MissingAddress)
    ));
    for port in [0, 65536, u32::MAX] {
        assert!(matches!(
            HysteriaClientConfig::try_from(endpoint(Address::Domain("a".into()), port)),
            Err(HysteriaConfigError::InvalidPort(_))
        ));
    }
    assert!(matches!(
        HysteriaClientConfig::try_from(endpoint(Address::Ip(vec![1; 6]), 443)),
        Err(HysteriaConfigError::InvalidIpLength(6))
    ));
    assert!(matches!(
        HysteriaClientConfig::try_from(endpoint(Address::Domain("a:b".into()), 443)),
        Err(HysteriaConfigError::Address(_))
    ));
}

#[test]
fn account_proto_lookup_uuid_route_and_redacted_debug() {
    let user = |auth: &str, level| User {
        level,
        email: format!("client{level}@test"),
        account: Some(TypedMessage::pack(&Account { auth: auth.into() })),
    };
    let config = HysteriaServerConfig::try_from(proto::ServerConfig {
        users: vec![
            user("exact-token", 1),
            user("exact-token", 2),
            user("01234567-89ab-cdef-0123-456789abcdef", 3),
        ],
    })
    .unwrap();
    assert_eq!(config.validate("exact-token").unwrap().0.level, 2);
    assert!(config.validate("EXACT-TOKEN").is_none());
    assert!(
        config
            .validate("01234567-89ab-cdef-1123-456789abcdef")
            .is_none()
    );
    let (found, route) = config.validate("0123456789ab12AB0123456789abcdef").unwrap();
    assert_eq!(route, 0x12ab);
    assert_eq!(found.email.as_deref(), Some("client3@test"));
    let debug = format!("{config:?}");
    assert!(!debug.contains("exact-token") && !debug.contains("01234567"));
    assert!(
        HysteriaServerConfig::try_from(proto::ServerConfig::default())
            .unwrap()
            .users
            .is_empty()
    );
}

#[test]
fn reject_missing_mistyped_corrupt_and_invalid_accounts() {
    let user = |account| proto::ServerConfig {
        users: vec![User {
            account,
            ..Default::default()
        }],
    };
    assert!(matches!(
        HysteriaServerConfig::try_from(user(None)),
        Err(HysteriaConfigError::MissingAccount)
    ));
    let wrong = TypedMessage::pack(&proto::ClientConfig::default());
    let mut broken = TypedMessage::pack(&Account::default());
    broken.value = vec![0xff];
    for account in [wrong, broken] {
        assert!(matches!(
            HysteriaServerConfig::try_from(user(Some(account))),
            Err(HysteriaConfigError::Account(_))
        ));
    }
    for invalid in ["", " blank", "blank ", "a\nb", "a\0b", &"x".repeat(8193)] {
        assert!(matches!(
            HysteriaUser::new(invalid),
            Err(HysteriaConfigError::InvalidAuth)
        ));
    }
}

struct Reject(Destination);

#[async_trait]
impl Connector for Reject {
    async fn connect(&self, dest: Destination) -> Result<BoxStream, ProxyError> {
        assert_eq!(dest, self.0);
        Err(ProxyError::Authentication)
    }
}

#[tokio::test]
async fn invalid_targets_and_malformed_requests_are_rejected_before_dial() {
    timeout(WAIT, async {
        let mut requests = vec![
            vec![0],
            vec![0xff; 8],
            vec![1, 0xff, 0],
            vec![1, b'a', 0x50, 1],
        ];
        for invalid in [
            "bad",
            "host:",
            ":443",
            "::1:443",
            "[::1:80",
            "[host]:80",
            "host:0",
            "h:+1",
            "h:65536",
            " h:9",
            "tcp:host:80",
            "unix:/path:1",
            "//host:1",
        ] {
            requests.push(encode_tcp_request(invalid, b"").unwrap());
        }
        let config = HysteriaServerConfig::default();
        for wire in requests {
            let (mut client, server) = duplex(2048);
            client.write_all(&wire).await.unwrap();
            let connector = Arc::new(Reject("unexpected.test:1".parse().unwrap()));
            let error = handle_hysteria(server, connector, &config)
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                ProxyError::Io(_) | ProxyError::InvalidMessage(_)
            ));
            let response = read_tcp_response(&mut client).await.unwrap();
            assert_eq!(response.status, 1);
            assert!(!response.message.is_empty());
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dial_error_has_one_response_in_both_ack_modes() {
    timeout(WAIT, async {
        for name in [
            "example.com:443",
            "127.0.0.1:1",
            "[2001:db8::1]:65535",
            "tcp:tcp:80",
        ] {
            for confirm_after_dial in [false, true] {
                let config = HysteriaServerConfig {
                    confirm_after_dial,
                    ..Default::default()
                };
                let target: Destination = name.parse().unwrap();
                let (client, server) = duplex(7);
                let connector = Arc::new(Reject(target.clone()));
                let client_config = HysteriaClientConfig::default();
                let (result, server_result) = tokio::join!(
                    connect_hysteria(client, &client_config, target),
                    handle_hysteria(server, connector, &config)
                );
                assert!(matches!(server_result, Err(ProxyError::Authentication)));
                if confirm_after_dial {
                    let ProxyError::Io(error) = result.unwrap_err() else {
                        panic!("expected rejection")
                    };
                    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
                    assert!(error.to_string().contains("dial failed"));
                } else {
                    assert_eq!(result.unwrap().read(&mut [0]).await.unwrap(), 0);
                }
            }
        }
    })
    .await
    .unwrap();
}

struct Inspect;

#[async_trait]
impl Connector for Inspect {
    fn inspects_payload(&self) -> bool {
        true
    }

    async fn connect(&self, _: Destination) -> Result<BoxStream, ProxyError> {
        panic!("must use connect_with_payload")
    }

    async fn connect_with_payload(
        &self,
        dest: Destination,
        uplink: &mut (dyn AsyncRead + Unpin + Send),
        prefix: &mut Vec<u8>,
    ) -> Result<BoxStream, ProxyError> {
        let mut peek = [0; 3];
        uplink.read_exact(&mut peek).await?;
        prefix.extend_from_slice(&peek);
        DirectConnector::default().connect(dest).await
    }
}

#[tokio::test]
async fn one_byte_duplex_inspection_replays_prefix_and_half_closes() {
    timeout(WAIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap().to_string().parse().unwrap();
        let (client, server) = duplex(1);
        let config = HysteriaServerConfig {
            confirm_after_dial: true,
            ..Default::default()
        };
        let client = async {
            let mut stream = connect_hysteria(client, &HysteriaClientConfig::default(), target)
                .await
                .unwrap();
            stream.write_all(b"prefix-data").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut data = vec![];
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"after-fin");
        };
        let target = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut data = vec![];
            peer.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"prefix-data");
            peer.write_all(b"after-fin").await.unwrap();
            peer.shutdown().await.unwrap();
        };
        let (result, (), ()) = tokio::join!(
            handle_hysteria(server, Arc::new(Inspect), &config),
            client,
            target
        );
        result.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn coalesced_request_and_payload_survive_exact_header_reads() {
    timeout(WAIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut wire =
            encode_tcp_request(&listener.local_addr().unwrap().to_string(), b"pad").unwrap();
        wire.extend_from_slice(b"payload");
        let (mut client, server) = duplex(2048);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let config = HysteriaServerConfig::default();
        let target = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut data = vec![];
            peer.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"payload");
        };
        let (result, ()) = tokio::join!(
            handle_hysteria(server, Arc::new(DirectConnector::default()), &config),
            target
        );
        result.unwrap();
        assert!(read_tcp_response(&mut client).await.unwrap().is_ok());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn simultaneous_early_data_and_response_banner_make_progress() {
    timeout(WAIT, async {
        let (client, mut server) = duplex(5);
        let client = async {
            let mut stream = connect_hysteria_with_early_data(
                client,
                &HysteriaClientConfig::default(),
                "[::1]:80".parse().unwrap(),
                &[0x55; 512],
            )
            .await
            .unwrap();
            let mut banner = Vec::new();
            stream.read_to_end(&mut banner).await.unwrap();
            assert_eq!(banner, b"banner");
        };
        let peer = async {
            assert_eq!(read_tcp_request(&mut server).await.unwrap(), "[::1]:80");
            server.write_all(b"\x00\x00\x04xxxx").await.unwrap();
            let mut data = [0; 512];
            server.read_exact(&mut data).await.unwrap();
            assert_eq!(data, [0x55; 512]);
            server.write_all(b"banner").await.unwrap();
            server.shutdown().await.unwrap();
        };
        tokio::join!(client, peer);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_preserves_status_and_message_and_detects_truncated_headers() {
    timeout(WAIT, async {
        for reply in [&b"\x99\x04nope\x00"[..], b"", b"\x00\x40", b"\x00\x00\x02x"] {
            let (client, mut server) = duplex(2048);
            let config = HysteriaClientConfig::default();
            let peer = async {
                assert_eq!(read_tcp_request(&mut server).await.unwrap(), "test:443");
                server.write_all(reply).await.unwrap();
                server.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(
                connect_hysteria(client, &config, "test:443".parse().unwrap()),
                peer
            );
            let ProxyError::Io(error) = result.unwrap_err() else {
                panic!("expected I/O error")
            };
            if reply.starts_with(&[0x99]) {
                let detail = error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<HysteriaError>()
                    .unwrap();
                assert_eq!(
                    *detail,
                    HysteriaError::Rejected {
                        status: 0x99,
                        message: "nope".into()
                    }
                );
            } else {
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn client_invalid_destination_writes_nothing() {
    let mut invalid: Destination = "host:80".parse().unwrap();
    invalid.address = xrustcore_net::Address::Domain("::1".into());
    for target in [
        "udp:example.com:53".parse().unwrap(),
        "unix:/tmp/sock".parse().unwrap(),
        "host:0".parse().unwrap(),
        format!("{}:1", "x".repeat(2047)).parse().unwrap(),
        invalid,
    ] {
        let (client, mut server) = duplex(2048);
        assert!(
            connect_hysteria(client, &HysteriaClientConfig::default(), target)
                .await
                .is_err()
        );
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn handshake_timeouts_and_client_eof() {
    let config = HysteriaServerConfig {
        handshake_timeout: SHORT,
        ..Default::default()
    };
    let (mut client, server) = duplex(16);
    client.write_all(&[0xc0, 0]).await.unwrap();
    let connector = Arc::new(DirectConnector::default());
    assert!(matches!(
        handle_hysteria(server, connector.clone(), &config).await,
        Err(ProxyError::Timeout("Hysteria handshake"))
    ));
    let (mut client, server) = duplex(16);
    client.write_all(b"\x01a\x02x").await.unwrap();
    client.shutdown().await.unwrap();
    assert!(
        matches!(handle_hysteria(server, connector, &config).await, Err(ProxyError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof)
    );
    let (client, _server) = duplex(2048);
    let config = HysteriaClientConfig {
        handshake_timeout: SHORT,
        ..Default::default()
    };
    assert!(matches!(
        connect_hysteria(client, &config, "test:1".parse().unwrap()).await,
        Err(ProxyError::Timeout("Hysteria handshake"))
    ));
}

#[tokio::test]
async fn relay_timeout_and_abort_close_both_peers() {
    timeout(WAIT, async {
        for abort in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap().to_string().parse().unwrap();
            let (client, server) = duplex(2048);
            let task = tokio::spawn(async move {
                let config = HysteriaServerConfig {
                    relay_timeout: if abort { WAIT } else { SHORT },
                    ..Default::default()
                };
                handle_hysteria(server, Arc::new(DirectConnector::default()), &config).await
            });
            let mut client = connect_hysteria(client, &HysteriaClientConfig::default(), target)
                .await
                .unwrap();
            let (mut peer, _): (TcpStream, _) = listener.accept().await.unwrap();
            if abort {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                assert!(matches!(
                    task.await.unwrap(),
                    Err(ProxyError::Timeout("relay"))
                ));
            }
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}
