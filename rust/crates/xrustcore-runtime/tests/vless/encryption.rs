use std::sync::Arc;

use tokio::net::UdpSocket;
use xrustcore_net::{Network, Port};
use xrustcore_proto::xray::app::proxyman::SenderConfig;
use xrustcore_proxy::{
    DirectConnector,
    socks::{SocksCommand, SocksRequest, encode_request},
    vless::{
        VlessServerConfig, VlessUser, connect_vless_mux, connect_vless_udp,
        encryption::{Client, EncryptionConfig, EncryptionError, Server},
        handle_vless,
    },
};

use super::{
    AsyncReadExt, AsyncWriteExt, ConfigValue, Destination, ID, LIMIT, NAME, OTHER_ID, Runtime,
    Socks5ReplyCode, TcpListener, TcpStream, TypedMessage, Value, VlessClientConfig,
    build_config_with_env, connect_vless, echo, expect_tunnel_closed, grpc_json, identity, inbound,
    json, listener, outbound, round_trip, runtime, socks_dial, socks_handshake, timeout, tls_dial,
    tls_server, transport_dial, upgrade_json, upgrade_round_trip, vless_dial,
};

// Public test vectors only: `xray x25519 -i` with bytes [7; 32] and [8; 32].
pub(super) const PRIVATE_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
pub(super) const PUBLIC_KEY: &str = "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20";
const WRONG_PUBLIC_KEY: &str = "MdSras7slhE3kXA3k25gcW-sVzr-lNnahKgCBEjfwRI";

pub(super) fn settings(mode: &str, time: &str, key: &str) -> String {
    format!("mlkem768x25519plus.{mode}.{time}.100-35-35.{key}")
}

pub(super) fn client(raw: &str) -> Client {
    Client::new(EncryptionConfig::parse_client(raw).unwrap().unwrap()).unwrap()
}

pub(super) fn encrypted_inbound(decryption: &str, stream: Value) -> Value {
    let mut incoming = inbound("encrypted", "vless");
    incoming["settings"]["decryption"] = json!(decryption);
    incoming["streamSettings"] = stream;
    incoming
}

#[tokio::test]
async fn encrypted_inbound_survives_bad_sessions_and_resumes_for_both_users() {
    timeout(LIMIT, async {
        let decryption = settings("random", "600s", PRIVATE_KEY);
        let runtime = runtime(json!({
            "inbounds": [encrypted_inbound(&decryption, json!({}))],
            "outbounds": [{"protocol": "freedom"}],
            "policy": {"levels": {"0": {"handshake": 1}}}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();

        let wrong_key = client(&settings("random", "1rtt", WRONG_PUBLIC_KEY));
        assert!(
            wrong_key
                .handshake(TcpStream::connect(proxy).await.unwrap())
                .await
                .is_err()
        );
        let client = client(&settings("random", "0rtt", PUBLIC_KEY));
        let stream = client
            .handshake(TcpStream::connect(proxy).await.unwrap())
            .await
            .unwrap();
        assert!(!stream.is_resumed());
        let unknown_user =
            VlessClientConfig::new("d1cec0b3-2b44-475f-ad71-6623b8f34876".parse().unwrap());
        assert!(
            connect_vless(stream, &unknown_user, target.clone())
                .await
                .is_err()
        );

        let mut stalled = TcpStream::connect(proxy).await.unwrap();
        stalled.write_u8(0).await.unwrap();
        let requests = async {
            for id in [ID, OTHER_ID] {
                let stream = client
                    .handshake(TcpStream::connect(proxy).await.unwrap())
                    .await
                    .unwrap();
                assert!(stream.is_resumed());
                round_trip(
                    vless_dial(stream, id, target.clone()).await,
                    b"encrypted echo",
                )
                .await;
            }
        };
        tokio::join!(echo(origin, 2), requests);
        assert_eq!(stalled.read(&mut [0]).await.unwrap(), 0);

        let mut pending = TcpStream::connect(proxy).await.unwrap();
        pending.write_u8(0).await.unwrap();
        runtime.shutdown().await.unwrap();
        match pending.read(&mut [0]).await {
            Ok(n) => assert_eq!(n, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
        assert!(runtime.local_addrs().is_empty());
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_inbound_accepts_udp_and_tcp_mux() {
    timeout(LIMIT, async {
        let decryption = settings("native", "0s", PRIVATE_KEY);
        let mut encrypted = encrypted_inbound(&decryption, json!({}));
        encrypted["sniffing"] = json!({"enabled":true,"routeOnly":true,"destOverride":["http"]});
        let runtime = runtime(json!({
            "inbounds": [encrypted],
            "outbounds": [{"tag":"direct","protocol": "freedom"},{"tag":"deny","protocol":"blackhole"}],
            "routing":{"rules":[
                {"domain":["full:mux.test"],"protocol":["http1"],"outboundTag":"direct"},
                {"network":"tcp","outboundTag":"deny"}
            ]}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let client = client(&settings("native", "1rtt", PUBLIC_KEY));
        let user = VlessClientConfig::new(ID.parse().unwrap());
        let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = udp_origin.local_addr().unwrap();
        let udp_target = Destination::new(
            Network::Udp,
            endpoint.ip().into(),
            Port::new(endpoint.port()),
        )
        .unwrap();
        let udp = async {
            let stream = client
                .handshake(TcpStream::connect(proxy).await.unwrap())
                .await
                .unwrap();
            let mut session = connect_vless_udp(stream, &user, udp_target).await.unwrap();
            session.send_packet(b"encrypted datagram").await.unwrap();
            let mut data = [0; 64];
            let (n, peer) = udp_origin.recv_from(&mut data).await.unwrap();
            udp_origin.send_to(&data[..n], peer).await.unwrap();
            assert_eq!(session.recv_packet().await.unwrap(), b"encrypted datagram");
            session.shutdown().await.unwrap();
        };
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mux = async {
            let stream = client
                .handshake(TcpStream::connect(proxy).await.unwrap())
                .await
                .unwrap();
            let carrier = connect_vless_mux(stream, &user).await.unwrap();
            let first = carrier.open_stream(target.clone()).await.unwrap();
            let second = carrier.open_stream(target.clone()).await.unwrap();
            let mut denied = carrier.open_stream(target).await.unwrap();
            let mut payload = b"POST / HTTP/1.1\r\nHost: mux.test\r\n\r\n".to_vec();
            payload.resize(10_000, b'A');
            tokio::join!(
                round_trip(first, &payload),
                round_trip(second, b"GET / HTTP/1.1\r\nHost: mux.test\r\n\r\n"),
                async {
                    denied.write_all(b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n").await.unwrap();
                    assert!(denied.read_u8().await.is_err());
                },
            );
            carrier.shutdown().await;
        };
        tokio::join!(echo(origin, 2), udp, mux);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_vless_over_raw_tls_ws_httpupgrade_and_grpc() {
    for (network, secure, mode) in [
        ("raw", false, "native"),
        ("raw", true, "xorpub"),
        ("ws", true, "random"),
        ("httpupgrade", true, "xorpub"),
        ("grpc", false, "random"),
        ("grpc", true, "native"),
    ] {
        timeout(
            LIMIT,
            encrypted_transport_round_trip(network, secure, mode, false),
        )
        .await
        .unwrap_or_else(|_| panic!("encrypted {network}, TLS={secure}, mode={mode} timed out"));
    }
}

#[tokio::test]
async fn encrypted_mux_outbound_over_tls_ws_httpupgrade_and_grpc() {
    for (network, mode) in [
        ("ws", "random"),
        ("httpupgrade", "xorpub"),
        ("grpc", "native"),
    ] {
        timeout(
            LIMIT,
            encrypted_transport_round_trip(network, true, mode, true),
        )
        .await
        .unwrap_or_else(|_| panic!("encrypted mux over {network}/TLS, mode={mode} timed out"));
    }
}

#[tokio::test]
async fn encrypted_tcp_mux_and_xudp_over_xhttp_tls() {
    timeout(
        LIMIT,
        encrypted_transport_round_trip("xhttp", true, "native", true),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_tcp_mux_and_xudp_over_mkcp_tls() {
    timeout(
        LIMIT,
        encrypted_transport_round_trip("mkcp", true, "native", true),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_tcp_mux_and_xudp_over_hysteria() {
    timeout(
        LIMIT,
        encrypted_transport_round_trip("hysteria", true, "native", true),
    )
    .await
    .unwrap();
}

async fn encrypted_transport_round_trip(network: &str, secure: bool, mode: &str, mux: bool) {
    let key = identity();
    let mut server_stream = match network {
        "raw" => json!({"network": "raw"}),
        "grpc" => grpc_json("encrypted/tunnel", true),
        "hysteria" => super::hysteria::stream_json(),
        "mkcp" => super::mkcp::stream_json("kcp", "srtp", "encrypted test"),
        "xhttp" => super::xhttp::stream_json("stream-up"),
        _ => upgrade_json(network, "/encrypted", NAME),
    };
    let mut client_stream = server_stream.clone();
    if matches!(network, "ws" | "httpupgrade") {
        client_stream = upgrade_json(network, "/encrypted?ed=128", NAME);
    }
    let mut socks = inbound("socks", "socks");
    if secure {
        let mut security = tls_server(&key);
        socks["streamSettings"] = security.clone();
        if network == "grpc" {
            security["tlsSettings"]["alpn"] = json!(["h2"]);
        }
        if network == "hysteria" {
            security["tlsSettings"]["minVersion"] = json!("1.3");
            security["tlsSettings"]["maxVersion"] = json!("1.3");
        }
        server_stream
            .as_object_mut()
            .unwrap()
            .extend(security.as_object().unwrap().clone());
        client_stream["security"] = json!("tls");
        client_stream["tlsSettings"] = json!({
            "serverName": NAME, "disableSystemRoot": true,
            "alpn": [if network == "hysteria" { "h3" } else { "h2" }],
            "certificates": [{"usage": "verify",
                "certificate": key.cert.pem().lines().collect::<Vec<_>>()}]
        });
    }
    let decryption = settings(mode, "600s", PRIVATE_KEY);
    let remote = runtime(json!({
        "inbounds": [encrypted_inbound(&decryption, server_stream)],
        "outbounds": [{"protocol": "freedom"}]
    }));
    remote.start().await.unwrap();
    let proxy = remote.local_addrs()[0].addr;
    let encryption = settings(mode, "0rtt", PUBLIC_KEY);
    let mut tunnel = outbound(proxy);
    tunnel["settings"]["encryption"] = json!(encryption);
    let mut inbounds = vec![socks];
    let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    if mux {
        tunnel["settings"]["multiplex"] = json!({"maxInnerConns": 2});
        inbounds.push(json!({
            "tag":"udp","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
            "settings":{"network":"udp","address":"127.0.0.1","port":udp_origin.local_addr().unwrap().port()}
        }));
    }
    tunnel["streamSettings"] = client_stream;
    let config = ConfigValue::Json(json!({"inbounds": inbounds, "outbounds": [tunnel]}));
    let built = build_config_with_env(&config).unwrap();
    let sender = built.config.outbound[0]
        .sender_settings
        .as_ref()
        .unwrap()
        .unpack::<SenderConfig>()
        .unwrap();
    let transport = sender.stream_settings.unwrap();
    let local = Runtime::from_config_value(&config).unwrap();
    local.start().await.unwrap();
    let socks = local.local_addrs()[0].addr;
    let origin = listener().await;
    let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();

    let direct = async {
        let client = client(&encryption);
        for resumed in [false, true] {
            let stream = transport_dial(proxy, transport.clone()).await.unwrap();
            let stream = client.handshake(stream).await.unwrap();
            assert_eq!(stream.is_resumed(), resumed);
            let stream = vless_dial(stream, OTHER_ID, target.clone()).await;
            if network == "ws" {
                upgrade_round_trip(stream, network).await;
            } else {
                round_trip(stream, &vec![0x5a; 20_000]).await;
            }
        }
    };
    let via_socks = async {
        for _ in 0..2 {
            if secure {
                let mut stream = tls_dial(socks, &key).await.unwrap();
                assert_eq!(
                    socks_handshake(&mut stream, target.clone()).await,
                    Socks5ReplyCode::Success
                );
                if network == "ws" && !mux {
                    upgrade_round_trip(stream, network).await;
                } else {
                    round_trip(stream, b"encrypted outbound over TLS").await;
                }
            } else {
                let (stream, status) = socks_dial(socks, target.clone()).await;
                assert_eq!(status, Socks5ReplyCode::Success);
                round_trip(stream, b"encrypted outbound").await;
            }
        }
    };
    let via_udp = async {
        if mux {
            let door = local.local_addrs()[1].addr;
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for payload in [b"encrypted XUDP", b"second payload"] {
                client.send_to(payload, door).await.unwrap();
                let mut buf = [0; 32];
                let (size, source) = udp_origin.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..size], payload);
                udp_origin.send_to(&buf[..size], source).await.unwrap();
                let (size, source) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, door);
                assert_eq!(&buf[..size], payload);
            }
        }
    };
    tokio::join!(echo(origin, 4), direct, via_socks, via_udp);
    local.shutdown().await.unwrap();
    remote.shutdown().await.unwrap();
    TcpListener::bind(socks).await.unwrap();
    if matches!(network, "mkcp" | "hysteria") {
        UdpSocket::bind(proxy).await.unwrap();
    } else {
        TcpListener::bind(proxy).await.unwrap();
    }
}

#[tokio::test]
async fn encrypted_outbound_reuses_ticket_and_redials_on_ticket_rejection() {
    timeout(LIMIT, async {
        let peer = listener().await;
        let mut tunnel = outbound(peer.local_addr().unwrap());
        tunnel["settings"]["encryption"] = json!(settings("native", "0rtt", PUBLIC_KEY));
        let runtime = runtime(json!({
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [tunnel],
            "policy": {"levels": {"1": {"handshake": 2}}}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let requests = async {
            for _ in 0..4 {
                let (stream, status) = socks_dial(proxy, target.clone()).await;
                assert_eq!(status, Socks5ReplyCode::Success);
                round_trip(stream, b"echo after handshake").await;
            }
        };
        let decryption = settings("native", "600s", PRIVATE_KEY);
        let peer = async {
            let config = VlessServerConfig::new([VlessUser::new(ID.parse().unwrap())]);
            // Replace the server's ticket store between the second and third SOCKS request.
            for restart in [false, true] {
                let server = Server::new(
                    EncryptionConfig::parse_server(&decryption)
                        .unwrap()
                        .unwrap(),
                )
                .unwrap();
                if restart {
                    let (stream, _) = peer.accept().await.unwrap();
                    assert!(matches!(
                        server.handshake(stream).await,
                        Err(EncryptionError::ExpiredTicket)
                    ));
                }
                for resumed in [false, true] {
                    let (stream, _) = peer.accept().await.unwrap();
                    let stream = server.handshake(stream).await.unwrap();
                    assert_eq!(stream.is_resumed(), resumed);
                    handle_vless(stream, Arc::new(DirectConnector::default()), &config)
                        .await
                        .unwrap();
                }
            }
        };
        tokio::join!(echo(origin, 4), requests, peer);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_outbound_timeout_and_shutdown_close_pending_dials() {
    encrypted_timeout_and_shutdown(false).await;
}

#[tokio::test]
async fn encrypted_mux_outbound_timeout_and_shutdown_close_pending_dials() {
    encrypted_timeout_and_shutdown(true).await;
}

async fn encrypted_timeout_and_shutdown(mux: bool) {
    timeout(LIMIT, async {
        let peer = listener().await;
        let mut tunnel = outbound(peer.local_addr().unwrap());
        tunnel["settings"]["encryption"] = json!(settings("native", "1rtt", PUBLIC_KEY));
        if mux {
            tunnel["settings"]["multiplex"]["maxInnerConns"] = json!(2);
        }
        let runtime = runtime(json!({
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [tunnel],
            "policy": {"levels": {"1": {"handshake": 1}}}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let target: Destination = "127.0.0.1:9000".parse().unwrap();
        let stalled = async {
            let (mut stream, _) = peer.accept().await.unwrap();
            stream.read_u8().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
        };
        let ((stream, reply), ()) = tokio::join!(socks_dial(proxy, target.clone()), stalled);
        if mux {
            assert_ne!(reply, Socks5ReplyCode::Success);
        } else {
            assert_eq!(reply, Socks5ReplyCode::Success);
            expect_tunnel_closed(stream).await;
        }

        let cancelled = async {
            if !mux {
                let (stream, reply) = socks_dial(proxy, target).await;
                assert_eq!(reply, Socks5ReplyCode::Success);
                expect_tunnel_closed(stream).await;
                return;
            }
            let mut client = TcpStream::connect(proxy).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            assert_eq!(client.read_u16().await.unwrap(), 0x0500);
            let mut request = Vec::new();
            encode_request(
                &SocksRequest {
                    command: SocksCommand::Connect,
                    destination: target,
                },
                &mut request,
            )
            .unwrap();
            client.write_all(&request).await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        };
        let shutdown = async {
            let (mut stream, _) = peer.accept().await.unwrap();
            stream.read_u8().await.unwrap();
            runtime.shutdown().await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
        };
        tokio::join!(cancelled, shutdown);
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn encryption_config_rejects_bad_keys_padding_mux_with_vision_and_fallbacks() {
    let decryption = settings("native", "0s", PRIVATE_KEY);
    let mut tunnel = outbound("127.0.0.1:9000".parse().unwrap());
    tunnel["settings"]["encryption"] = json!(settings("native", "1rtt", PUBLIC_KEY));
    tunnel["settings"]["multiplex"]["maxInnerConns"] = json!(2);
    let config = json!({
        "inbounds": [encrypted_inbound(&decryption, json!({}))],
        "outbounds": [tunnel]
    });
    for (pointer, value, expected) in [
        (
            "/inbounds/0/settings/decryption",
            json!("mlkem768x25519plus.native.0s.short"),
            "missing \"decryption\" key",
        ),
        (
            "/inbounds/0/settings/decryption",
            json!(format!(
                "mlkem768x25519plus.native.0s.99-35-35.{PRIVATE_KEY}"
            )),
            "first padding length",
        ),
        (
            "/outbounds/0/settings/encryption",
            json!(format!(
                "mlkem768x25519plus.native.1rtt.100-34-34.{PUBLIC_KEY}"
            )),
            "first padding length",
        ),
        (
            "/outbounds/0/settings/encryption",
            json!(settings(
                "native",
                "1rtt",
                &format!("{}__8", "____".repeat(394))
            )),
            "invalid ML-KEM-768 encapsulation key",
        ),
        (
            "/outbounds/0/settings/flow",
            json!("xtls-rprx-vision"),
            "VLESS Vision does not support multiplex",
        ),
        (
            "/inbounds/0/settings/fallbacks",
            json!([{"dest": 8080}]),
            "can not be used together",
        ),
    ] {
        let mut config = config.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        config.pointer_mut(parent).unwrap()[key] = value;
        let error = Runtime::from_config_value(&ConfigValue::Json(config))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{pointer}: {error}");
    }

    // Loaded protobuf bypasses the text parser; bad split fields still fail.
    let mut built = build_config_with_env(&ConfigValue::Json(config))
        .unwrap()
        .config;
    let inbound = built.inbound[0].proxy_settings.as_mut().unwrap();
    let mut settings = inbound
        .unpack::<xrustcore_proto::xray::proxy::vless::inbound::Config>()
        .unwrap();
    settings.xor_mode = 3;
    *inbound = TypedMessage::pack(&settings);
    let error = Runtime::from_proto(&built).err().unwrap().to_string();
    assert!(error.contains("invalid xorMode"), "{error}");
}
