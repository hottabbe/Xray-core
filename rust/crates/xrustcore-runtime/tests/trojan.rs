use std::{io::ErrorKind, net::SocketAddr, sync::Arc, time::Duration};

use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    task::JoinSet,
    time::{sleep, timeout},
};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_net::{Destination, Network};
use xrustcore_proto::{
    TypedMessage,
    xray::{app::proxyman::SenderConfig, proxy::trojan},
};
use xrustcore_proxy::{
    socks::{
        Socks5ReplyCode, SocksCommand, SocksReply, SocksRequest, decode_reply, decode_udp_packet,
        encode_request, encode_udp_packet,
    },
    trojan::{
        RequestHeader, TrojanClientConfig, TrojanCommand, connect_trojan, connect_trojan_udp,
        connect_trojan_with_early_data, encode_request_header,
    },
    vless::{VlessClientConfig, connect_vless, fallback::ProxyProtocolVersion},
};
use xrustcore_runtime::Runtime;
use xrustcore_session::CancellationToken;
use xrustcore_transport::{BoxStream, DialContext, StreamAddr, TransportRegistry};

const PASSWORD: &str = "first-test-password";
const OTHER: &str = "second-test-password";
const NAME: &str = "trojan.runtime.test";
const ID: &str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
const LIMIT: Duration = Duration::from_secs(8);

fn inbound(tag: &str, protocol: &str) -> Value {
    json!({"tag": tag, "listen": "127.0.0.1", "port": 0, "protocol": protocol})
}

fn server(stream: Value) -> Value {
    let mut handler = inbound("trojan", "trojan");
    handler["settings"] = json!({"users": [{"password": PASSWORD, "email": "primary"}, {"password": OTHER, "level": 1}]});
    handler["streamSettings"] = stream;
    json!({"inbounds": [handler], "outbounds": [{"protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}]})
}

fn outbound(addr: SocketAddr, stream: Value) -> Value {
    json!({
        "tag": "tunnel", "protocol": "trojan", "streamSettings": stream,
        "settings": {"address": addr.ip().to_string(), "port": addr.port(),
                     "password": PASSWORD, "email": "remote", "level": 1}
    })
}

fn runtime(config: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(config)).unwrap()
}

fn identity() -> CertifiedKey<KeyPair> {
    generate_simple_self_signed(vec![NAME.into(), "other.runtime.test".into()]).unwrap()
}

fn server_tls(stream: &mut Value, identity: &CertifiedKey<KeyPair>) {
    stream["security"] = json!("tls");
    stream["tlsSettings"] = json!({
        "minVersion": "1.2", "maxVersion": "1.2", "rejectUnknownSni": true,
        "certificates": [{"certificate": identity.cert.pem().lines().collect::<Vec<_>>(),
            "key": identity.signing_key.serialize_pem().lines().collect::<Vec<_>>()}]
    });
}

fn client_tls(stream: &mut Value, identity: &CertifiedKey<KeyPair>) {
    stream["security"] = json!("tls");
    stream["tlsSettings"] = json!({
        "serverName": NAME, "disableSystemRoot": true, "minVersion": "1.2", "maxVersion": "1.2",
        "certificates": [{"usage": "verify",
            "certificate": identity.cert.pem().lines().collect::<Vec<_>>()}]
    });
}

async fn transport_dial(proxy: SocketAddr, stream: Value) -> BoxStream {
    let built = build_config_with_env(&ConfigValue::Json(
        json!({"outbounds": [outbound(proxy, stream)]}),
    ))
    .unwrap();
    let sender: SenderConfig = built.config.outbound[0]
        .sender_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    TransportRegistry::new()
        .dial(DialContext::new(
            proxy.to_string().parse().unwrap(),
            Arc::new(sender.stream_settings.unwrap().try_into().unwrap()),
            CancellationToken::new(),
        ))
        .await
        .unwrap()
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn echo(listener: TcpListener, count: usize, half_close: bool) {
    let mut tasks = JoinSet::new();
    for _ in 0..count {
        let (stream, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            let (mut reader, mut writer) = stream.into_split();
            tokio::io::copy(&mut reader, &mut writer).await.unwrap();
            if half_close {
                writer.write_all(b"!").await.unwrap();
            }
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
}

async fn expect_bytes(mut stream: impl AsyncRead + Unpin, expected: &[u8]) {
    let mut actual = vec![0; expected.len()];
    stream.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, expected);
}

async fn finish_echo(mut stream: impl AsyncRead + AsyncWrite + Unpin, half_close: bool) {
    if half_close {
        stream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"!");
    }
}

async fn expect_closed(mut stream: impl AsyncRead + Unpin) {
    match stream.read(&mut [0]).await {
        Ok(0) => {}
        Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
        result => panic!("expected peer closure, got {result:?}"),
    }
}

async fn socks(proxy: SocketAddr, target: Destination) -> (TcpStream, Socks5ReplyCode) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(stream.read_u16().await.unwrap(), 0x0500);
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::Connect,
            destination: target,
        },
        &mut request,
    )
    .unwrap();
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    (stream, decode_reply(&reply).unwrap().0.code)
}

async fn http(proxy: SocketAddr, target: SocketAddr) -> BufReader<TcpStream> {
    let mut stream = BufReader::new(TcpStream::connect(proxy).await.unwrap());
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("HTTP/1.1 200 "), "{line:?}");
    while line != "\r\n" {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
    }
    stream
}

async fn carrier_round_trip(stream: Value, secure: bool, half_close: bool) {
    timeout(LIMIT, async {
        let network = stream["network"].as_str().unwrap();
        let mut server_stream = stream.clone();
        let mut client_stream = stream.clone();
        if secure {
            let key = identity();
            server_tls(&mut server_stream, &key);
            client_tls(&mut client_stream, &key);
            if network == "hysteria" {
                for stream in [&mut server_stream, &mut client_stream] {
                    stream["tlsSettings"]["minVersion"] = json!("1.3");
                    stream["tlsSettings"]["maxVersion"] = json!("1.3");
                    stream["tlsSettings"]["alpn"] = json!(["h3"]);
                }
            }
        }
        let remote = runtime(server(server_stream));
        remote.start().await.unwrap();
        let bound = remote.local_addrs().remove(0);
        assert_eq!(bound.tag, "trojan");
        assert_eq!(
            bound.network,
            if matches!(network, "kcp" | "hysteria") {
                Network::Udp
            } else {
                Network::Tcp
            }
        );
        let proxy = bound.addr;
        let mut tunnel = outbound(proxy, client_stream.clone());
        if secure {
            // Make the logical upstream address control TLS SNI after DNS override.
            tunnel["settings"]["address"] = json!(NAME);
            tunnel["streamSettings"]["sockopt"] = json!({"domainStrategy": "ForceIP"});
            tunnel["streamSettings"]["tlsSettings"]
                .as_object_mut()
                .unwrap()
                .remove("serverName");
        }
        let local = runtime(json!({
            "inbounds": [inbound("socks", "socks"), inbound("http", "http"),
                         inbound("blocked", "socks")],
            "outbounds": [{"protocol":"blackhole"}, tunnel],
            "routing": {"rules":[{"inboundTag":["socks","http"],"outboundTag":"tunnel"}]},
            "dns": {"hosts": {(NAME): "127.0.0.1"}}
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let target: Destination = origin_addr.to_string().parse().unwrap();
        let (_, blocked) = socks(addrs[2].addr, target.clone()).await;
        assert_ne!(blocked, Socks5ReplyCode::Success);

        let direct = async {
            for password in [PASSWORD, OTHER] {
                let stream = transport_dial(proxy, client_stream.clone()).await;
                let mut stream = connect_trojan_with_early_data(
                    stream,
                    &TrojanClientConfig::from_password(password),
                    target.clone(),
                    b"early",
                )
                .await
                .unwrap();
                expect_bytes(&mut stream, b"early").await;
                finish_echo(stream, half_close).await;
            }
        };
        let via_socks = async {
            let (mut stream, reply) = socks(addrs[0].addr, target.clone()).await;
            assert_eq!(reply, Socks5ReplyCode::Success);
            stream.write_all(b"socks").await.unwrap();
            expect_bytes(&mut stream, b"socks").await;
            finish_echo(stream, half_close).await;
        };
        let via_http = async {
            let mut stream = http(addrs[1].addr, origin_addr).await;
            stream.write_all(b"http").await.unwrap();
            expect_bytes(&mut stream, b"http").await;
            finish_echo(stream, half_close).await;
        };
        tokio::join!(echo(origin, 4, half_close), direct, via_socks, via_http);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        assert!(remote.local_addrs().is_empty());
        if bound.network == Network::Udp {
            UdpSocket::bind(proxy).await.unwrap();
        } else {
            TcpListener::bind(proxy).await.unwrap();
        }
    })
    .await
    .expect("Trojan carrier round trip timed out");
}

#[tokio::test]
async fn raw_and_tls() {
    for secure in [false, true] {
        carrier_round_trip(json!({"network":"raw"}), secure, true).await;
    }
}

#[tokio::test]
async fn websocket_tls() {
    carrier_round_trip(
        json!({"network":"ws","wsSettings":{"path":"/trojan?ed=128","host":NAME}}),
        true,
        false, // WebSocket close ends both directions.
    )
    .await;
}

#[tokio::test]
async fn httpupgrade_tls() {
    carrier_round_trip(
        json!({"network":"httpupgrade","httpupgradeSettings":{"path":"/trojan?ed=128","host":NAME}}),
        true,
        true,
    )
    .await;
}

#[tokio::test]
async fn grpc_tls() {
    carrier_round_trip(
        json!({"network":"grpc","grpcSettings":{"serviceName":"trojan","multiMode":true}}),
        true,
        true,
    )
    .await;
}

#[tokio::test]
async fn xhttp_plain_and_tls() {
    for secure in [false, true] {
        carrier_round_trip(
            json!({"network":"xhttp","xhttpSettings":{
                "mode":"stream-one","path":"/trojan","host":NAME,
                "xPaddingBytes":12,"noSSEHeader":true,"noGRPCHeader":true
            }}),
            secure,
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn mkcp_plain_and_tls() {
    for secure in [false, true] {
        carrier_round_trip(json!({"network":"kcp"}), secure, true).await;
    }
}

#[tokio::test]
async fn trojan_over_hysteria() {
    carrier_round_trip(
        json!({"network":"hysteria","hysteriaSettings":{"version":2,"auth":"trojan test token"}}),
        true,
        true,
    )
    .await;
}

#[tokio::test]
async fn vless_to_trojan_chain() {
    timeout(LIMIT, async {
        let remote = runtime(server(json!({})));
        remote.start().await.unwrap();
        let mut vless = inbound("vless", "vless");
        vless["settings"] = json!({"decryption":"none","clients":[{"id":ID}]});
        let local = runtime(json!({
            "inbounds": [vless],
            "outbounds": [outbound(remote.local_addrs()[0].addr, json!({}))]
        }));
        local.start().await.unwrap();
        let origin = listener().await;
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        tokio::join!(echo(origin, 1, true), async {
            let stream = TcpStream::connect(local.local_addrs()[0].addr)
                .await
                .unwrap();
            let mut stream =
                connect_vless(stream, &VlessClientConfig::new(ID.parse().unwrap()), target)
                    .await
                    .unwrap();
            stream.write_all(b"chain").await.unwrap();
            expect_bytes(&mut stream, b"chain").await;
            finish_echo(stream, true).await;
        });
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn socks_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    tcp.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let request = SocksRequest {
        command: SocksCommand::UdpAssociate,
        destination: "udp:0.0.0.0:0".parse().unwrap(),
    };
    let mut wire = Vec::new();
    encode_request(&request, &mut wire).unwrap();
    tcp.write_all(&wire).await.unwrap();
    let mut reply = vec![0; 4];
    tcp.read_exact(&mut reply).await.unwrap();
    let address_size = match reply[3] {
        1 => 4,
        4 => 16,
        other => panic!("unexpected ATYP {other}"),
    };
    reply.resize(4 + address_size + 2, 0);
    tcp.read_exact(&mut reply[4..]).await.unwrap();
    let (reply, _): (SocksReply, _) = decode_reply(&reply).unwrap();
    assert_eq!(reply.code, Socks5ReplyCode::Success);
    let relay = format!("{}:{}", reply.address, reply.port).parse().unwrap();
    (tcp, relay)
}

#[tokio::test]
async fn trojan_udp_roundtrip_through_runtime() {
    timeout(LIMIT, async {
        let remote = runtime(server(json!({})));
        remote.start().await.unwrap();
        let remote_addr = remote.local_addrs()[0].addr;

        let mut socks = inbound("socks", "socks");
        socks["settings"] = json!({"udp": true});
        let local = runtime(json!({
            "inbounds": [socks],
            "outbounds": [outbound(remote_addr, json!({}))]
        }));
        local.start().await.unwrap();
        let socks_addr = local.local_addrs()[0].addr;

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let target: Destination = format!("udp:{echo_addr}").parse().unwrap();
        let (_control, relay) = socks_udp_associate(socks_addr).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        for payload in [b"hello trojan udp".as_slice(), b"second packet".as_slice()] {
            let mut frame = Vec::new();
            encode_udp_packet(&target, payload, &mut frame).unwrap();
            client.send_to(&frame, relay).await.unwrap();
            let mut buffer = [0u8; 8192];
            let (size, peer) = timeout(LIMIT, echo.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buffer[..size], payload);
            echo.send_to(&buffer[..size], peer).await.unwrap();
            let (wire_size, sender) = timeout(LIMIT, client.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(sender, relay);
            let (source, decoded) = decode_udp_packet(&buffer[..wire_size]).unwrap();
            assert_eq!(source, target);
            assert_eq!(decoded, payload);
        }

        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        assert!(local.local_addrs().is_empty());
        assert!(remote.local_addrs().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn trojan_tcp_relay_uses_authenticated_user_half_close_policy() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mut settings = server(json!({}));
        settings["outbounds"][0]["settings"]["userLevel"] = json!(5);
        settings["policy"] = json!({"levels":{
            "0":{"downlinkOnly":10},
            "1":{"connIdle":10,"downlinkOnly":1},
            "5":{"connIdle":10,"downlinkOnly":10}
        }});
        let proxy = runtime(settings);
        proxy.start().await.unwrap();
        let stream = TcpStream::connect(proxy.local_addrs()[0].addr)
            .await
            .unwrap();
        let mut client = connect_trojan(stream, &TrojanClientConfig::from_password(OTHER), target)
            .await
            .unwrap();
        let (mut upstream, _) = origin.accept().await.unwrap();
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        upstream.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        upstream.write_all(b"greeting").await.unwrap();
        let mut greeting = [0u8; 8];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"greeting");

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        assert_eq!(
            timeout(Duration::from_secs(1), client.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn trojan_udp_expires_at_the_authenticated_users_idle_timeout() {
    timeout(LIMIT, async {
        let mut settings = server(json!({}));
        settings["policy"] = json!({"levels":{"0":{"connIdle":10},"1":{"connIdle":1}}});
        let proxy = runtime(settings);
        proxy.start().await.unwrap();
        let wire = TcpStream::connect(proxy.local_addrs()[0].addr)
            .await
            .unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target: Destination = format!("udp:{}", echo.local_addr().unwrap())
            .parse()
            .unwrap();
        let client = connect_trojan_udp(
            wire,
            &TrojanClientConfig::from_password(OTHER),
            target.clone(),
        )
        .await
        .unwrap();
        client.send_to(&target, b"request").await.unwrap();
        let mut buffer = [0; 32];
        let (size, peer) = echo.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..size], b"request");
        echo.send_to(b"reply", peer).await.unwrap();
        let (size, source) = client.recv_from(&mut buffer).await.unwrap();
        assert_eq!(source, target);
        assert_eq!(&buffer[..size], b"reply");

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        let result = timeout(Duration::from_secs(1), client.recv_from(&mut buffer))
            .await
            .unwrap();
        assert!(matches!(result, Err(xrustcore_proxy::ProxyError::Io(error))
            if matches!(error.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset)));
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_bad_password_and_udp_and_cancels_pending_connections() {
    timeout(LIMIT, async {
        let mut settings = server(json!({}));
        settings["policy"] = json!({"levels":{"0":{"handshake":1}}});
        let runtime = runtime(settings);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let wrong = connect_trojan(
            TcpStream::connect(proxy).await.unwrap(),
            &TrojanClientConfig::from_password("wrong"),
            target.clone(),
        )
        .await
        .unwrap();
        expect_closed(wrong).await;

        // An empty Trojan UDP association (header then EOF, no frame) closes
        // cleanly without touching the target.
        let mut udp = TcpStream::connect(proxy).await.unwrap();
        let mut wire = Vec::new();
        encode_request_header(
            &RequestHeader::new(
                PASSWORD,
                TrojanCommand::Udp,
                Destination {
                    network: Network::Udp,
                    ..target
                },
            ),
            &mut wire,
        )
        .unwrap();
        udp.write_all(&wire).await.unwrap();
        udp.shutdown().await.unwrap();
        expect_closed(udp).await;
        assert!(
            timeout(Duration::from_millis(50), origin.accept())
                .await
                .is_err()
        );

        let mut stalled = TcpStream::connect(proxy).await.unwrap();
        stalled.write_all(b"a").await.unwrap();
        timeout(Duration::from_secs(3), expect_closed(stalled))
            .await
            .unwrap();
        let mut pending = TcpStream::connect(proxy).await.unwrap();
        pending.write_all(b"a").await.unwrap();
        runtime.shutdown().await.unwrap();
        expect_closed(pending).await;
        TcpListener::bind(proxy).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_reports_dial_tls_and_stalled_handshake_errors() {
    timeout(LIMIT, async {
        let unavailable = TcpSocket::new_v4().unwrap();
        unavailable.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let stalled = listener().await;
        let mut server_stream = json!({});
        server_tls(&mut server_stream, &identity());
        let remote = runtime(server(server_stream));
        remote.start().await.unwrap();
        let mut tls = json!({});
        client_tls(&mut tls, &identity()); // Deliberately unrelated trust root.
        let mut settings = json!({
            "inbounds": [], "outbounds": [],
            "routing":{"rules":[]},
            "policy":{"levels":{"1":{"handshake":1}}}
        });
        for (tag, addr, stream) in [
            ("closed", unavailable.local_addr().unwrap(), json!({})),
            ("untrusted", remote.local_addrs()[0].addr, tls.clone()),
            ("stalled", stalled.local_addr().unwrap(), tls),
        ] {
            let mut incoming = inbound(tag, "socks");
            incoming["settings"] = json!({"userLevel":1});
            settings["inbounds"].as_array_mut().unwrap().push(incoming);
            let mut tunnel = outbound(addr, stream);
            tunnel["tag"] = json!(tag);
            settings["outbounds"].as_array_mut().unwrap().push(tunnel);
            settings["routing"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({"inboundTag":[tag],"outboundTag":tag}));
        }
        let local = runtime(settings);
        local.start().await.unwrap();
        let target: Destination = "127.0.0.1:1".parse().unwrap();
        let addrs = local.local_addrs();
        for endpoint in addrs.iter().take(2) {
            let (_, reply) = socks(endpoint.addr, target.clone()).await;
            assert_ne!(reply, Socks5ReplyCode::Success, "{}", endpoint.tag);
        }
        tokio::join!(
            async {
                let (mut carrier, _) = stalled.accept().await.unwrap();
                // Read the ClientHello without responding and verify cancellation closes the dial.
                let mut received = Vec::new();
                carrier.read_to_end(&mut received).await.unwrap();
                assert!(!received.is_empty());
            },
            async {
                let (_, reply) = socks(addrs[2].addr, target).await;
                assert_ne!(reply, Socks5ReplyCode::Success);
            },
        );
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fallback_uses_negotiated_sni_alpn_path_and_proxy_headers() {
    timeout(LIMIT, async {
        const GET: &[u8] = b"GET /a-fragmented-path?query=1 HTTP/1.1\r\nHost: localhost\r\n\r\n";
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let default = listener().await;
        let v1 = listener().await;
        let v2 = listener().await;
        let identity = identity();
        let mut stream = json!({});
        server_tls(&mut stream, &identity);
        stream["tlsSettings"]["alpn"] = json!(["h2", "http/1.1"]);
        let mut settings = server(stream);
        settings["inbounds"][0]["settings"]["fallbacks"] = json!([
            {"dest": default.local_addr().unwrap().to_string()},
            {"name": NAME, "alpn":"http/1.1", "path":"/a-fragmented-path",
             "dest":v1.local_addr().unwrap().to_string(), "xver":1},
            {"name": NAME, "alpn":"h2", "dest":v2.local_addr().unwrap().to_string(), "xver":2}
        ]);
        // A fallback dial bypasses routing and the default outbound, even with counters enabled.
        settings["outbounds"] = json!([{"protocol":"blackhole"}]);
        settings["stats"] = json!({});
        settings["policy"] = json!({"system":{"statsInboundUplink":true}});
        let runtime = runtime(settings);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        for (name, offered, backend, version) in [
            (NAME, vec!["http/1.1"], v1, ProxyProtocolVersion::V1),
            (NAME, vec!["h2"], v2, ProxyProtocolVersion::V2),
            (
                "other.runtime.test",
                vec!["http/1.1"],
                default,
                ProxyProtocolVersion::None,
            ),
        ] {
            let mut config = json!({});
            client_tls(&mut config, &identity);
            config["tlsSettings"]["serverName"] = json!(name);
            config["tlsSettings"]["alpn"] = json!(offered);
            let mut client = transport_dial(proxy, config).await;
            let Some(StreamAddr::Ip(source)) = client.local_addr().unwrap() else {
                panic!("TLS stream has no local IP address");
            };
            let mut expected = version.encode_header(Some(source), Some(proxy));
            expected.extend_from_slice(GET);
            tokio::join!(
                async {
                    let (mut backend, _) = backend.accept().await.unwrap();
                    expect_bytes(&mut backend, &expected).await;
                    backend.write_all(RESPONSE).await.unwrap();
                },
                async {
                    client.write_all(&GET[..2]).await.unwrap();
                    client.flush().await.unwrap();
                    sleep(Duration::from_millis(30)).await;
                    client.write_all(&GET[2..19]).await.unwrap();
                    client.flush().await.unwrap();
                    sleep(Duration::from_millis(30)).await;
                    client.write_all(&GET[19..]).await.unwrap();
                    client.flush().await.unwrap();
                    expect_bytes(&mut client, RESPONSE).await;
                },
            );
        }
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

fn config_error(config: Value) -> String {
    Runtime::from_config_value(&ConfigValue::Json(config))
        .err()
        .expect("invalid config was accepted")
        .to_string()
}

#[test]
fn rejects_invalid_json_and_protobuf() {
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut tunnel = outbound(addr, json!({}));
    tunnel["settings"]["flow"] = json!("xtls-rprx-vision");
    assert!(
        config_error(json!({"outbounds":[tunnel]})).contains("unsupported Trojan outbound flow")
    );
    let mut tunnel = outbound(addr, json!({}));
    tunnel["settings"]["address"] = json!("203.0.113.1");
    assert!(config_error(json!({"outbounds":[tunnel]})).contains("trojan without TLS"));
    let mut config = server(json!({}));
    config["inbounds"][0]["settings"]["fallbacks"] = json!([{"path":"bad","dest":1234}]);
    assert!(config_error(config).contains("Trojan fallbacks"));

    let mut built = build_config_with_env(&ConfigValue::Json(json!({
        "outbounds":[outbound(addr, json!({}))]
    })))
    .unwrap()
    .config;
    built.outbound[0].proxy_settings = Some(TypedMessage::pack(&trojan::ClientConfig::default()));
    let error = Runtime::from_proto(&built).err().unwrap().to_string();
    assert!(error.contains("outbound \"tunnel\"") && error.contains("missing a server endpoint"));

    let mut built = build_config_with_env(&ConfigValue::Json(server(json!({}))))
        .unwrap()
        .config;
    built.inbound[0].proxy_settings = Some(TypedMessage::pack(&trojan::ServerConfig {
        users: vec![Default::default()],
        fallbacks: vec![],
    }));
    let error = Runtime::from_proto(&built).err().unwrap().to_string();
    assert!(error.contains("inbound \"trojan\"") && error.contains("missing an account"));
}
