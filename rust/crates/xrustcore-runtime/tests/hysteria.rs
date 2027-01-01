use std::{net::SocketAddr, sync::Arc, time::Duration};

use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use xrustcore_api::{
    ApiClient,
    handler::{AddUserOperation, AlterInboundRequest, RemoveUserOperation},
};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_net::{Destination, Network};
use xrustcore_proto::{
    TypedMessage,
    xray::{
        app::proxyman::SenderConfig, common::protocol::User, proxy::hysteria::account::Account,
    },
};
use xrustcore_proxy::{
    hysteria::{
        HysteriaClientConfig, connect_hysteria, connect_hysteria_udp,
        connect_hysteria_with_early_data,
    },
    shadowsocks::{LegacyMethod, connect_shadowsocks},
    socks::{
        Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, decode_udp_packet,
        encode_request, encode_udp_packet,
    },
    trojan::{TrojanClientConfig, connect_trojan},
    udp::UdpSession,
    vless::{VlessClientConfig, connect_vless},
    vmess::{VmessClientConfig, VmessUser, connect_vmess},
};
use xrustcore_runtime::Runtime;
use xrustcore_session::CancellationToken;
use xrustcore_transport::{
    BoxStream, DialContext, MemoryStreamConfig, StreamAddr, TransportError, TransportRegistry,
    tls::PeerVerification,
};

const ID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";
const ROUTED_ID: &str = "7ac4c931-134f-002a-930d-e3b003600b29";
const TOKEN: &str = "shared token";
const NAME: &str = "hysteria.runtime.test";
const LIMIT: Duration = Duration::from_secs(12);

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

fn key() -> CertifiedKey<KeyPair> {
    generate_simple_self_signed(vec![NAME.to_owned()]).unwrap()
}

fn inbound(tag: &str, protocol: &str, settings: Value) -> Value {
    json!({"tag":tag, "protocol":protocol, "settings":settings, "listen":"127.0.0.1", "port":0})
}

fn server(key: &CertifiedKey<KeyPair>, users: Value, auth: &str) -> Value {
    let mut handler = inbound("hy", "hysteria", json!({"version":2, "clients":users}));
    handler["streamSettings"] = json!({
        "network":"hysteria", "security":"tls",
        "hysteriaSettings":{"version":2, "auth":auth, "masquerade":{
            "type":"string", "statusCode":418, "content":"cover"}},
        "tlsSettings":{"alpn":["h3"], "certificates":[{
            "certificate":key.cert.pem().lines().collect::<Vec<_>>(),
            "key":key.signing_key.serialize_pem().lines().collect::<Vec<_>>()
        }]}
    });
    json!({"inbounds":[handler], "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]})
}

fn outbound(addr: SocketAddr, key: &CertifiedKey<KeyPair>, auth: &str) -> Value {
    json!({
        "tag":"tunnel", "protocol":"hysteria",
        "settings":{"version":2,"address":addr.ip().to_string(),"port":addr.port()},
        "streamSettings":{"network":"hysteria","security":"tls",
            "hysteriaSettings":{"version":2,"auth":auth},
            "tlsSettings":{"serverName":NAME,"disableSystemRoot":true,
                "certificates":[{"usage":"verify","certificate":key.cert.pem().lines().collect::<Vec<_>>()}]}}
    })
}

fn context(addr: SocketAddr, outbound: Value) -> DialContext {
    let built = build_config_with_env(&ConfigValue::Json(json!({"outbounds":[outbound]}))).unwrap();
    let sender = built.config.outbound[0]
        .sender_settings
        .as_ref()
        .unwrap()
        .unpack::<SenderConfig>()
        .unwrap();
    DialContext::new(
        addr.to_string().parse().unwrap(),
        Arc::new(sender.stream_settings.unwrap().try_into().unwrap()),
        CancellationToken::new(),
    )
}

async fn tcp(registry: &TransportRegistry, ctx: DialContext, target: Destination) -> BoxStream {
    let stream = registry.dial(ctx).await.unwrap();
    connect_hysteria(stream, &HysteriaClientConfig::default(), target)
        .await
        .unwrap()
}

async fn echo_tcp(listener: TcpListener, count: usize) {
    let mut tasks = JoinSet::new();
    for _ in 0..count {
        let (mut stream, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            stream.write_all(&request).await.unwrap();
            stream.shutdown().await.unwrap();
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
}

async fn expect_echo(mut stream: impl AsyncRead + AsyncWrite + Unpin, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

#[tokio::test]
async fn hysteria_dynamic_authentication_preserves_existing_quic_streams() {
    timeout(LIMIT, async {
        let key = key();
        let mut config = server(&key, json!([]), TOKEN);
        config["api"] = json!({"tag":"api","listen":"127.0.0.1:0","services":["HandlerService"]});
        let runtime = runtime(config);
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = target
            .local_addr()
            .unwrap()
            .to_string()
            .parse::<Destination>()
            .unwrap();
        let echo = tokio::spawn(echo_tcp(target, 1));
        let mut api = ApiClient::connect(&runtime.api_addrs()[0].to_string(), LIMIT)
            .await
            .unwrap();
        let dial = |auth| context(addr, outbound(addr, &key, auth));
        assert!(TransportRegistry::new().dial(dial(ID)).await.is_err());
        api.handler
            .alter_inbound(AlterInboundRequest {
                tag: "hy".into(),
                operation: Some(TypedMessage::pack(&AddUserOperation {
                    user: Some(User {
                        email: "live".into(),
                        level: 0,
                        account: Some(TypedMessage::pack(&Account { auth: ID.into() })),
                    }),
                })),
            })
            .await
            .unwrap();
        let registry = TransportRegistry::new();
        let active = tcp(&registry, dial(ROUTED_ID), destination).await;
        api.handler
            .alter_inbound(AlterInboundRequest {
                tag: "hy".into(),
                operation: Some(TypedMessage::pack(&RemoveUserOperation {
                    email: "live".into(),
                })),
            })
            .await
            .unwrap();
        assert!(
            TransportRegistry::new()
                .dial(dial(ROUTED_ID))
                .await
                .is_err()
        );
        expect_echo(active, b"still active").await;
        echo.await.unwrap();
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn socks(
    addr: SocketAddr,
    command: SocksCommand,
    target: Destination,
) -> (TcpStream, [u8; 10]) {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(socket.read_u16().await.unwrap(), 0x0500);
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command,
            destination: target,
        },
        &mut request,
    )
    .unwrap();
    socket.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await.unwrap();
    (socket, reply)
}

#[tokio::test]
async fn inbound_users_quic_reuse_early_data_and_route() {
    timeout(LIMIT, async {
        let key = key();
        let mut config = server(
            &key,
            json!([
                {"auth":ID, "email":"primary", "level":3}, {"auth":"other", "email":"secondary"}
            ]),
            TOKEN,
        );
        config["outbounds"] =
            json!([{"protocol":"blackhole"}, {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]);
        config["routing"] = json!({"rules":[
            {"inboundTag":["hy"], "user":["primary"], "vlessRoute":"42", "outboundTag":"direct"},
            {"user":["secondary"], "outboundTag":"direct"}
        ]});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let bound = proxy.local_addrs().remove(0);
        assert_eq!(bound.network, Network::Udp);
        let addr = bound.addr;
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(echo_tcp(origin, 3));
        let registry = TransportRegistry::new();
        let ctx = context(addr, outbound(addr, &key, ROUTED_ID));
        let stream = registry.dial(ctx.clone()).await.unwrap();
        let local = |stream: &BoxStream| {
            let Some(StreamAddr::Ip(addr)) = stream.local_addr().unwrap() else {
                panic!("expected QUIC socket");
            };
            addr
        };
        let first = local(&stream);
        let payload = vec![0x31; 131_079];
        let early = connect_hysteria_with_early_data(
            stream,
            &HysteriaClientConfig::default(),
            target.clone(),
            &payload,
        )
        .await
        .unwrap();
        let second = tcp(&registry, ctx, target.clone()).await;
        assert_eq!(first, local(&second));
        let other = tcp(
            &registry,
            context(addr, outbound(addr, &key, "other")),
            target.clone(),
        )
        .await;
        assert_ne!(first, local(&other));
        tokio::join!(
            async {
                let mut early = early;
                early.shutdown().await.unwrap();
                let mut received = Vec::new();
                early.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, payload);
            },
            expect_echo(second, b"second stream"),
            expect_echo(other, b"second user"),
        );
        echo.await.unwrap();

        for token in [TOKEN, "unknown"] {
            assert!(matches!(
                registry
                    .dial(context(addr, outbound(addr, &key, token)))
                    .await,
                Err(TransportError::HttpStatus(418))
            ));
        }
        let denied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut wrong_route = tcp(
            &registry,
            context(addr, outbound(addr, &key, ID)),
            denied.local_addr().unwrap().to_string().parse().unwrap(),
        )
        .await;
        assert!(wrong_route.read_u8().await.is_err());
        proxy.shutdown().await.unwrap();
        UdpSocket::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hysteria_proxy_masquerade_logs_rejected_origin_upgrade_at_error_level() {
    timeout(LIMIT, async {
        let key = key();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("error.log");
        let mut config = server(&key, json!([{"auth":TOKEN}]), "");
        config["log"] = json!({"loglevel":"error", "error":log});
        config["inbounds"][0]["streamSettings"]["hysteriaSettings"]["masquerade"] =
            json!({"type":"proxy","url":format!("http://{}", origin.local_addr().unwrap())});
        let runtime = runtime(config);
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let registry = TransportRegistry::new();
        let dial = registry.dial(context(addr, outbound(addr, &key, "wrong token")));
        let respond = async {
            let (socket, _) = origin.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line, "POST /auth HTTP/1.1\r\n");
            while line != "\r\n" {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
            }
            socket
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        };
        let (result, ()) = tokio::join!(dial, respond);
        assert!(matches!(result, Err(TransportError::HttpStatus(502))));
        runtime.shutdown().await.unwrap();
        let log = std::fs::read_to_string(log).unwrap();
        assert!(log.contains(
            "[Error] transport/internet/hysteria: HTTP reverse proxy error > backend tried to switch protocol \"websocket\" when \"\" was requested"
        ), "{log}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_accepts_tcp_from_existing_inbounds() {
    timeout(LIMIT, async {
        let key = key();
        let remote = runtime(server(&key, json!([{"auth":TOKEN}]), ""));
        remote.start().await.unwrap();
        let local = runtime(json!({
            "inbounds":[inbound("socks","socks",json!({})), inbound("http","http",json!({})),
                inbound("vless","vless",json!({"decryption":"none","clients":[{"id":ID}]})),
                inbound("trojan","trojan",json!({"users":[{"password":TOKEN}]})),
                inbound("ss","shadowsocks",json!({"method":"aes-128-gcm","password":TOKEN})),
                inbound("vmess","vmess",json!({"clients":[{"id":ID}]})),
                inbound("deny","socks",json!({}))],
            "outbounds":[{"protocol":"blackhole"}, outbound(remote.local_addrs()[0].addr, &key, TOKEN)],
            "routing":{"rules":[{"inboundTag":["socks","http","vless","trojan","ss","vmess"],
                "outboundTag":"tunnel"}]}
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let target: Destination = addr.to_string().parse().unwrap();
        let echo = tokio::spawn(echo_tcp(origin, 6));
        let (stream, reply) = socks(addrs[0].addr, SocksCommand::Connect, target.clone()).await;
        assert_eq!(decode_reply(&reply).unwrap().0.code, Socks5ReplyCode::Success);
        expect_echo(stream, b"socks").await;

        let mut http = BufReader::new(TcpStream::connect(addrs[1].addr).await.unwrap());
        http.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes()).await.unwrap();
        let mut line = String::new();
        http.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 200 "));
        while line != "\r\n" {
            line.clear();
            assert_ne!(http.read_line(&mut line).await.unwrap(), 0);
        }
        expect_echo(http, b"http").await;

        let vless = connect_vless(
            Box::new(TcpStream::connect(addrs[2].addr).await.unwrap()),
            &VlessClientConfig::new(ID.parse().unwrap()), target.clone(),
        ).await.unwrap();
        let trojan = connect_trojan(
            Box::new(TcpStream::connect(addrs[3].addr).await.unwrap()),
            &TrojanClientConfig::from_password(TOKEN), target.clone(),
        ).await.unwrap();
        let ss = connect_shadowsocks(
            TcpStream::connect(addrs[4].addr).await.unwrap(), LegacyMethod::Aes128Gcm, TOKEN, target.clone(),
        ).await.unwrap();
        let vmess = connect_vmess(
            TcpStream::connect(addrs[5].addr).await.unwrap(),
            &VmessClientConfig::new(VmessUser::parse(ID).unwrap().id), target.clone(),
        ).await.unwrap();
        tokio::join!(expect_echo(vless, b"vless"), expect_echo(trojan, b"trojan"),
            expect_echo(ss, b"shadowsocks"), expect_echo(vmess, b"vmess"));
        let (_, reply) = socks(addrs[6].addr, SocksCommand::Connect, target).await;
        assert_ne!(decode_reply(&reply).unwrap().0.code, Socks5ReplyCode::Success);
        echo.await.unwrap();
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn inbound_sniffs_decrypted_tcp_and_checks_certificate() {
    timeout(LIMIT, async {
        let key = key();
        let mut config = server(&key, json!([]), TOKEN);
        config["inbounds"][0]["sniffing"] =
            json!({"enabled":true, "routeOnly":true, "destOverride":["http"]});
        config["outbounds"] =
            json!([{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]);
        config["routing"] = json!({"rules":[
            {"protocol":["http1"],"domain":["full:echo.test"],"outboundTag":"direct"}
        ]});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let addr = proxy.local_addrs()[0].addr;
        let registry = TransportRegistry::new();
        let mut untrusted = outbound(addr, &key, TOKEN);
        untrusted["streamSettings"]["tlsSettings"] =
            json!({"serverName":NAME,"disableSystemRoot":true});
        let mut ctx = context(addr, untrusted);
        assert!(matches!(
            registry.dial(ctx.clone()).await,
            Err(TransportError::Quic(_))
        ));
        let memory: &mut MemoryStreamConfig = Arc::make_mut(&mut ctx.stream_config);
        memory.tls.verification = PeerVerification::AllowInsecure;
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(echo_tcp(origin, 1));
        let mut stream = tcp(&registry, ctx.clone(), target).await;
        stream.write_all(b"GET / HTTP/1.1\r\nHost: ").await.unwrap();
        stream.write_all(b"echo.test\r\n\r\n").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"GET / HTTP/1.1\r\nHost: echo.test\r\n\r\n");
        echo.await.unwrap();
        let mut unfinished = registry.dial(ctx).await.unwrap();
        unfinished.write_u8(0x40).await.unwrap();
        proxy.shutdown().await.unwrap();
        assert!(matches!(unfinished.read(&mut [0]).await, Ok(0) | Err(_)));
        assert!(proxy.local_addrs().is_empty());
        UdpSocket::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

fn udp_target(socket: &UdpSocket) -> Destination {
    format!("udp:{}", socket.local_addr().unwrap())
        .parse()
        .unwrap()
}

async fn echo_udp(socket: &UdpSocket, payload: &[u8]) {
    let mut received = [0; 8193];
    let (size, from) = socket.recv_from(&mut received).await.unwrap();
    assert_eq!(&received[..size], payload);
    socket.send_to(&received[..size], from).await.unwrap();
}

#[tokio::test]
async fn hysteria_dialer_proxy_carries_quic_through_socks_udp() {
    timeout(LIMIT, async {
        let key = key();
        let remote = runtime(server(&key, json!([]), TOKEN));
        remote.start().await.unwrap();
        let addr = remote.local_addrs()[0].addr;
        let gateway = runtime(json!({
            "inbounds":[inbound("relay","socks",json!({"udp":true}))],
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }));
        gateway.start().await.unwrap();
        let mut tunnel = outbound(addr, &key, TOKEN);
        tunnel["settings"]["address"] = json!(NAME);
        tunnel["streamSettings"]["sockopt"] =
            json!({"domainStrategy":"ForceIPv4","dialerProxy":"via"});
        let local = runtime(json!({
            "dns":{"hosts":{NAME:"127.0.0.1"}},
            "stats":{},"policy":{"system":{"statsOutboundUplink":true}},
            "outbounds":[tunnel,{"tag":"via","protocol":"socks",
                "settings":{"address":"127.0.0.1","port":gateway.local_addrs()[0].addr.port()}}]
        }));
        local.start().await.unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap().to_string().parse().unwrap();
        let stream = local.dial_tcp_outbound("tunnel", target).await.unwrap();
        tokio::join!(echo_tcp(origin, 1), expect_echo(stream, b"UDP redirect"));
        assert!(
            local
                .stats()
                .unwrap()
                .get("outbound>>>via>>>traffic>>>uplink")
                .unwrap()
                .value()
                >= 1200
        );
        local.shutdown().await.unwrap();
        gateway.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn finalmask_hysteria_carries_vless_udp_over_masked_quic() {
    timeout(LIMIT, async {
        let key = key();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let masks = json!([
            {"type":"noise","settings":{"noise":[{"type":"hex","packet":"aabb","delay":10}]}},
            {"type":"salamander","settings":{"password":"loopback-salamander","packetSize":"512-1200"}},
            {"type":"header-custom","settings":{"mode":"standalone",
                "client":[{"type":"str","packet":"hello"}],
                "server":[{"type":"str","packet":"ack"}]}}
        ]);
        let mut config = server(&key, json!([]), TOKEN);
        config["inbounds"][0]["protocol"] = json!("vless");
        config["inbounds"][0]["settings"] = json!({"clients":[{"id":ID}],"decryption":"none"});
        config["inbounds"][0]["streamSettings"]["udpMasks"] = masks.clone();
        let remote = runtime(config);
        remote.start().await.unwrap();
        let addr = remote.local_addrs()[0].addr;
        let mut tunnel = outbound(addr, &key, TOKEN);
        tunnel["protocol"] = json!("vless");
        tunnel["settings"] = json!({"address":"127.0.0.1","port":addr.port(),"id":ID,"encryption":"none"});
        tunnel["streamSettings"]["finalmask"] = json!({"udp":masks});
        let mut mismatch = tunnel.clone();
        mismatch["streamSettings"]["finalmask"]["udp"][1]["settings"]["password"] =
            json!("different-password");
        let mut ctx = context(addr, mismatch);
        ctx.timeout = Duration::from_millis(400);
        assert!(TransportRegistry::new().dial(ctx).await.is_err());

        let local = runtime(json!({
            "inbounds":[inbound("door","dokodemo-door",json!({
                "address":"127.0.0.1","port":echo.local_addr().unwrap().port(),"network":"udp"
            }))],
            "outbounds":[tunnel]
        }));
        local.start().await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = vec![0xdb; 1600];
        client.send_to(&payload, local.local_addrs()[0].addr).await.unwrap();
        echo_udp(&echo, &payload).await;
        let mut response = [0; 2048];
        let (size, _) = client.recv_from(&mut response).await.unwrap();
        assert_eq!(&response[..size], payload);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        UdpSocket::bind(addr).await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn quic_datagrams_route_multiple_targets_and_chain_socks_and_dokodemo() {
    timeout(LIMIT, async {
        let key = key();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = server(&key, json!([]), TOKEN);
        config["stats"] = json!({});
        config["policy"] = json!({"system":{"statsInboundUplink":true,"statsInboundDownlink":true}});
        config["outbounds"] = json!([{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]);
        config["routing"] = json!({"rules":[{"inboundTag":["hy"], "network":"udp",
            "port":format!("{},{}", first.local_addr().unwrap().port(), second.local_addr().unwrap().port()),
            "outboundTag":"direct"}]});
        let remote = runtime(config);
        remote.start().await.unwrap();
        let addr = remote.local_addrs()[0].addr;
        let tunnel = outbound(addr, &key, TOKEN);
        let mut ctx = context(addr, tunnel.clone());
        ctx.hysteria_datagram = true;
        let registry = TransportRegistry::new();
        let session = connect_hysteria_udp(registry.dial(ctx).await.unwrap(), udp_target(&first)).unwrap();
        let large: Vec<_> = (0..8192).map(|i| (i % 251) as u8).collect();
        session.send(&large).await.unwrap();
        echo_udp(&first, &large).await;
        let mut received = [0; 8192];
        let (size, source) = session.recv_from(&mut received).await.unwrap();
        assert_eq!(source, udp_target(&first));
        assert_eq!(&received[..size], large);
        session.send_to(&udp_target(&second), b"other target").await.unwrap();
        echo_udp(&second, b"other target").await;
        let (size, source) = session.recv_from(&mut received).await.unwrap();
        assert_eq!(source, udp_target(&second));
        assert_eq!(&received[..size], b"other target");
        session.send_to(&udp_target(&blocked), b"denied").await.unwrap();
        assert!(timeout(Duration::from_millis(150), blocked.recv_from(&mut received)).await.is_err());

        let local = runtime(json!({
            "inbounds":[inbound("socks","socks",json!({"udp":true})),
                inbound("door","dokodemo-door",json!({"address":"127.0.0.1",
                    "port":second.local_addr().unwrap().port(), "network":"udp"}))],
            "stats":{}, "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
            "outbounds":[{"protocol":"blackhole"}, tunnel],
            "routing":{"rules":[{"inboundTag":["socks","door"], "network":"udp","outboundTag":"tunnel"}]}
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let (_control, reply) = socks(addrs[0].addr, SocksCommand::UdpAssociate,
            "udp:0.0.0.0:0".parse().unwrap()).await;
        let reply = decode_reply(&reply).unwrap().0;
        assert_eq!(reply.code, Socks5ReplyCode::Success);
        let relay: SocketAddr = format!("{}:{}", reply.address, reply.port).parse().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut wire = Vec::new();
        let data = &large[..6001];
        encode_udp_packet(&udp_target(&first), data, &mut wire).unwrap();
        client.send_to(&wire, relay).await.unwrap();
        echo_udp(&first, data).await;
        let (size, source) = client.recv_from(&mut received).await.unwrap();
        assert_eq!(source, relay);
        assert_eq!(decode_udp_packet(&received[..size]).unwrap(), (udp_target(&first), data));
        client.send_to(data, addrs[1].addr).await.unwrap();
        echo_udp(&second, data).await;
        let (size, source) = client.recv_from(&mut received).await.unwrap();
        assert_eq!(source, addrs[1].addr);
        assert_eq!(&received[..size], data);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        UdpSocket::bind(addr).await.unwrap();
    }).await.unwrap();
}

#[test]
fn validates_proxy_transport_and_auth_at_config_time() {
    let key = key();
    let valid = server(&key, json!([{"auth":TOKEN}]), "");
    let mut invalid = valid.clone();
    invalid["inbounds"][0]["streamSettings"]["network"] = json!("raw");
    let mut outbound_settings = outbound("127.0.0.1:1234".parse().unwrap(), &key, TOKEN);
    outbound_settings["streamSettings"]["network"] = json!("raw");
    let mut missing_tls = valid.clone();
    missing_tls["inbounds"][0]["streamSettings"]["security"] = json!("none");
    let mut missing_cert = valid.clone();
    missing_cert["inbounds"][0]["streamSettings"]["tlsSettings"] = json!({});
    let mut bad_masq = valid.clone();
    bad_masq["inbounds"][0]["streamSettings"]["hysteriaSettings"]["masquerade"]["statusCode"] =
        json!(233);
    let empty_auth = outbound("127.0.0.1:1234".parse().unwrap(), &key, "");
    for (config, reason) in [
        (invalid, "not hysteria transport"),
        (
            json!({"outbounds":[outbound_settings]}),
            "not hysteria transport",
        ),
        (missing_tls, "requires security: tls"),
        (missing_cert, "certificate and private key"),
        (
            server(&key, json!([]), ""),
            "requires nonempty hysteriaSettings.auth",
        ),
        (
            json!({"outbounds":[empty_auth]}),
            "requires nonempty hysteriaSettings.auth",
        ),
        (
            server(&key, json!([{"auth":""}]), TOKEN),
            "invalid Hysteria auth token",
        ),
        (bad_masq, "masquerade"),
    ] {
        let error = Runtime::from_config_value(&ConfigValue::Json(config))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(reason), "{error:?} lacks {reason:?}");
    }
    runtime(valid);
}
