use std::{
    io::ErrorKind,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rcgen::{CertifiedKey, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_net::{Destination, Network};
use xrustcore_proto::{
    TypedMessage,
    xray::{app::proxyman::SenderConfig, proxy::vmess},
};
use xrustcore_proxy::{
    shadowsocks::{LegacyMethod, connect_shadowsocks},
    socks::{Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, encode_request},
    trojan::{TrojanClientConfig, connect_trojan},
    vless::{VlessClientConfig, connect_vless},
    vmess::{
        RequestCommand, RequestHeader, RequestOption, SecurityType, VMESS_VERSION, VmessBodyKeys,
        VmessBodyWriter, VmessClientConfig, VmessUser, connect_vmess, create_auth_id,
        encode_request_header,
    },
};
use xrustcore_runtime::Runtime;
use xrustcore_session::CancellationToken;
use xrustcore_transport::{BoxStream, DialContext, TransportRegistry};

const ID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";
const OTHER_ID: &str = "27848739-7e62-4138-9fd3-098a63964b6b";
const NAME: &str = "vmess.runtime.test";
const PASSWORD: &str = "loopback-test";
const LIMIT: Duration = Duration::from_secs(12);

fn inbound(tag: &str, protocol: &str) -> Value {
    json!({"tag":tag, "protocol":protocol, "listen":"127.0.0.1", "port":0})
}

fn server(stream: Value) -> Value {
    let mut handler = inbound("vmess", "vmess");
    handler["settings"] = json!({"clients":[{"id":ID, "email":"primary"},
                                           {"id":OTHER_ID, "level":1}]});
    handler["streamSettings"] = stream;
    json!({"inbounds":[handler], "outbounds":[{"protocol":"freedom"}]})
}

fn outbound(addr: SocketAddr, stream: Value, security: &str) -> Value {
    json!({
        "tag":"tunnel", "protocol":"vmess", "streamSettings":stream,
        "settings":{"address":addr.ip().to_string(), "port":addr.port(), "id":ID,
                    "security":security, "level":1, "experiments":"AuthenticatedLength"}
    })
}

fn runtime(config: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(config)).unwrap()
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn client(id: &str, security: SecurityType) -> VmessClientConfig {
    VmessClientConfig::new(VmessUser::parse(id).unwrap().id).with_security(security)
}

async fn direct(proxy: SocketAddr, dest: Destination) -> impl AsyncRead + AsyncWrite + Unpin {
    connect_vmess(
        TcpStream::connect(proxy).await.unwrap(),
        &client(ID, SecurityType::Auto),
        dest,
    )
    .await
    .unwrap()
}

async fn transport_dial(proxy: SocketAddr, config: Value) -> BoxStream {
    let built = build_config_with_env(&ConfigValue::Json(json!({"outbounds":[config]}))).unwrap();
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

async fn socks(proxy: SocketAddr, dest: Destination) -> (TcpStream, Socks5ReplyCode) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(stream.read_u16().await.unwrap(), 0x0500);
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::Connect,
            destination: dest,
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

async fn echo(listener: TcpListener, sessions: usize) {
    for _ in 0..sessions {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            let (mut read, mut write) = stream.into_split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        });
    }
}

async fn round_trip(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    bytes: &[u8],
    half_close: bool,
) {
    if half_close {
        stream.write_all(bytes).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, bytes);
    } else {
        stream.write_all(bytes).await.unwrap();
        stream.flush().await.unwrap();
        let mut received = vec![0; bytes.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, bytes);
    }
}

async fn closed(mut stream: impl AsyncRead + Unpin) {
    match stream.read_u8().await {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) => {}
        result => panic!("expected closed tunnel, got {result:?}"),
    }
}

fn tls_streams(server: &mut Value, client: &mut Value, alpn_h3: bool) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec![NAME.into()]).unwrap();
    let pem = cert.pem();
    let certificate = pem.lines().collect::<Vec<_>>();
    for stream in [&mut *server, &mut *client] {
        stream["security"] = json!("tls");
        let version = if alpn_h3 { "1.3" } else { "1.2" };
        stream["tlsSettings"] = json!({"minVersion":version, "maxVersion":version});
        if alpn_h3 {
            stream["tlsSettings"]["alpn"] = json!(["h3"]);
        }
    }
    server["tlsSettings"]["certificates"] = json!([{"certificate":certificate,
        "key":signing_key.serialize_pem().lines().collect::<Vec<_>>()}]);
    server["tlsSettings"]["rejectUnknownSni"] = json!(true);
    client["tlsSettings"]["certificates"] = json!([{"usage":"verify", "certificate":certificate}]);
    client["tlsSettings"]["disableSystemRoot"] = json!(true);
}

async fn carrier_round_trip(stream: Value, secure: bool, half_close: bool) {
    timeout(LIMIT, async {
        let network = stream["network"].as_str().unwrap();
        let mut server_stream = stream.clone();
        let mut client_stream = stream.clone();
        if secure {
            tls_streams(&mut server_stream, &mut client_stream, network == "hysteria");
        }
        let remote = runtime(server(server_stream));
        remote.start().await.unwrap();
        let bound = remote.local_addrs().remove(0);
        assert_eq!(bound.tag, "vmess");
        let udp_bind = matches!(network, "kcp" | "hysteria");
        assert_eq!(bound.network, if udp_bind { Network::Udp } else { Network::Tcp });
        let mut tunnel = outbound(bound.addr, client_stream, "chacha20-poly1305");
        let mut direct_tunnel = tunnel.clone();
        if secure {
            tunnel["settings"]["address"] = json!(NAME);
            tunnel["streamSettings"]["sockopt"] = json!({"domainStrategy":"ForceIP"});
            direct_tunnel["streamSettings"]["tlsSettings"]["serverName"] = json!(NAME);
        }
        let local = runtime(json!({
            "inbounds":[inbound("socks","socks"), inbound("http","http"), inbound("blocked","socks")],
            "outbounds":[{"protocol":"blackhole"},tunnel],
            "routing":{"rules":[{"inboundTag":["socks","http"],"outboundTag":"tunnel"}]},
            "dns":{"hosts":{(NAME):"127.0.0.1"}}
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let origin = listener().await;
        let addr = origin.local_addr().unwrap();
        let dest: Destination = addr.to_string().parse().unwrap();
        let echo_server = tokio::spawn(echo(origin, 5));
        let (_, blocked) = socks(addrs[2].addr, dest.clone()).await;
        assert_ne!(blocked, Socks5ReplyCode::Success);

        for (id, security) in [
            (ID, SecurityType::Auto),
            (OTHER_ID, SecurityType::Aes128Gcm),
            (OTHER_ID, SecurityType::ChaCha20Poly1305),
        ] {
            let carrier = transport_dial(bound.addr, direct_tunnel.clone()).await;
            let stream = connect_vmess(carrier, &client(id, security), dest.clone())
                .await
                .unwrap();
            round_trip(stream, b"direct", half_close).await;
        }
        let (socks_stream, reply) = socks(addrs[0].addr, dest).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        let http_stream = http(addrs[1].addr, addr).await;
        let payload = vec![0x5a; 32_081];
        tokio::join!(
            round_trip(socks_stream, &payload, half_close),
            round_trip(http_stream, b"http client first", half_close),
        );
        echo_server.await.unwrap();
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        assert!(remote.local_addrs().is_empty());
        if udp_bind {
            UdpSocket::bind(bound.addr).await.unwrap();
        } else {
            TcpListener::bind(bound.addr).await.unwrap();
        }
    })
    .await
    .expect("VMess carrier round trip timed out");
}

#[tokio::test]
async fn vmess_raw_and_tls() {
    for secure in [false, true] {
        carrier_round_trip(json!({"network":"raw"}), secure, true).await;
    }
}

#[tokio::test]
async fn vmess_websocket_tls() {
    carrier_round_trip(
        json!({"network":"ws","wsSettings":{"path":"/vmess","host":NAME}}),
        true,
        false,
    )
    .await;
}

#[tokio::test]
async fn vmess_httpupgrade_and_grpc() {
    for stream in [
        json!({"network":"httpupgrade","httpupgradeSettings":{"path":"/vmess"}}),
        json!({"network":"grpc","grpcSettings":{"serviceName":"vmess","multiMode":true}}),
    ] {
        carrier_round_trip(stream, true, true).await;
    }
}

#[tokio::test]
async fn vmess_xhttp() {
    carrier_round_trip(
        json!({"network":"xhttp","xhttpSettings":{"path":"/vmess","mode":"stream-one"}}),
        false,
        true,
    )
    .await;
}

#[tokio::test]
async fn vmess_mkcp() {
    carrier_round_trip(json!({"network":"kcp"}), false, true).await;
}

#[tokio::test]
async fn vmess_hysteria() {
    carrier_round_trip(
        json!({"network":"hysteria","hysteriaSettings":{"version":2,"auth":PASSWORD}}),
        true,
        true,
    )
    .await;
}

#[tokio::test]
async fn vmess_chains_vless_trojan_and_shadowsocks() {
    timeout(LIMIT, async {
        let remote = runtime(server(json!({})));
        remote.start().await.unwrap();
        let mut vless = inbound("vless", "vless");
        vless["settings"] = json!({"decryption":"none","clients":[{"id":ID}]});
        let mut trojan = inbound("trojan", "trojan");
        trojan["settings"] = json!({"users":[{"password":PASSWORD}]});
        let mut shadowsocks = inbound("ss", "shadowsocks");
        shadowsocks["settings"] = json!({"method":"aes-128-gcm","password":PASSWORD});
        let local = runtime(json!({
            "inbounds":[vless,trojan,shadowsocks],
            "outbounds":[outbound(remote.local_addrs()[0].addr, json!({}), "aes-128-gcm")]
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let origin = listener().await;
        let dest: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo_server = tokio::spawn(echo(origin, 3));
        let vless = connect_vless(
            Box::new(TcpStream::connect(addrs[0].addr).await.unwrap()),
            &VlessClientConfig::new(ID.parse().unwrap()),
            dest.clone(),
        )
        .await
        .unwrap();
        let trojan = connect_trojan(
            Box::new(TcpStream::connect(addrs[1].addr).await.unwrap()),
            &TrojanClientConfig::from_password(PASSWORD),
            dest.clone(),
        )
        .await
        .unwrap();
        let shadowsocks = connect_shadowsocks(
            TcpStream::connect(addrs[2].addr).await.unwrap(),
            LegacyMethod::Aes128Gcm,
            PASSWORD,
            dest,
        )
        .await
        .unwrap();
        tokio::join!(
            round_trip(vless, b"vless", true),
            round_trip(trojan, b"trojan", true),
            round_trip(shadowsocks, b"shadowsocks", true),
        );
        echo_server.await.unwrap();
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_sniffs_decrypted_http_and_tls() {
    timeout(LIMIT, async {
        let mut config = server(json!({}));
        config["inbounds"][0]["sniffing"] =
            json!({"enabled":true, "destOverride":["http","tls"], "routeOnly":true});
        config["outbounds"] =
            json!([{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}]);
        config["routing"] = json!({"rules":[
            {"protocol":["http1"], "domain":["full:echo.test"], "outboundTag":"direct"},
            {"protocol":["tls"], "domain":[format!("full:{NAME}")], "outboundTag":"direct"}
        ]});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let proxy_addr = proxy.local_addrs()[0].addr;
        let origin = listener().await;
        let dest: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo_server = tokio::spawn(echo(origin, 2));

        let mut stream = direct(proxy_addr, dest.clone()).await;
        let http = b"GET / HTTP/1.1\r\nHost: echo.test:777\r\n\r\n";
        stream.write_all(&http[..22]).await.unwrap();
        stream.flush().await.unwrap();
        assert!(
            timeout(Duration::from_millis(20), stream.read_u8())
                .await
                .is_err()
        );
        stream.write_all(&http[22..]).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, http);

        // A TLS ClientHello record with a server-name extension. Echoing the
        // exact record also verifies that the sniffer replayed its read-ahead.
        let mut hello = vec![3, 3];
        hello.extend([0; 32]);
        hello.extend([0, 0, 2, 0x13, 1, 1, 0]);
        let name_len = u16::try_from(NAME.len()).unwrap();
        hello.extend((name_len + 9).to_be_bytes());
        hello.extend([0, 0]);
        hello.extend((name_len + 5).to_be_bytes());
        hello.extend((name_len + 3).to_be_bytes());
        hello.push(0);
        hello.extend(name_len.to_be_bytes());
        hello.extend(NAME.as_bytes());
        let hello_len = u16::try_from(hello.len()).unwrap();
        let mut record = vec![0x16, 3, 1];
        record.extend((hello_len + 4).to_be_bytes());
        record.extend([1, 0]);
        record.extend(hello_len.to_be_bytes());
        record.extend(hello);
        round_trip(direct(proxy_addr, dest).await, &record, true).await;
        echo_server.await.unwrap();
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

fn request(command: RequestCommand, destination: Destination, counter: u8, id: &str) -> Vec<u8> {
    let cmd_key = VmessUser::parse(id).unwrap().cmd_key();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let auth_id = create_auth_id(&cmd_key, i64::try_from(timestamp).unwrap(), [counter; 4]);
    let mut wire = Vec::new();
    encode_request_header(
        &RequestHeader {
            version: VMESS_VERSION,
            body_key: [counter; 16],
            body_iv: [255 - counter; 16],
            option: RequestOption::NONE,
            response_header: 0,
            security: SecurityType::Aes128Gcm,
            command,
            destination,
        },
        &cmd_key,
        &auth_id,
        &[counter; 8],
        &[],
        &mut wire,
    )
    .unwrap();
    wire
}

#[tokio::test]
async fn vmess_replays_auth_failures_and_unsupported_commands_close_only_the_session() {
    timeout(LIMIT, async {
        let mut config = server(json!({}));
        config["inbounds"][0]["sniffing"] = json!({"enabled":true});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let addr = proxy.local_addrs()[0].addr;
        let origin = listener().await;
        let dest: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let valid = request(RequestCommand::Tcp, dest.clone(), 1, ID);
        let mut connected = TcpStream::connect(addr).await.unwrap();
        connected.write_all(&valid).await.unwrap();
        let (target, _) = origin.accept().await.unwrap();
        let mut response = [0; 38];
        connected.read_exact(&mut response).await.unwrap();
        drop(connected);
        closed(target).await;

        let mut tampered = request(RequestCommand::Tcp, dest.clone(), 2, ID);
        *tampered.last_mut().unwrap() ^= 1;
        let mut udp_dest = dest.clone();
        udp_dest.network = Network::Udp;
        for rejected in [
            valid,
            tampered,
            request(RequestCommand::Tcp, dest.clone(), 3, "unknown"),
            request(RequestCommand::Udp, udp_dest, 4, ID),
            request(RequestCommand::Mux, dest.clone(), 5, ID),
        ] {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket.write_all(&rejected).await.unwrap();
            closed(socket).await;
        }
        assert!(
            timeout(Duration::from_millis(30), origin.accept())
                .await
                .is_err()
        );
        let mut wire = request(RequestCommand::Tcp, dest.clone(), 6, ID);
        let body = VmessBodyKeys::request([6; 16], [249; 16]);
        let mut writer =
            VmessBodyWriter::new(SecurityType::Aes128Gcm, RequestOption::NONE, &body).unwrap();
        writer.write_chunk(b"corrupt body", &mut wire).unwrap();
        *wire.last_mut().unwrap() ^= 1;
        let mut corrupted = TcpStream::connect(addr).await.unwrap();
        corrupted.write_all(&wire).await.unwrap();
        corrupted.read_exact(&mut response).await.unwrap();
        let (target, _) = origin.accept().await.unwrap();
        tokio::join!(closed(corrupted), closed(target));
        tokio::join!(echo(origin, 1), async {
            round_trip(direct(addr, dest).await, b"still listening", true).await;
        });
        proxy.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_optimistic_outbound_rejects_bad_response_and_times_out() {
    timeout(LIMIT, async {
        let fake = listener().await;
        let local = runtime(json!({
            "inbounds":[inbound("socks","socks")],
            "policy":{"levels":{"1":{"handshake":1,"connIdle":3}}},
            "outbounds":[outbound(fake.local_addr().unwrap(), json!({}), "auto")]
        }));
        local.start().await.unwrap();
        let addr = local.local_addrs()[0].addr;
        let dest: Destination = "127.0.0.1:12345".parse().unwrap();
        let (bad, reply) = socks(addr, dest.clone()).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        let (mut carrier, _) = fake.accept().await.unwrap();
        carrier.write_all(&[0; 18]).await.unwrap();
        closed(bad).await;

        let (stalled, reply) = socks(addr, dest.clone()).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        let (mut carrier, _) = fake.accept().await.unwrap();
        carrier.write_u8(0).await.unwrap();
        timeout(Duration::from_secs(2), closed(stalled))
            .await
            .unwrap();

        let (pending, reply) = socks(addr, dest.clone()).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        let (_carrier, _) = fake.accept().await.unwrap();
        timeout(Duration::from_secs(4), closed(pending))
            .await
            .unwrap();

        let (pending, reply) = socks(addr, dest).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        let (_carrier, _) = fake.accept().await.unwrap();
        local.shutdown().await.unwrap();
        closed(pending).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_outbound_dial_failure_and_udp_rejection() {
    timeout(LIMIT, async {
        let refused = TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let carrier = listener().await;
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let mut door = inbound("udp", "dokodemo-door");
        door["settings"] = json!({"network":"udp","address":"127.0.0.1","port":origin_addr.port()});
        let mut udp_tunnel = outbound(carrier.local_addr().unwrap(), json!({}), "auto");
        udp_tunnel["tag"] = json!("udp-tunnel");
        let local = runtime(json!({
            "inbounds":[inbound("socks","socks"), door],
            "outbounds":[outbound(refused.local_addr().unwrap(), json!({}), "auto"), udp_tunnel],
            "routing":{"rules":[{"inboundTag":["udp"],"outboundTag":"udp-tunnel"}]}
        }));
        local.start().await.unwrap();
        let addr = local.local_addrs();
        let (_, reply) = socks(addr[0].addr, origin_addr.to_string().parse().unwrap()).await;
        assert_ne!(reply, Socks5ReplyCode::Success);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(b"no UDP", addr[1].addr).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), async {
                let mut packet = [0; 16];
                tokio::select! {
                    _ = carrier.accept() => panic!("UDP dialed the TCP VMess carrier"),
                    _ = origin.recv(&mut packet) => panic!("UDP bypassed the selected outbound"),
                }
            })
            .await
            .is_err()
        );
        local.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_shutdown_cancels_handshake_and_relay() {
    timeout(LIMIT, async {
        let mut config = server(json!({}));
        config["policy"] = json!({"levels":{"0":{"handshake":1}}});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let addr = proxy.local_addrs()[0].addr;
        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled.write_u8(0).await.unwrap();
        timeout(Duration::from_secs(2), closed(stalled))
            .await
            .unwrap();
        let origin = listener().await;
        let dest = origin.local_addr().unwrap().to_string().parse().unwrap();
        let mut unfinished = TcpStream::connect(addr).await.unwrap();
        unfinished.write_u8(0).await.unwrap();
        let live = direct(addr, dest).await;
        let (target, _) = origin.accept().await.unwrap();
        // Leave the pending connection in the handler, alongside live relay.
        sleep(Duration::from_millis(20)).await;
        proxy.shutdown().await.unwrap();
        tokio::join!(closed(unfinished), closed(live), closed(target));
        TcpListener::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn vmess_validates_json_and_typed_accounts_before_bind() {
    let mut config = server(json!({}));
    for clients in [
        json!([]),
        json!([{"id":"invalid-uuid-too-long-to-be-a-short-name"}]),
    ] {
        config["inbounds"][0]["settings"]["clients"] = clients;
        assert!(Runtime::from_config_value(&ConfigValue::Json(config.clone())).is_err());
    }
    let addr = "127.0.0.1:12345".parse().unwrap();
    let mut tunnel = outbound(addr, json!({}), "auto");
    tunnel["settings"]["alterId"] = json!(64); // Removed field; Go JSON ignores it.
    runtime(json!({"outbounds":[tunnel]}));

    let mut vnext = outbound(addr, json!({}), "auto");
    vnext["settings"]["vnext"] = json!([]);
    assert!(Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds":[vnext]}))).is_err());

    let mut multiplex = outbound(addr, json!({}), "auto");
    multiplex["settings"]["multiplex"] = json!({"maxInnerConns":2});
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds":[multiplex]}))).is_err()
    );

    let value = json!({"outbounds":[outbound(addr, json!({}), "auto")]});
    let built = build_config_with_env(&ConfigValue::Json(value)).unwrap();
    let mut proto = built.config;
    let mut proxy: vmess::outbound::Config = proto.outbound[0]
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    let account = proxy.receiver.as_mut().unwrap().user.as_mut().unwrap();
    let mut decoded: vmess::Account = account.account.as_ref().unwrap().unpack().unwrap();
    decoded.security_settings.as_mut().unwrap().r#type = 5; // Removed NONE.
    account.account = Some(TypedMessage::pack(&decoded));
    proto.outbound[0].proxy_settings = Some(TypedMessage::pack(&proxy));
    assert!(Runtime::from_proto(&proto).is_err());
}
