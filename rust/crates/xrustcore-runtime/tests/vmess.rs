use std::{
    io::ErrorKind,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rcgen::{CertifiedKey, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
        copy_bidirectional,
    },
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
    socks::{
        Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, decode_udp_packet,
        encode_request, encode_udp_packet,
    },
    trojan::{TrojanClientConfig, connect_trojan},
    vless::{VlessClientConfig, connect_vless},
    vmess::{
        RequestCommand, RequestHeader, RequestOption, SecurityType, VMESS_VERSION, VmessBodyKeys,
        VmessBodyWriter, VmessClientConfig, VmessUser, connect_vmess, connect_vmess_mux,
        connect_vmess_udp, create_auth_id, encode_request_header,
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
    json!({"inbounds":[handler], "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]})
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

async fn socks_request(
    proxy: SocketAddr,
    command: SocksCommand,
    destination: Destination,
) -> (TcpStream, [u8; 10]) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(stream.read_u16().await.unwrap(), 0x0500);
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command,
            destination,
        },
        &mut request,
    )
    .unwrap();
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    (stream, reply)
}

async fn socks(proxy: SocketAddr, dest: Destination) -> (TcpStream, Socks5ReplyCode) {
    let (stream, reply) = socks_request(proxy, SocksCommand::Connect, dest).await;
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

async fn carrier_round_trip(stream: Value, secure: bool, half_close: bool, multiplex: bool) {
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
        if multiplex {
            tunnel["settings"]["multiplex"] = json!({"maxInnerConns": 4});
        }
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
            round_trip(socks_stream, &payload, half_close || multiplex),
            round_trip(http_stream, b"http client first", half_close || multiplex),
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
        carrier_round_trip(json!({"network":"raw"}), secure, true, false).await;
    }
}

#[tokio::test]
async fn vmess_websocket_tls() {
    carrier_round_trip(
        json!({"network":"ws","wsSettings":{"path":"/vmess","host":NAME}}),
        true,
        false,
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
        carrier_round_trip(stream, true, true, false).await;
    }
}

#[tokio::test]
async fn vmess_xhttp() {
    carrier_round_trip(
        json!({"network":"xhttp","xhttpSettings":{"path":"/vmess","mode":"stream-one"}}),
        false,
        true,
        false,
    )
    .await;
}

#[tokio::test]
async fn vmess_mkcp() {
    carrier_round_trip(json!({"network":"kcp"}), false, true, false).await;
}

#[tokio::test]
async fn vmess_hysteria() {
    carrier_round_trip(
        json!({"network":"hysteria","hysteriaSettings":{"version":2,"auth":PASSWORD}}),
        true,
        true,
        false,
    )
    .await;
}

#[tokio::test]
async fn vmess_mux_over_websocket_tls_xhttp_and_mkcp() {
    for (stream, secure, half_close) in [
        (
            json!({"network":"ws","wsSettings":{"path":"/vmess","host":NAME}}),
            true,
            false,
        ),
        (
            json!({"network":"xhttp","xhttpSettings":{"path":"/vmess","mode":"stream-one"}}),
            false,
            true,
        ),
        (json!({"network":"kcp"}), false, true),
    ] {
        carrier_round_trip(stream, secure, half_close, true).await;
    }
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
        let mut tunnel = outbound(remote.local_addrs()[0].addr, json!({}), "aes-128-gcm");
        tunnel["settings"]["multiplex"] = json!({"maxInnerConns": 3});
        let local = runtime(json!({
            "inbounds":[vless,trojan,shadowsocks],
            "outbounds":[tunnel]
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
            json!([{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]);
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

#[tokio::test]
async fn vmess_mux_routes_and_sniffs_each_tcp_stream() {
    timeout(LIMIT, async {
        let first = listener().await;
        let second = listener().await;
        let target = first.local_addr().unwrap();
        let other_target = second.local_addr().unwrap();
        let mut config = server(json!({}));
        config["inbounds"][0]["sniffing"] =
            json!({"enabled":true, "destOverride":["http"], "routeOnly":true});
        config["outbounds"] =
            json!([{"protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]);
        config["routing"] = json!({"rules":[
            {"inboundTag":["vmess"],"port":target.port(),"domain":["full:echo.test"],
             "protocol":["http1"],"outboundTag":"direct"},
            {"inboundTag":["vmess"],"port":other_target.port(),
             "ip":["127.0.0.1"],"outboundTag":"direct"}
        ]});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let addr = proxy.local_addrs()[0].addr;
        let mux = connect_vmess_mux(
            TcpStream::connect(addr).await.unwrap(),
            &client(ID, SecurityType::Auto),
        )
        .await
        .unwrap();
        let mut sniffed = mux
            .open_stream(target.to_string().parse().unwrap())
            .await
            .unwrap();
        let literal = mux
            .open_stream(other_target.to_string().parse().unwrap())
            .await
            .unwrap();
        let mut denied = mux
            .open_stream(target.to_string().parse().unwrap())
            .await
            .unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: echo.test:777\r\n\r\n";
        tokio::join!(
            echo(first, 1),
            echo(second, 1),
            async {
                sniffed.write_all(&request[..22]).await.unwrap();
                sniffed.flush().await.unwrap();
                assert!(
                    timeout(Duration::from_millis(20), sniffed.read_u8())
                        .await
                        .is_err()
                );
                sniffed.write_all(&request[22..]).await.unwrap();
                sniffed.shutdown().await.unwrap();
                let mut reply = Vec::new();
                sniffed.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, request);
            },
            round_trip(literal, b"other target", true),
            async {
                denied
                    .write_all(b"GET / HTTP/1.1\r\nHost: denied.test\r\n\r\n")
                    .await
                    .unwrap();
                denied.flush().await.unwrap();
                assert_eq!(
                    denied.read_u8().await.unwrap_err().kind(),
                    ErrorKind::ConnectionReset
                );
            },
        );
        assert!(!mux.is_closed());
        proxy.shutdown().await.unwrap();
        mux.shutdown().await;
        TcpListener::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

async fn forward_carrier(tap: &TcpListener, remote: SocketAddr) -> tokio::task::JoinHandle<()> {
    let (mut client, _) = tap.accept().await.unwrap();
    tokio::spawn(async move {
        let mut server = TcpStream::connect(remote).await.unwrap();
        let _ = copy_bidirectional(&mut client, &mut server).await;
    })
}

#[tokio::test]
async fn vmess_mux_reuses_carrier_until_limit_and_reconnects_after_close() {
    timeout(LIMIT, async {
        let remote = runtime(server(json!({})));
        remote.start().await.unwrap();
        let remote_addr = remote.local_addrs()[0].addr;
        let tap = listener().await;
        let mut tunnel = outbound(tap.local_addr().unwrap(), json!({}), "auto");
        tunnel["settings"]["multiplex"] = json!({"maxInnerConns": 2, "maxReuseTimes": 3});
        let local = runtime(json!({
            "inbounds":[inbound("socks","socks"), inbound("http","http")],
            "outbounds":[tunnel]
        }));
        local.start().await.unwrap();
        let addrs = local.local_addrs();
        let origin = listener().await;
        let addr = origin.local_addr().unwrap();
        let dest: Destination = addr.to_string().parse().unwrap();
        let echo_server = tokio::spawn(echo(origin, 5));
        let (first, code) = socks(addrs[0].addr, dest.clone()).await;
        assert_eq!(code, Socks5ReplyCode::Success);
        let first_carrier = forward_carrier(&tap, remote_addr).await;
        let second = http(addrs[1].addr, addr).await;
        assert!(
            timeout(Duration::from_millis(40), tap.accept())
                .await
                .is_err()
        );

        let (mut third, code) = socks(addrs[0].addr, dest.clone()).await;
        assert_eq!(code, Socks5ReplyCode::Success);
        let second_carrier = forward_carrier(&tap, remote_addr).await;
        tokio::join!(
            round_trip(first, b"first", true),
            round_trip(second, b"second", true),
            round_trip(&mut third, b"concurrency limit reached", false),
        );

        let (fourth, code) = socks(addrs[0].addr, dest.clone()).await;
        assert_eq!(code, Socks5ReplyCode::Success);
        round_trip(fourth, b"reuse after streams drain", true).await;
        assert!(
            timeout(Duration::from_millis(40), tap.accept())
                .await
                .is_err()
        );
        second_carrier.abort();
        closed(third).await;

        let (mut fifth, code) = socks(addrs[0].addr, dest).await;
        assert_eq!(code, Socks5ReplyCode::Success);
        let third_carrier = forward_carrier(&tap, remote_addr).await;
        round_trip(&mut fifth, b"after reuse limit and disconnect", false).await;
        local.shutdown().await.unwrap();
        closed(fifth).await;
        echo_server.await.unwrap();
        first_carrier.await.unwrap();
        third_carrier.await.unwrap();
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn echo_datagram(socket: &UdpSocket, payload: &[u8]) -> SocketAddr {
    let mut buffer = vec![0; 8192];
    let (size, source) = socket.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..size], payload);
    socket.send_to(&buffer[..size], source).await.unwrap();
    source
}

#[tokio::test]
async fn vmess_inbound_udp_and_xudp_use_runtime_dns_and_blackhole() {
    timeout(LIMIT, async {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let target: Destination = format!("udp:echo.test:{}", addr.port()).parse().unwrap();
        let blocked: Destination = format!("udp:{addr}").parse().unwrap();
        let mut config = server(json!({}));
        config["dns"] = json!({"hosts":{"echo.test":"127.0.0.1"}});
        config["outbounds"] = json!([{"protocol":"blackhole"},
            {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIP"}}]);
        config["routing"] = json!({"rules":[{"inboundTag":["vmess"],"network":"udp",
            "port":addr.port(),"domain":["full:echo.test"],"outboundTag":"direct"}]});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let carrier = proxy.local_addrs()[0].addr;
        let client = client(ID, SecurityType::ChaCha20Poly1305);
        let mut standalone = connect_vmess_udp(
            TcpStream::connect(carrier).await.unwrap(),
            &client,
            target.clone(),
        )
        .await
        .unwrap();
        let payload = vec![0x5a; 8000];
        standalone.send_packet(&payload).await.unwrap();
        let standalone_source = echo_datagram(&origin, &payload).await;
        assert_eq!(standalone.recv_packet().await.unwrap().unwrap(), payload);

        let mux = connect_vmess_mux(TcpStream::connect(carrier).await.unwrap(), &client)
            .await
            .unwrap();
        let flow = mux
            .open_udp_session_with_global_id(target.clone(), *b"vmessUDP")
            .await
            .unwrap();
        flow.send_to(target.clone(), b"xudp").await.unwrap();
        let mux_source = echo_datagram(&origin, b"xudp").await;
        assert_ne!(standalone_source, mux_source);
        assert_eq!(
            flow.recv_packet().await.unwrap().unwrap(),
            (blocked.clone(), b"xudp".to_vec())
        );

        flow.send_to(blocked.clone(), b"must be dropped")
            .await
            .unwrap();
        let mut denied =
            connect_vmess_udp(TcpStream::connect(carrier).await.unwrap(), &client, blocked)
                .await
                .unwrap();
        denied.send_packet(b"must also be dropped").await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), origin.recv(&mut [0; 64]))
                .await
                .is_err()
        );
        flow.send_to(target, b"same flow").await.unwrap();
        assert_eq!(echo_datagram(&origin, b"same flow").await, mux_source);
        assert_eq!(flow.recv_packet().await.unwrap().unwrap().1, b"same flow");
        proxy.shutdown().await.unwrap();
        assert!(standalone.recv_packet().await.unwrap_or_default().is_none());
        assert!(flow.recv_packet().await.unwrap_or_default().is_none());
        TcpListener::bind(carrier).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_outbound_udp_paths_and_443_policy() {
    timeout(LIMIT, async {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = origin.local_addr().unwrap();
        let mut config = server(json!({}));
        config["outbounds"][0]["settings"] = json!({
            "redirect": echo_addr.to_string(),
            "firewall": [{"action": "allow"}]
        });
        let remote = runtime(config);
        remote.start().await.unwrap();
        let remote_addr = remote.local_addrs()[0].addr;
        let mut socks = inbound("socks", "socks");
        socks["settings"] = json!({"udp":true});
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let mut door = inbound("door", "dokodemo-door");
        door["settings"] = json!({"network":"udp","address":"echo.test","port":53});
        for (settings, port, expected_source) in [
            (
                Value::Null,
                53,
                "udp:echo.test:53".parse::<Destination>().unwrap(),
            ),
            (
                Value::Null,
                1234,
                format!("udp:{echo_addr}").parse().unwrap(),
            ),
            (
                json!({"xudpMaxInnerConns":2,"xudpProxyUDP443":"allow"}),
                443,
                format!("udp:{echo_addr}").parse().unwrap(),
            ),
            (
                json!({"maxInnerConns":2,"xudpProxyUDP443":"skip"}),
                443,
                "udp:echo.test:443".parse().unwrap(),
            ),
        ] {
            let tap = if settings["xudpMaxInnerConns"].is_number() {
                Some(listener().await)
            } else {
                None
            };
            let endpoint = tap
                .as_ref()
                .map_or(remote_addr, |tap| tap.local_addr().unwrap());
            let mut tunnel = outbound(endpoint, json!({}), "auto");
            if !settings.is_null() {
                tunnel["settings"]["multiplex"] = settings;
            }
            let local = runtime(json!({
                "inbounds":[socks.clone(),door.clone()],
                "outbounds":[{"protocol":"blackhole"},tunnel],
                "routing":{"rules":[{"inboundTag":["socks","door"],"network":"udp",
                     "outboundTag":"tunnel"}]}
            }));
            local.start().await.unwrap();
            let addrs = local.local_addrs();
            let (_control, reply) = socks_request(
                addrs[0].addr,
                SocksCommand::UdpAssociate,
                format!("udp:{client_addr}").parse().unwrap(),
            )
            .await;
            let reply = decode_reply(&reply).unwrap().0;
            assert_eq!(reply.code, Socks5ReplyCode::Success);
            let relay: SocketAddr = format!("{}:{}", reply.address, reply.port).parse().unwrap();
            let target = format!("udp:echo.test:{port}").parse().unwrap();
            let mut buf = vec![0; 8192];
            let mut source = None;
            let mut carrier = None;
            for payload in [b"one".as_slice(), b"another datagram".as_slice()] {
                let mut wire = Vec::new();
                encode_udp_packet(&target, payload, &mut wire).unwrap();
                client.send_to(&wire, relay).await.unwrap();
                if carrier.is_none()
                    && let Some(tap) = &tap
                {
                    carrier = Some(forward_carrier(tap, remote_addr).await);
                }
                let peer = echo_datagram(&origin, payload).await;
                assert_eq!(*source.get_or_insert(peer), peer);
                let (size, from) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, relay);
                assert_eq!(
                    decode_udp_packet(&buf[..size]).unwrap(),
                    (expected_source.clone(), payload)
                );
            }
            client.send_to(b"dokodemo", addrs[1].addr).await.unwrap();
            echo_datagram(&origin, b"dokodemo").await;
            let (size, from) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, addrs[1].addr);
            assert_eq!(&buf[..size], b"dokodemo");
            local.shutdown().await.unwrap();
            if let Some(carrier) = carrier {
                carrier.await.unwrap();
            }
            UdpSocket::bind(addrs[1].addr).await.unwrap();
        }

        for settings in [json!({"maxInnerConns": 2}), json!({"hrayNoUdpMux": true})] {
            let tap = listener().await;
            let mut tunnel = outbound(tap.local_addr().unwrap(), json!({}), "auto");
            tunnel["settings"]["multiplex"] = settings;
            door["settings"]["port"] = json!(443);
            let local = runtime(json!({"inbounds":[door.clone()],"outbounds":[tunnel]}));
            local.start().await.unwrap();
            client
                .send_to(b"must not dial", local.local_addrs()[0].addr)
                .await
                .unwrap();
            assert!(
                timeout(Duration::from_millis(100), tap.accept())
                    .await
                    .is_err()
            );
            local.shutdown().await.unwrap();
        }
        remote.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_association_reuses_one_xudp_link_for_multiple_targets() {
    timeout(LIMIT, async {
        let remote = runtime(server(json!({})));
        remote.start().await.unwrap();
        let remote_addr = remote.local_addrs()[0].addr;

        let tap = listener().await;
        let tap_addr = tap.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let tap_accepts = Arc::clone(&accepts);
        let tap_task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = tap.accept().await else {
                    break;
                };
                tap_accepts.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut remote) = TcpStream::connect(remote_addr).await else {
                        return;
                    };
                    let _ = copy_bidirectional(&mut client, &mut remote).await;
                });
            }
        });

        let mut socks_in = inbound("socks", "socks");
        socks_in["settings"] = json!({"udp": true});
        let local = runtime(json!({
            "inbounds":[socks_in],
            "outbounds":[{"protocol":"blackhole"}, outbound(tap_addr, json!({}), "auto")],
            "routing":{"rules":[{"inboundTag":["socks"],"network":"udp","outboundTag":"tunnel"}]}
        }));
        local.start().await.unwrap();
        let proxy = local.local_addrs()[0].addr;

        let echo1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target1_addr = echo1.local_addr().unwrap();
        let target2_addr = echo2.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buffer1 = [0u8; 2048];
            let mut buffer2 = [0u8; 2048];
            loop {
                tokio::select! {
                    result = echo1.recv_from(&mut buffer1) => {
                        let Ok((size, peer)) = result else { break };
                        let _ = echo1.send_to(&buffer1[..size], peer).await;
                    }
                    result = echo2.recv_from(&mut buffer2) => {
                        let Ok((size, peer)) = result else { break };
                        let _ = echo2.send_to(&buffer2[..size], peer).await;
                    }
                }
            }
        });
        let target1: Destination = format!("udp:{target1_addr}").parse().unwrap();
        let target2: Destination = format!("udp:{target2_addr}").parse().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let (control, reply) = socks_request(
            proxy,
            SocksCommand::UdpAssociate,
            format!("udp:{client_addr}").parse().unwrap(),
        )
        .await;
        let reply = decode_reply(&reply).unwrap().0;
        assert_eq!(reply.code, Socks5ReplyCode::Success);
        let relay: SocketAddr = format!("{}:{}", reply.address, reply.port).parse().unwrap();

        let exchange = async |target: &Destination, payload: &[u8]| {
            let mut wire = Vec::new();
            encode_udp_packet(target, payload, &mut wire).unwrap();
            client.send_to(&wire, relay).await.unwrap();
            let mut buffer = [0u8; 2048];
            let (size, from) = timeout(Duration::from_secs(3), client.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, relay);
            let (source, body) = decode_udp_packet(&buffer[..size]).unwrap();
            assert_eq!(source, *target);
            assert_eq!(body, payload);
        };

        // Alternate targets in one association: the second target must switch
        // on the same XUDP link without rebinding the first association.
        exchange(&target1, b"first").await;
        exchange(&target2, b"second").await;
        exchange(&target1, b"first-again").await;
        exchange(&target2, b"second-again").await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "one SOCKS UDP association must use one outbound XUDP carrier"
        );

        drop(control);
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        tap_task.abort();
        echo_task.abort();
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
async fn vmess_replays_auth_failures_and_bad_headers_close_only_the_session() {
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
        for rejected in [
            valid,
            tampered,
            request(RequestCommand::Tcp, dest.clone(), 3, "unknown"),
        ] {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket.write_all(&rejected).await.unwrap();
            // Go's raw-TCP drainer reads its deterministic remainder before
            // closing; closing the write half lets the drain observe EOF.
            socket.shutdown().await.unwrap();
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
async fn vmess_outbound_dial_failure() {
    timeout(LIMIT, async {
        let refused = TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let local = runtime(json!({
            "inbounds":[inbound("socks","socks")],
            "outbounds":[outbound(refused.local_addr().unwrap(), json!({}), "auto")]
        }));
        local.start().await.unwrap();
        let addr = local.local_addrs();
        let (_, reply) = socks(addr[0].addr, "127.0.0.1:53".parse().unwrap()).await;
        assert_ne!(reply, Socks5ReplyCode::Success);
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
    for settings in [
        json!({"maxInnerConns":-1}),
        json!({"maxInnerConns":2,"xudpProxyUDP443":"unknown"}),
        json!({"hrayNoUdpMux":true,"xudpMaxInnerConns":1}),
    ] {
        multiplex["settings"]["multiplex"] = settings;
        assert!(
            Runtime::from_config_value(&ConfigValue::Json(json!({"outbounds":[multiplex]})))
                .is_err()
        );
    }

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

#[tokio::test]
async fn vmess_outbound_policy_idle_timeout_uses_sliding_activity() {
    timeout(LIMIT, async {
        let remote = runtime(server(json!({})));
        remote.start().await.unwrap();
        let remote_addr = remote.local_addrs()[0].addr;
        let local = runtime(json!({
            "inbounds": [inbound("socks", "socks")],
            "outbounds": [{"protocol": "blackhole"}, outbound(remote_addr, json!({}), "auto")],
            "policy": {"levels": {"1": {"connIdle": 1, "uplinkOnly": 1, "downlinkOnly": 1}}},
            "routing": {"rules": [{"inboundTag": ["socks"], "outboundTag": "tunnel"}]}
        }));
        local.start().await.unwrap();
        let proxy = local.local_addrs()[0].addr;
        let origin = listener().await;
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo_server = tokio::spawn(echo(origin, 1));
        let (mut stream, reply) = socks(proxy, target).await;
        assert_eq!(reply, Socks5ReplyCode::Success);
        for value in *b"123" {
            stream.write_all(&[value]).await.unwrap();
            stream.flush().await.unwrap();
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte[0], value);
            if value != b'3' {
                sleep(Duration::from_millis(600)).await;
            }
        }
        sleep(Duration::from_millis(1300)).await;
        timeout(Duration::from_secs(3), closed(&mut stream))
            .await
            .unwrap();
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        echo_server.abort();
    })
    .await
    .unwrap();
}
