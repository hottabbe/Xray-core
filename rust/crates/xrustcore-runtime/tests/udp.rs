use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xrustcore_config::ConfigValue;
use xrustcore_dns::wire::{Message, Record, RecordClass, RecordData};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::socks::{
    MAX_UDP_PACKET_SIZE, Socks5ReplyCode, SocksCommand, SocksReply, SocksRequest, decode_reply,
    decode_udp_packet, encode_request, encode_udp_packet,
};
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(5);
const NO_PACKET: Duration = Duration::from_millis(100);

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

fn socks_config(enabled: bool) -> Value {
    json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks",
                     "settings":{"udp":enabled}}],
        "outbounds":[{"tag":"direct","protocol":"freedom"}]
    })
}

fn dokodemo_config(network: &str, port: u16) -> Value {
    json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"tag":"door","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
                     "settings":{"network":network,"address":"127.0.0.1","port":port}}],
        "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"deny","protocol":"blackhole"}]
    })
}

fn destination(addr: SocketAddr) -> Destination {
    Destination::new(Network::Udp, addr.ip().into(), Port::new(addr.port())).unwrap()
}

async fn associate(proxy: SocketAddr, client: &str) -> (TcpStream, SocksReply) {
    timeout(LIMIT, async {
        let mut tcp = TcpStream::connect(proxy).await.unwrap();
        tcp.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        tcp.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let request = SocksRequest {
            command: SocksCommand::UdpAssociate,
            destination: client.parse().unwrap(),
        };
        let mut wire = Vec::new();
        encode_request(&request, &mut wire).unwrap();
        tcp.write_all(&wire).await.unwrap();
        let mut reply = vec![0; 4];
        tcp.read_exact(&mut reply).await.unwrap();
        let address_size = match reply[3] {
            1 => 4,
            4 => 16,
            other => panic!("unexpected relay ATYP {other}"),
        };
        reply.resize(4 + address_size + 2, 0);
        tcp.read_exact(&mut reply[4..]).await.unwrap();
        (tcp, decode_reply(&reply).unwrap().0)
    })
    .await
    .unwrap()
}

fn relay_addr(reply: SocksReply) -> SocketAddr {
    assert_eq!(reply.code, Socks5ReplyCode::Success);
    format!("{}:{}", reply.address, reply.port).parse().unwrap()
}

fn frame(target: &Destination, data: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_udp_packet(target, data, &mut wire).unwrap();
    wire
}

async fn recv(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut data = vec![0; 65_536];
    let (n, from) = timeout(LIMIT, socket.recv_from(&mut data))
        .await
        .unwrap()
        .unwrap();
    data.truncate(n);
    (data, from)
}

async fn echo_round_trip(
    client: &UdpSocket,
    relay: SocketAddr,
    target: &Destination,
    echo: &UdpSocket,
    data: &[u8],
) -> SocketAddr {
    client.send_to(&frame(target, data), relay).await.unwrap();
    let (payload, from) = recv(echo).await;
    assert_eq!(payload, data);
    echo.send_to(&payload, from).await.unwrap();
    let (packet, sender) = recv(client).await;
    assert_eq!(sender, relay);
    let (source, payload) = decode_udp_packet(&packet).unwrap();
    assert_eq!(source, destination(echo.local_addr().unwrap()));
    assert_eq!(payload, data);
    from
}

async fn expect_no_packet(socket: &UdpSocket) {
    assert!(
        timeout(NO_PACKET, socket.recv_from(&mut [0; 32]))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn socks_reuses_targets_and_isolates_associations() {
    let runtime = runtime(socks_config(true));
    runtime.start().await.unwrap();
    let proxy = runtime.local_addrs()[0].addr;
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (mut control_a, reply) = associate(proxy, "udp:0.0.0.0:0").await;
    let relay_a = relay_addr(reply);
    let (mut control_b, reply) =
        associate(proxy, &format!("udp:{}", b.local_addr().unwrap())).await;
    let relay_b = relay_addr(reply);
    assert_ne!(relay_a, relay_b);

    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = destination(echo.local_addr().unwrap());
    let target2 = destination(echo2.local_addr().unwrap());
    let mut frag = frame(&target, b"fragment");
    frag[2] = 1;
    b.send_to(&frag, relay_a).await.unwrap(); // Must not claim relay_a.
    let mut reserved = frame(&target, b"reserved");
    reserved[1] = 1;
    b.send_to(&reserved, relay_a).await.unwrap();
    let mut oversized = frame(&target, b"");
    oversized.resize(MAX_UDP_PACKET_SIZE + 1, 0);
    b.send_to(&oversized, relay_a).await.unwrap();
    a.send_to(&frame(&target, b"wrong port"), relay_b)
        .await
        .unwrap();
    expect_no_packet(&echo).await;

    let first = echo_round_trip(&a, relay_a, &target, &echo, b"first").await;
    let second = echo_round_trip(&b, relay_b, &target, &echo, b"second").await;
    assert_ne!(first, second);
    echo_round_trip(&a, relay_a, &target2, &echo2, b"other target").await;
    assert_eq!(
        echo_round_trip(&a, relay_a, &target, &echo, b"").await,
        first
    );
    b.send_to(&frame(&target, b"wrong client"), relay_a)
        .await
        .unwrap();
    expect_no_packet(&echo).await;
    echo2.send_to(b"wrong reply source", first).await.unwrap();
    expect_no_packet(&a).await;

    control_a.shutdown().await.unwrap();
    assert_eq!(
        timeout(LIMIT, control_a.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let _released = UdpSocket::bind(relay_a).await.unwrap();
    runtime.shutdown().await.unwrap();
    assert_eq!(
        timeout(LIMIT, control_b.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    UdpSocket::bind(relay_b).await.unwrap();
    TcpListener::bind(proxy).await.unwrap();
}

#[tokio::test]
async fn socks_udp_enable_idle_and_bind_failure() {
    let disabled = runtime(socks_config(false));
    disabled.start().await.unwrap();
    let (_, reply) = associate(disabled.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
    assert_eq!(reply.code, Socks5ReplyCode::CommandNotSupported);
    disabled.shutdown().await.unwrap();

    let mut config = socks_config(true);
    config["policy"] = json!({"levels":{"0":{"connIdle":1}}});
    let enabled = runtime(config.clone());
    enabled.start().await.unwrap();
    let (mut control, reply) = associate(enabled.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
    let addr = relay_addr(reply);
    assert_eq!(
        timeout(LIMIT, control.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    UdpSocket::bind(addr).await.unwrap();
    enabled.shutdown().await.unwrap();

    // A documentation-only address should not be configured on the host.
    config["inbounds"][0]["settings"]["ip"] = json!("192.0.2.1");
    let bad = runtime(config);
    bad.start().await.unwrap();
    let (_, reply) = associate(bad.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
    assert_eq!(reply.code, Socks5ReplyCode::GeneralFailure);
    bad.shutdown().await.unwrap();
}

#[tokio::test]
async fn socks_ipv6_loopback() {
    let Ok(echo) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    if TcpListener::bind("[::1]:0").await.is_err() {
        return;
    }
    let mut config = socks_config(true);
    config["inbounds"][0]["listen"] = json!("::1");
    let runtime = runtime(config);
    runtime.start().await.unwrap();
    let (_control, reply) = associate(runtime.local_addrs()[0].addr, "udp:[::]:0").await;
    let client = UdpSocket::bind("[::1]:0").await.unwrap();
    echo_round_trip(
        &client,
        relay_addr(reply),
        &destination(echo.local_addr().unwrap()),
        &echo,
        b"ipv6",
    )
    .await;
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn socks_domain_rules_and_freedom_dns() {
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let mut config = socks_config(true);
    config["dns"] = json!({"queryStrategy":"UseIPv4","servers":[{"address":"127.0.0.1","port":dns.local_addr().unwrap().port()}]});
    config["outbounds"] = json!([
        {"tag":"deny","protocol":"blackhole"},
        {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}},
        {"tag":"local","protocol":"freedom"},
    ]);
    config["routing"] = json!({"domainStrategy":"IPOnDemand","rules":[
        {"network":"udp","inboundTag":["socks"],"domain":["full:localhost"],"port":port,"outboundTag":"local"},
        {"network":"udp","inboundTag":["socks"],"domain":["domain:okay.test"],"ip":["127.0.0.0/8"],"port":port,"outboundTag":"direct"}
    ]});
    let runtime = runtime(config);
    runtime.start().await.unwrap();
    let (_control, reply) = associate(runtime.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
    let relay = relay_addr(reply);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Destination::new(
        Network::Udp,
        Address::Domain("echo.okay.test".into()),
        Port::new(port),
    )
    .unwrap();
    let mock = async {
        let (wire, peer) = recv(&dns).await;
        let mut message = Message::parse(&wire).unwrap();
        assert_eq!(message.questions[0].name.as_str(), "echo.okay.test.");
        message.header.flags |= 0x8000;
        message.answers.push(Record {
            name: message.questions[0].name.clone(),
            class: RecordClass::IN,
            ttl: 60,
            data: RecordData::A(Ipv4Addr::LOCALHOST),
        });
        dns.send_to(&message.to_bytes().unwrap(), peer)
            .await
            .unwrap();
    };
    tokio::join!(
        echo_round_trip(&client, relay, &target, &echo, b"domain"),
        mock
    );

    // Resolve localhost using the system resolver, binding the echo to the same
    // first available address family (UDP connect cannot probe service liveness).
    let local = tokio::net::lookup_host(("localhost", 0))
        .await
        .unwrap()
        .next()
        .unwrap();
    let echo_v6 = if local.is_ipv6() {
        UdpSocket::bind(SocketAddr::new(local.ip(), port))
            .await
            .ok()
    } else {
        None
    };
    echo_round_trip(
        &client,
        relay,
        &format!("udp:localhost:{port}").parse().unwrap(),
        echo_v6.as_ref().unwrap_or(&echo),
        b"localhost",
    )
    .await;

    let denied = destination(echo.local_addr().unwrap());
    client
        .send_to(&frame(&denied, b"denied"), relay)
        .await
        .unwrap();
    expect_no_packet(&echo).await;
    expect_no_packet(&client).await;
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn freedom_redirect_applies_after_udp_routing() {
    let requested = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = destination(requested.local_addr().unwrap());
    let mut config = socks_config(true);
    config["outbounds"] = json!([
        {"tag":"deny","protocol":"blackhole"},
        {"tag":"direct","protocol":"freedom","settings":{"redirect":echo.local_addr().unwrap().to_string()}}
    ]);
    config["routing"] = json!({"rules":[
        {"network":"udp","port":target.port.get(),"outboundTag":"direct"}
    ]});
    let runtime = runtime(config);
    runtime.start().await.unwrap();
    let (_control, reply) = associate(runtime.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    echo_round_trip(&client, relay_addr(reply), &target, &echo, b"redirect").await;
    expect_no_packet(&requested).await;
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn dokodemo_tcp_routing_and_half_close() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let mut config = dokodemo_config("tcp", port);
    let mut denied = config["inbounds"][0].clone();
    denied["tag"] = json!("denied");
    config["inbounds"].as_array_mut().unwrap().push(denied);
    config["routing"] = json!({"rules":[
        {"network":"tcp","inboundTag":["denied"],"port":port,"outboundTag":"deny"}
    ]});
    let runtime = runtime(config);
    runtime.start().await.unwrap();
    let addrs = runtime.local_addrs();
    timeout(LIMIT, async {
        let client = async {
            let mut socket = TcpStream::connect(addrs[0].addr).await.unwrap();
            socket.write_all(b"half close").await.unwrap();
            socket.shutdown().await.unwrap();
            let mut reply = Vec::new();
            socket.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"half close");
        };
        let server = async {
            let (mut socket, _) = echo.accept().await.unwrap();
            let mut data = Vec::new();
            socket.read_to_end(&mut data).await.unwrap();
            socket.write_all(&data).await.unwrap();
        };
        tokio::join!(client, server);
        let mut denied = TcpStream::connect(addrs[1].addr).await.unwrap();
        assert_eq!(denied.read(&mut [0]).await.unwrap(), 0);
        assert!(timeout(NO_PACKET, echo.accept()).await.is_err());
    })
    .await
    .unwrap();
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn dokodemo_mixed_udp_sessions_expire_and_release_ports() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = dokodemo_config("tcp,udp", echo.local_addr().unwrap().port());
    config["policy"] = json!({"levels":{"0":{"connIdle":1}}});
    let runtime = runtime(config);
    runtime.start().await.unwrap();
    let addrs = runtime.local_addrs();
    assert_eq!(addrs.len(), 2);
    assert_eq!(addrs[0].network, Network::Tcp);
    assert_eq!(addrs[1].network, Network::Udp);
    assert_eq!(addrs[0].addr, addrs[1].addr);
    let addr = addrs[1].addr;

    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let exchange = async |client: &UdpSocket, data: &[u8]| {
        client.send_to(data, addr).await.unwrap();
        let (payload, from) = recv(&echo).await;
        assert_eq!(payload, data);
        echo.send_to(&payload, from).await.unwrap();
        assert_eq!(recv(client).await, (payload, addr));
        from
    };
    let first = exchange(&a, b"a").await;
    let second = exchange(&b, b"b").await;
    assert_ne!(first, second);
    assert_eq!(exchange(&a, b"c").await, first);
    assert!(UdpSocket::bind(first).await.is_err());

    // Wait for the worker to release its upstream port, then reserve that
    // port to ensure the next datagram starts a fresh session.
    let _reserved = timeout(LIMIT, async {
        loop {
            if let Ok(socket) = UdpSocket::bind(first).await {
                break socket;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_ne!(exchange(&a, b"d").await, first);
    runtime.shutdown().await.unwrap();
    UdpSocket::bind(addr).await.unwrap();
    TcpListener::bind(addr).await.unwrap();
}

#[tokio::test]
async fn dokodemo_udp_blackhole_vless_rejection_and_bind_rollback() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = dokodemo_config("udp", echo.local_addr().unwrap().port());
    for (outbound, tag) in [("blackhole", "deny"), ("vless", "vless")] {
        if outbound == "vless" {
            config["outbounds"].as_array_mut().unwrap().push(json!({
                "tag":"vless","protocol":"vless","settings":{
                    "address":"127.0.0.1","port":upstream.local_addr().unwrap().port(),
                    "id":"a0950c6e-08d8-450b-87ab-9c44d89851de","encryption":"none"
                }
            }));
        }
        config["routing"] =
            json!({"rules":[{"network":"udp","inboundTag":["door"],"outboundTag":tag}]});
        let runtime = runtime(config.clone());
        runtime.start().await.unwrap();
        let bound = runtime.local_addrs();
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].network, Network::Udp);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"drop", bound[0].addr).await.unwrap();
        expect_no_packet(&echo).await;
        expect_no_packet(&client).await;
        assert!(timeout(NO_PACKET, upstream.accept()).await.is_err());
        runtime.shutdown().await.unwrap();
    }

    let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = occupied.local_addr().unwrap();
    config["inbounds"][0]["port"] = json!(addr.port());
    config["inbounds"][0]["settings"]["network"] = json!("tcp,udp");
    let runtime = runtime(config);
    let error = runtime.start().await.unwrap_err().to_string();
    assert!(error.contains("could not bind udp:"), "{error}");
    assert!(runtime.local_addrs().is_empty());
    TcpListener::bind(addr).await.unwrap();
}

#[test]
fn invalid_dokodemo_settings_fail_before_start() {
    let base = dokodemo_config("udp", 1234);
    for (field, value, message) in [
        ("followRedirect", json!(true), "followRedirect"),
        ("portMap", json!({"1000":"127.0.0.1:1234"}), "portMap"),
        (
            "network",
            json!([]),
            "dokodemo requires at least one network",
        ),
        ("network", json!("quic"), "unsupported dokodemo network"),
        (
            "address",
            Value::Null,
            "missing dokodemo destination address",
        ),
        (
            "port",
            json!(0),
            "dokodemo destination port must be nonzero",
        ),
    ] {
        let mut config = base.clone();
        config["inbounds"][0]["settings"][field] = value;
        let error = Runtime::from_config_value(&ConfigValue::Json(config))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(message), "{error}");
    }
}
