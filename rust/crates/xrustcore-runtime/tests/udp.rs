use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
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
const VLESS_ID: &str = "a0950c6e-08d8-450b-87ab-9c44d89851de";

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

fn socks_config(enabled: bool) -> Value {
    json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks",
                     "settings":{"udp":enabled}}],
        "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
    })
}

fn dokodemo_config(network: &str, port: u16) -> Value {
    json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"tag":"door","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door",
                     "settings":{"network":network,"address":"127.0.0.1","port":port}}],
        "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}},{"tag":"deny","protocol":"blackhole"}]
    })
}

fn vless_server() -> Value {
    json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"tag":"remote","listen":"127.0.0.1","port":0,"protocol":"vless",
                     "settings":{"clients":[{"id":VLESS_ID}],"decryption":"none"}}],
        "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
    })
}

fn vless_tunnel(peer: SocketAddr, mux: Value) -> Value {
    json!({"tag":"tunnel","protocol":"vless","settings":{
        "address":"127.0.0.1","port":peer.port(),"id":VLESS_ID,"encryption":"none","multiplex":mux
    }})
}

async fn observe_carriers(
    remote: SocketAddr,
) -> (SocketAddr, mpsc::Receiver<()>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (observed, accepts) = mpsc::channel(8);
    let relay = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = connections.join_next() => {}
                accepted = listener.accept() => {
                    let (mut client, _) = accepted.unwrap();
                    observed.send(()).await.unwrap();
                    connections.spawn(async move {
                        let mut server = TcpStream::connect(remote).await.unwrap();
                        let _ = copy_bidirectional(&mut client, &mut server).await;
                    });
                }
            }
        }
    });
    (addr, accepts, relay)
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
    config["dns"] = json!({"queryStrategy":"UseIPv4","servers":[format!("udp+local://{}", dns.local_addr().unwrap())]});
    config["outbounds"] = json!([
        {"tag":"deny","protocol":"blackhole"},
        {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}},
        {"tag":"local","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}},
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
    let local = xrustcore_net::system_lookup("localhost", 0)
        .await
        .unwrap()
        .into_iter()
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
        {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"redirect":echo.local_addr().unwrap().to_string()}}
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
async fn dokodemo_udp_blackhole_and_bind_rollback() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = dokodemo_config("udp", echo.local_addr().unwrap().port());
    config["routing"] =
        json!({"rules":[{"network":"udp","inboundTag":["door"],"outboundTag":"deny"}]});
    let proxy = runtime(config.clone());
    proxy.start().await.unwrap();
    let bound = proxy.local_addrs();
    assert_eq!(bound.len(), 1);
    assert_eq!(bound[0].network, Network::Udp);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"drop", bound[0].addr).await.unwrap();
    expect_no_packet(&echo).await;
    expect_no_packet(&client).await;
    proxy.shutdown().await.unwrap();

    // Reserve one numeric port for both TCP and UDP so the runtime can bind
    // TCP successfully and then deterministically fail on the occupied UDP
    // socket, regardless of what other tests/processes hold in ephemeral space.
    let (reserved_tcp, occupied) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        match UdpSocket::bind(tcp.local_addr().unwrap()).await {
            Ok(udp) => break (tcp, udp),
            Err(error) if error.kind() == ErrorKind::AddrInUse => continue,
            Err(error) => panic!("test UDP bind failed: {error}"),
        }
    };
    let addr = occupied.local_addr().unwrap();
    config["inbounds"][0]["port"] = json!(addr.port());
    config["inbounds"][0]["settings"]["network"] = json!("tcp,udp");
    let runtime = runtime(config);
    drop(reserved_tcp);
    let error = runtime.start().await.unwrap_err().to_string();
    assert!(error.contains("could not bind udp:"), "{error}");
    assert!(runtime.local_addrs().is_empty());
    TcpListener::bind(addr).await.unwrap();
}

#[test]
fn invalid_dokodemo_settings_fail_before_start() {
    let base = dokodemo_config("udp", 1234);
    for (field, value, message) in [
        (
            "network",
            json!([]),
            "dokodemo requires at least one network",
        ),
        ("network", json!("quic"), "unsupported dokodemo network"),
        ("portMap", json!({"1000":"::1:1234"}), "invalid portMap"),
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

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn dokodemo_udp_port_map_defaults_and_original_without_follow_redirect() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reserved = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bound = reserved.local_addr().unwrap();
        let mut config = dokodemo_config("udp", 0);
        let door = &mut config["inbounds"][0];
        door["port"] = json!(bound.port());
        door["settings"] = json!({
            "network":"udp","port":0,
            "portMap":{bound.port().to_string():format!(":{}", echo.local_addr().unwrap().port())}
        });
        door["streamSettings"] = json!({
            "sockopt":{"receiveOriginalDestAddress":true},
            "finalmask":{"udp":[{"type":"header-custom","settings":{
                "client":[{"type":"str","packet":"query"}],
                "server":[{"type":"str","packet":"reply"}]
            }}]}
        });
        let runtime = runtime(config);
        drop(reserved);
        runtime.start().await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"queryping", bound).await.unwrap();
        let (payload, peer) = recv(&echo).await;
        assert_eq!(payload, b"ping");
        echo.send_to(b"pong", peer).await.unwrap();
        assert_eq!(recv(&client).await, (b"replypong".to_vec(), bound));
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_xudp_and_tcp_share_carrier_with_routing_and_reuse_limit() {
    timeout(LIMIT, async {
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ip = destination(udp_echo.local_addr().unwrap());
        let domain: Destination = format!("udp:echo.test:{}", ip.port).parse().unwrap();
        let blocked: Destination = format!("udp:blocked.test:{}", ip.port).parse().unwrap();
        let mut server = vless_server();
        server["dns"] = json!({"hosts":{"echo.test":"127.0.0.1","blocked.test":"127.0.0.1"}});
        server["outbounds"][0]["settings"]["domainStrategy"] = json!("ForceIPv4");
        server["outbounds"].as_array_mut().unwrap().push(json!({"tag":"deny","protocol":"blackhole"}));
        server["routing"] = json!({"rules":[
            {"inboundTag":["remote"],"network":"udp","domain":["full:blocked.test"],"outboundTag":"deny"}
        ]});
        let server = runtime(server);
        server.start().await.unwrap();
        let (peer, mut accepts, relay) = observe_carriers(server.local_addrs()[0].addr).await;
        let mut config = socks_config(true);
        config["outbounds"] = json!([{"tag":"deny","protocol":"blackhole"},
            vless_tunnel(peer, json!({"maxInnerConns":8,"maxReuseTimes":3}))]);
        config["routing"] = json!({"rules":[
            {"inboundTag":["socks"],"network":"udp","domain":["full:echo.test","full:blocked.test"],"port":ip.port.get(),"outboundTag":"tunnel"},
            {"inboundTag":["socks"],"network":"udp","ip":["127.0.0.1"],"port":ip.port.get(),"outboundTag":"tunnel"},
            {"inboundTag":["socks"],"network":"tcp","outboundTag":"tunnel"}
        ]});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let socks = proxy.local_addrs()[0].addr;
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut tcp = TcpStream::connect(socks).await.unwrap();
        tcp.write_all(&[5, 1, 0]).await.unwrap();
        assert_eq!(tcp.read_u16().await.unwrap(), 0x0500);
        let mut wire = Vec::new();
        encode_request(&SocksRequest {
            command: SocksCommand::Connect,
            destination: tcp_echo.local_addr().unwrap().to_string().parse().unwrap(),
        }, &mut wire).unwrap();
        tcp.write_all(&wire).await.unwrap();
        tcp.read_exact(&mut [0; 10]).await.unwrap();
        let (mut tcp_target, _) = tcp_echo.accept().await.unwrap();

        let (_a, reply_a) = associate(socks, "udp:0.0.0.0:0").await;
        let (_b, reply_b) = associate(socks, "udp:0.0.0.0:0").await;
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let from_a = echo_round_trip(&a, relay_addr(reply_a.clone()), &domain, &udp_echo, b"one").await;
        let from_b = echo_round_trip(&b, relay_addr(reply_b), &ip, &udp_echo, b"two").await;
        assert_ne!(from_a, from_b);
        assert_eq!(echo_round_trip(&a, relay_addr(reply_a.clone()), &domain, &udp_echo, b"three").await, from_a);
        tcp.write_u8(42).await.unwrap();
        assert_eq!(tcp_target.read_u8().await.unwrap(), 42);
        tcp_target.write_u8(43).await.unwrap();
        assert_eq!(tcp.read_u8().await.unwrap(), 43);
        assert_eq!(accepts.recv().await, Some(()));
        assert!(timeout(NO_PACKET, accepts.recv()).await.is_err());

        // One association reuses one outbound link, so a new association is
        // the fourth admission and rolls over to a new carrier. Remote
        // blackhole drops its routed datagram without affecting older flows.
        let (_c, reply_c) = associate(socks, "udp:0.0.0.0:0").await;
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(&frame(&blocked, b"drop"), relay_addr(reply_c)).await.unwrap();
        assert_eq!(accepts.recv().await, Some(()));
        expect_no_packet(&udp_echo).await;
        expect_no_packet(&c).await;
        expect_no_packet(&a).await;
        echo_round_trip(&a, relay_addr(reply_a), &domain, &udp_echo, b"still alive").await;
        proxy.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        relay.abort();
        let _ = relay.await;
    }).await.unwrap();
}

#[tokio::test]
async fn dokodemo_uses_dedicated_xudp_pool_and_reconnects() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = runtime(vless_server());
        server.start().await.unwrap();
        let server_addr = server.local_addrs()[0].addr;
        let (peer, mut accepts, relay) = observe_carriers(server_addr).await;
        let mut config = dokodemo_config("udp", echo.local_addr().unwrap().port());
        config["outbounds"] = json!([vless_tunnel(
            peer,
            json!({"xudpMaxInnerConns":1,"xudpMaxReuseTimes":2})
        )]);
        config["policy"] = json!({"levels":{"0":{"connIdle":1}}});
        let proxy = runtime(config);
        proxy.start().await.unwrap();
        let door = proxy.local_addrs()[0].addr;
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exchange = async |client: &UdpSocket, payload: &[u8]| {
            client.send_to(payload, door).await.unwrap();
            let (packet, source) = recv(&echo).await;
            assert_eq!(packet, payload);
            echo.send_to(&packet, source).await.unwrap();
            assert_eq!(recv(client).await, (packet, door));
            source
        };
        let first = exchange(&a, b"a").await;
        assert_eq!(accepts.recv().await, Some(()));
        let second = exchange(&b, b"b").await;
        assert_ne!(first, second);
        assert_eq!(accepts.recv().await, Some(()));
        assert_eq!(exchange(&a, b"reuse").await, first);
        assert!(timeout(NO_PACKET, accepts.recv()).await.is_err());

        server.shutdown().await.unwrap();
        let mut replacement = vless_server();
        replacement["inbounds"][0]["port"] = json!(server_addr.port());
        let replacement = runtime(replacement);
        replacement.start().await.unwrap();
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        exchange(&c, b"after shutdown").await;
        assert_eq!(accepts.recv().await, Some(()));
        relay.abort();
        let _ = relay.await;
        proxy.shutdown().await.unwrap();
        replacement.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_udp443_policy_and_standalone_fallback_preserve_selected_outbound() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let mut server = vless_server();
        server["outbounds"][0]["settings"]["redirect"] = json!(echo_addr.to_string());
        let server = runtime(server);
        server.start().await.unwrap();
        let (peer, mut accepts, relay) = observe_carriers(server.local_addrs()[0].addr).await;
        // Use the remote Freedom redirect so the test needs no bind on :443.
        for (mux, port, allowed, multiplexed) in [
            (json!({"maxInnerConns":4}), 443, false, false),
            (json!({"hrayNoUdpMux":true}), 443, false, false),
            (
                json!({"xudpMaxInnerConns":4,"xudpProxyUDP443":"allow"}),
                443,
                true,
                true,
            ),
            (
                json!({"maxInnerConns":4,"xudpProxyUDP443":"skip"}),
                443,
                true,
                false,
            ),
            (
                json!({"maxInnerConns":4,"hrayNoUdpMux":true,"xudpProxyUDP443":"allow"}),
                443,
                true,
                false,
            ),
            (
                json!({"maxInnerConns":4,"hrayNoUdpMux":true}),
                444,
                true,
                false,
            ),
            (Value::Null, 443, true, false),
            (json!({"xudpProxyUDP443":"reject"}), 443, true, false),
        ] {
            let mut config = socks_config(true);
            config["outbounds"] = json!([vless_tunnel(peer, mux)]);
            let proxy = runtime(config);
            proxy.start().await.unwrap();
            let (_control, reply) = associate(proxy.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target: Destination = format!("udp:loopback.test:{port}").parse().unwrap();
            client
                .send_to(&frame(&target, b"udp policy"), relay_addr(reply))
                .await
                .unwrap();
            if allowed {
                let (payload, from) = recv(&echo).await;
                let mut wire = vec![0; 8193];
                wire.fill(1);
                // Oversized downlink must not truncate into a successful packet.
                echo.send_to(&wire, from).await.unwrap();
                echo.send_to(&payload, from).await.unwrap();
                let (wire, _) = recv(&client).await;
                let (source, response) = decode_udp_packet(&wire).unwrap();
                assert_eq!(
                    source,
                    if multiplexed || port != 443 {
                        destination(echo_addr)
                    } else {
                        target
                    }
                );
                assert_eq!(response, b"udp policy");
                assert_eq!(accepts.recv().await, Some(()));
            } else {
                expect_no_packet(&echo).await;
                expect_no_packet(&client).await;
                assert!(timeout(NO_PACKET, accepts.recv()).await.is_err());
            }
            proxy.shutdown().await.unwrap();
        }
        server.shutdown().await.unwrap();
        relay.abort();
        let _ = relay.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks5_outbound_udp_associate_reuses_session_and_changes_targets() {
    timeout(LIMIT, async {
        let upstream = runtime(socks_config(true));
        upstream.start().await.unwrap();
        let upstream_addr = upstream.local_addrs()[0].addr;

        let mut local_config = socks_config(true);
        local_config["outbounds"] = json!([{
            "tag": "socks-out",
            "protocol": "socks",
            "settings": {"address": "127.0.0.1", "port": upstream_addr.port()}
        }]);
        let local = runtime(local_config);
        local.start().await.unwrap();
        let (mut control, reply) = associate(local.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
        let relay = relay_addr(reply);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let echo_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_a = destination(echo_a.local_addr().unwrap());
        let target_b = destination(echo_b.local_addr().unwrap());
        echo_round_trip(&client, relay, &target_a, &echo_a, b"first target").await;
        echo_round_trip(&client, relay, &target_b, &echo_b, b"second target").await;
        echo_round_trip(&client, relay, &target_a, &echo_a, b"first again").await;

        control.shutdown().await.unwrap();
        local.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        UdpSocket::bind(upstream_addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn finalmask_mkcp_vless_udp_with_noise_salamander_and_remote_hop() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = destination(echo.local_addr().unwrap());
        let mut server = vless_server();
        let masks = json!([
            {"type":"noise","settings":{"noise":[{"type":"exp","packet":"<b 0xaaff><rd 8><c>"}]}},
            {"type":"salamander","settings":{"password":"loopback-salamander"}},
            {"type":"mkcp-legacy","settings":{"header":"srtp"}}
        ]);
        server["inbounds"][0]["streamSettings"] = json!({"network":"mkcp","udpMasks":masks});
        let server = runtime(server);
        server.start().await.unwrap();
        let carrier = server.local_addrs()[0].addr;
        // The configured port is occupied by a socket that never replies.
        // A successful handshake proves hop chose the real mKCP endpoint.
        let decoy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut tunnel = vless_tunnel(decoy.local_addr().unwrap(), Value::Null);
        tunnel["streamSettings"] = json!({
            "network":"mkcp", "finalmask":{"udp":masks},
            "udpMasks":[{"type":"udphop","settings":{
                "mode":"perConnRemote", "remoteIPs":["127.0.0.1"],
                "remotePorts":carrier.port()
            }}]
        });
        let mut config = socks_config(true);
        config["outbounds"] = json!([tunnel]);
        let proxy = runtime(config.clone());
        proxy.start().await.unwrap();
        let (_control, reply) = associate(proxy.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        echo_round_trip(&client, relay_addr(reply), &target, &echo, b"masked mKCP").await;
        expect_no_packet(&decoy).await;
        proxy.shutdown().await.unwrap();

        config["outbounds"][0]["streamSettings"]["finalmask"]["udp"][1]["settings"]["password"] =
            json!("different-password");
        let wrong = runtime(config);
        wrong.start().await.unwrap();
        let (_control, reply) = associate(wrong.local_addrs()[0].addr, "udp:0.0.0.0:0").await;
        client
            .send_to(&frame(&target, b"wrong password"), relay_addr(reply))
            .await
            .unwrap();
        expect_no_packet(&echo).await;
        expect_no_packet(&client).await;
        wrong.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        UdpSocket::bind(carrier).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn finalmask_raw_udp_dokodemo_and_freedom() {
    timeout(LIMIT, async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut remote = dokodemo_config("udp", echo.local_addr().unwrap().port());
        let masks = json!([
            {"type":"filter","settings":{"allowedSourceIPs":["127.0.0.1/32"]}},
            {"type":"header-custom","settings":{"client":[{"type":"str","packet":"query"}],
                                               "server":[{"type":"str","packet":"reply"}]}}
        ]);
        remote["inbounds"][0]["streamSettings"] = json!({"udpMasks":masks});
        let remote = runtime(remote);
        remote.start().await.unwrap();
        let remote_addr = remote.local_addrs()[0].addr;
        let mut local = dokodemo_config("udp", remote_addr.port());
        local["outbounds"][0]["streamSettings"] = json!({"finalmask":{"udp":masks}});
        let local = runtime(local);
        local.start().await.unwrap();
        let local_addr = local.local_addrs()[0].addr;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blocked = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        blocked.send_to(b"queryblocked", remote_addr).await.unwrap();
        client.send_to(b"wrong prefix", remote_addr).await.unwrap();
        expect_no_packet(&echo).await;
        client.send_to(b"raw datagram", local_addr).await.unwrap();
        let (payload, peer) = recv(&echo).await;
        assert_eq!(payload, b"raw datagram");
        echo.send_to(&payload, peer).await.unwrap();
        assert_eq!(recv(&client).await, (payload, local_addr));
        local.shutdown().await.unwrap();
        remote.shutdown().await.unwrap();
        UdpSocket::bind(local_addr).await.unwrap();
        UdpSocket::bind(remote_addr).await.unwrap();
    })
    .await
    .unwrap();
}
