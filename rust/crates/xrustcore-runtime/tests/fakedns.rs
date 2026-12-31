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
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_dns::wire::{Header, Message, RCode, Record, RecordClass, RecordData, RecordType};
use xrustcore_net::Network;
use xrustcore_proto::{TypedMessage, xray::app::dns::fakedns::FakeDnsPool};
use xrustcore_runtime::{Runtime, RuntimeError};

const LIMIT: Duration = Duration::from_secs(5);

fn config() -> Value {
    json!({
        "log":{"loglevel":"none"},
        "dns":{"servers":["fakedns"]},
        "inbounds":[{
            "tag":"queries","protocol":"dokodemo-door","listen":"127.0.0.1","port":0,
            "settings":{"network":"tcp,udp","address":"192.0.2.53","port":53}
        }],
        "outbounds":[
            {"tag":"deny","protocol":"blackhole"},
            {"tag":"dns","protocol":"dns","settings":{"rules":[{"qType":12,"action":"hijack"}]}}
        ],
        "routing":{"rules":[{"inboundTag":["queries"],"outboundTag":"dns"}]}
    })
}

async fn start(value: Value) -> Runtime {
    let runtime = Runtime::from_config_value(&ConfigValue::Json(value)).unwrap();
    runtime.start().await.unwrap();
    runtime
}

fn inbound(runtime: &Runtime, tag: &str, network: Network) -> SocketAddr {
    runtime
        .local_addrs()
        .into_iter()
        .find(|bound| bound.tag == tag && bound.network == network)
        .unwrap()
        .addr
}

async fn udp(addr: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(addr).await.unwrap();
    socket
}

async fn query(socket: &UdpSocket, name: &str, qtype: RecordType) -> Message {
    let mut request = Message::query(name, qtype).unwrap();
    request.header.id = 42;
    socket.send(&request.to_bytes().unwrap()).await.unwrap();
    let mut buf = [0; 512];
    let size = timeout(LIMIT, socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let response = Message::parse(&buf[..size]).unwrap();
    assert_eq!(request.header.id, response.header.id);
    assert_eq!(request.questions, response.questions);
    assert!(response.header.is_response());
    response
}

fn v4_reverse(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

fn ipv4(response: &Message) -> Ipv4Addr {
    assert_eq!(response.rcode(), RCode::NO_ERROR);
    let record = &response.answers[0];
    assert_eq!(record.ttl, 1);
    let RecordData::A(ip) = record.data else {
        panic!("expected A, got {record:?}");
    };
    ip
}

#[tokio::test]
async fn dns_outbound_allocates_all_matching_pools_and_answers_reverse_queries() {
    let mut value = config();
    value["fakeDns"] = json!([
        {"ipPool":"198.18.0.0/24","poolSize":2},
        {"ipPool":"203.0.113.0/24","poolSize":2},
        {"ipPool":"2001:2::/48","poolSize":2}
    ]);
    let runtime = start(value).await;
    let socket = udp(inbound(&runtime, "queries", Network::Udp)).await;
    let response = query(&socket, "First.Test", RecordType::A).await;
    let first = ipv4(&response);
    assert_eq!(&first.octets()[..3], &[198, 18, 0]);
    assert_eq!(response.answers.len(), 2);
    assert_eq!(response.answers[1].ttl, 1);
    assert!(
        matches!(response.answers[1].data, RecordData::A(ip) if ip.octets()[..3] == [203, 0, 113])
    );

    // Exercise DNS TCP framing for AAAA using the same instance and holder.
    let mut request = Message::query("first.test", RecordType::AAAA).unwrap();
    request.header.id = 43;
    let request = request.to_bytes().unwrap();
    let response = timeout(LIMIT, async {
        let mut stream = TcpStream::connect(inbound(&runtime, "queries", Network::Tcp))
            .await
            .unwrap();
        stream.write_u16(request.len() as u16).await.unwrap();
        stream.write_all(&request).await.unwrap();
        let mut wire = vec![0; usize::from(stream.read_u16().await.unwrap())];
        stream.read_exact(&mut wire).await.unwrap();
        Message::parse(&wire).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(response.header.id, 43);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].ttl, 1);
    let RecordData::Aaaa(ipv6) = response.answers[0].data else {
        panic!("expected AAAA");
    };
    assert_eq!(ipv6.segments()[..3], [0x2001, 2, 0]);
    let mut reverse = String::new();
    for nibble in format!("{:032x}", u128::from(ipv6)).chars().rev() {
        reverse.push(nibble);
        reverse.push('.');
    }
    reverse.push_str("ip6.arpa");
    for name in [v4_reverse(first), reverse] {
        let ptr = query(&socket, &name, RecordType::PTR).await;
        assert_eq!(ptr.rcode(), RCode::NO_ERROR);
        assert_eq!(ptr.answers[0].ttl, 1);
        assert_eq!(
            ptr.answers[0].data,
            RecordData::Ptr("first.test".parse().unwrap())
        );
    }

    let second = ipv4(&query(&socket, "second.test", RecordType::A).await);
    // Reverse reads refresh LRU, so third evicts second. Its address may be
    // reassigned immediately; either way it must no longer map to second.
    query(&socket, &v4_reverse(first), RecordType::PTR).await;
    let third = ipv4(&query(&socket, "third.test", RecordType::A).await);
    let stale = query(&socket, &v4_reverse(second), RecordType::PTR).await;
    if second == third {
        assert_eq!(
            stale.answers[0].data,
            RecordData::Ptr("third.test".parse().unwrap())
        );
    } else {
        assert_eq!(stale.rcode(), RCode::NX_DOMAIN);
    }
    // A cached, evicted answer would fail to restore second's mapping.
    let reallocated = ipv4(&query(&socket, "second.test", RecordType::A).await);
    assert_eq!(
        query(&socket, &v4_reverse(reallocated), RecordType::PTR)
            .await
            .answers[0]
            .data,
        RecordData::Ptr("second.test".parse().unwrap())
    );
    assert_eq!(
        query(&socket, "1.2.0.192.in-addr.arpa", RecordType::PTR)
            .await
            .rcode(),
        RCode::NX_DOMAIN
    );
    let txt = query(&socket, "first.test", RecordType::TXT).await;
    assert_eq!(txt.rcode(), RCode::NO_ERROR);
    assert!(txt.answers.is_empty());
    runtime.shutdown().await.unwrap();
    assert!(runtime.local_addrs().is_empty());
}

#[tokio::test]
async fn defaults_and_nameserver_family_restrictions() {
    let mut value = config();
    value["dns"]["queryStrategy"] = json!("UseIPv6");
    value["dns"]["servers"] = json!([{"address":"FAKEDNS","disableCache":false}]);
    let runtime = start(value).await;
    let socket = udp(inbound(&runtime, "queries", Network::Udp)).await;
    let a = query(&socket, "default.test", RecordType::A).await;
    assert_eq!(a.rcode(), RCode::NO_ERROR);
    assert!(a.answers.is_empty());
    let aaaa = query(&socket, "default.test", RecordType::AAAA).await;
    assert!(
        matches!(aaaa.answers[0].data, RecordData::Aaaa(ip) if ip.segments()[..3] == [0x2001, 2, 0])
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn fake_dns_holders_are_instance_local_and_rebuilt_on_restart() {
    let mut value = config();
    value["fakeDns"] = json!({"ipPool":"198.18.0.9/32","poolSize":1});
    let first = start(value.clone()).await;
    let second = start(value.clone()).await;
    let a = udp(inbound(&first, "queries", Network::Udp)).await;
    let b = udp(inbound(&second, "queries", Network::Udp)).await;
    let ip = ipv4(&query(&a, "first.test", RecordType::A).await);
    let reverse = v4_reverse(ip);
    assert_eq!(
        query(&b, &reverse, RecordType::PTR).await.rcode(),
        RCode::NX_DOMAIN
    );
    assert_eq!(ipv4(&query(&b, "second.test", RecordType::A).await), ip);
    assert_eq!(
        query(&a, &reverse, RecordType::PTR).await.answers[0].data,
        RecordData::Ptr("first.test".parse().unwrap())
    );
    first.shutdown().await.unwrap();
    value["fakeDns"]["ipPool"] = json!("198.18.1.9/32");
    let restarted = start(value).await;
    let c = udp(inbound(&restarted, "queries", Network::Udp)).await;
    assert_eq!(
        query(&c, &reverse, RecordType::PTR).await.rcode(),
        RCode::NX_DOMAIN
    );
    assert_eq!(
        ipv4(&query(&c, "first.test", RecordType::A).await),
        Ipv4Addr::new(198, 18, 1, 9)
    );
    second.shutdown().await.unwrap();
    restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn restored_destination_reaches_real_dns_and_tcp_and_udp_origins() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = echo.local_addr().unwrap().port();
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let dns = tokio::spawn(async move {
        let mut buf = [0; 512];
        let (size, peer) = upstream.recv_from(&mut buf).await.unwrap();
        let mut response = Message::parse(&buf[..size]).unwrap();
        let question = &response.questions[0];
        assert_eq!(question.name.as_str(), "restored.test.");
        assert_eq!(question.qtype, RecordType::A);
        response.header.flags |= Header::RESPONSE;
        response.answers.push(Record {
            name: question.name.clone(),
            class: RecordClass::IN,
            ttl: 60,
            data: RecordData::A(Ipv4Addr::LOCALHOST),
        });
        upstream
            .send_to(&response.to_bytes().unwrap(), peer)
            .await
            .unwrap();
    });

    let mut value = config();
    value["fakeDns"] = json!({"ipPool":"198.18.0.9/32","poolSize":1});
    value["dns"]["queryStrategy"] = json!("UseIPv4");
    value["dns"]["servers"] = json!(["fakedns", {
        "address":"127.0.0.1","port":upstream_port,"tag":"bootstrap"
    }]);
    let sniff =
        json!({"enabled":true,"destOverride":["fakedns"],"metadataOnly":true,"routeOnly":true});
    value["inbounds"].as_array_mut().unwrap().extend([
        json!({"tag":"proxy","protocol":"socks","listen":"127.0.0.1","port":0,
               "settings":{"udp":true},"sniffing":sniff}),
        json!({"tag":"datagrams","protocol":"dokodemo-door","listen":"127.0.0.1","port":0,
               "settings":{"network":"udp","address":"198.18.0.9","port":udp_port},
               "sniffing":sniff}),
    ]);
    value["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"tag":"real","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}}));
    value["routing"]["domainStrategy"] = json!("IPOnDemand");
    value["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "inboundTag":["bootstrap"],"outboundTag":"real"
        }));
    value["routing"]["rules"].as_array_mut().unwrap().push(json!({
        "domain":["full:restored.test"],"ip":["127.0.0.1"],"protocol":["fakedns"],"outboundTag":"real"
    }));
    let runtime = start(value).await;
    let queries = udp(inbound(&runtime, "queries", Network::Udp)).await;
    let address = ipv4(&query(&queries, "restored.test", RecordType::A).await);
    assert_eq!(address, Ipv4Addr::new(198, 18, 0, 9));

    timeout(LIMIT, async {
        let mut client =
            socks_connect(inbound(&runtime, "proxy", Network::Tcp), address, tcp_port).await;
        let (mut origin, _) = tcp.accept().await.unwrap();
        origin.write_all(b"greeting").await.unwrap();
        let mut reply = [0; 8];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"greeting");

        let client = udp(inbound(&runtime, "datagrams", Network::Udp)).await;
        client.send(b"datagram").await.unwrap();
        let (size, peer) = echo.recv_from(&mut reply).await.unwrap();
        assert_eq!(&reply[..size], b"datagram");
        echo.send_to(&reply[..size], peer).await.unwrap();
        assert_eq!(client.recv(&mut reply).await.unwrap(), size);
        assert_eq!(&reply[..size], b"datagram");

        let mut control = socks_handshake(inbound(&runtime, "proxy", Network::Tcp)).await;
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut bound = [0; 10];
        control.read_exact(&mut bound).await.unwrap();
        assert_eq!(bound[..4], [5, 0, 0, 1]);
        let relay = SocketAddr::from((
            [bound[4], bound[5], bound[6], bound[7]],
            u16::from_be_bytes([bound[8], bound[9]]),
        ));
        let client = udp(relay).await;
        let mut frame = vec![0, 0, 0, 1];
        frame.extend_from_slice(&address.octets());
        frame.extend_from_slice(&udp_port.to_be_bytes());
        frame.extend_from_slice(b"SOCKS UDP");
        client.send(&frame).await.unwrap();
        let mut buf = [0; 64];
        let (size, peer) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..size], b"SOCKS UDP");
        echo.send_to(&buf[..size], peer).await.unwrap();
        let size = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..size], frame);
        dns.await.unwrap();
    })
    .await
    .unwrap();
    runtime.shutdown().await.unwrap();
}

async fn socks_handshake(proxy: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    stream
}

async fn socks_connect(proxy: SocketAddr, ip: Ipv4Addr, port: u16) -> TcpStream {
    let mut stream = socks_handshake(proxy).await;
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut response = [0; 10];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response[..4], [5, 0, 0, 1]);
    stream
}

#[tokio::test]
async fn payload_recovers_unmapped_fake_targets_and_regular_sniffing_remains_available() {
    let ip = Ipv4Addr::new(198, 18, 0, 9);
    let payload = b"GET / HTTP/1.1\r\nHost: payload.test\r\n\r\n";
    for (with_pool, overrides, exclusions, protocol, works) in [
        (
            true,
            json!(["fakedns+others"]),
            json!([]),
            "fakedns+others",
            true,
        ),
        (
            true,
            json!(["fakedns"]),
            json!(["full:payload.test"]),
            "fakedns+others",
            false,
        ),
        (
            false,
            json!(["fakedns+others", "http"]),
            json!([]),
            "http",
            true,
        ),
        (false, json!(["fakedns+others"]), json!([]), "http", false),
    ] {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let mut value = json!({
            "log":{"loglevel":"none"},
            "inbounds":[{"tag":"proxy","protocol":"socks","listen":"127.0.0.1","port":0,
                "sniffing":{"enabled":true,"destOverride":overrides,"domainsExcluded":exclusions}}],
            "outbounds":[
                {"tag":"deny","protocol":"blackhole"},
                {"tag":"echo","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}}
            ],
            "dns":{"hosts":{"payload.test":"127.0.0.1"}},
            "routing":{"rules":[{
                "domain":["full:payload.test"],"protocol":[protocol],"outboundTag":"echo"
            }]}
        });
        if with_pool {
            value["fakeDns"] = json!({"ipPool":"198.18.0.0/24","poolSize":2});
            value["inbounds"][0]["sniffing"]["routeOnly"] = json!(true);
        }
        let runtime = start(value).await;
        timeout(LIMIT, async {
            let mut client =
                socks_connect(inbound(&runtime, "proxy", Network::Tcp), ip, port).await;
            client.write_all(payload).await.unwrap();
            if works {
                let (mut stream, _) = origin.accept().await.unwrap();
                let mut received = vec![0; payload.len()];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, payload);
            } else {
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            }
        })
        .await
        .unwrap();
        runtime.shutdown().await.unwrap();
    }
}

#[test]
fn invalid_pools_fail_during_runtime_construction_and_single_pool_proto_works() {
    for pools in [
        json!({"ipPool":"bad","poolSize":1}),
        json!({"ipPool":"198.18.0.0/24","poolSize":0}),
        json!({"ipPool":"198.18.0.0/24","poolSize":257}),
        json!([{"ipPool":"198.18.0.0/24","poolSize":2},{"ipPool":"198.18.0.128/25","poolSize":2}]),
    ] {
        let mut value = config();
        value["fakeDns"] = pools;
        assert!(matches!(
            Runtime::from_config_value(&ConfigValue::Json(value)),
            Err(RuntimeError::Config(message)) if message.contains("FakeDnsPoolMulti")
        ));
    }

    let mut built = build_config(&ConfigValue::Json(config())).unwrap();
    built
        .app
        .retain(|app| app.r#type != "xray.app.dns.fakedns.FakeDnsPoolMulti");
    assert!(matches!(
        Runtime::from_proto(&built),
        Err(RuntimeError::Config(message)) if message.contains("requires a FakeDNS engine")
    ));
    built.app.push(TypedMessage::pack(&FakeDnsPool {
        ip_pool: "198.18.0.0/24".into(),
        lru_size: 10,
    }));
    assert!(Runtime::from_proto(&built).is_ok());
}
