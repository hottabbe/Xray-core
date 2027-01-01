use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Notify,
    task::JoinHandle,
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_dns::wire::{Header, Message, RCode, Record, RecordClass, RecordData, RecordType};
use xrustcore_net::Network;
use xrustcore_proto::{TypedMessage, xray::proxy::dns};
use xrustcore_runtime::{Runtime, RuntimeError};

const LIMIT: Duration = Duration::from_secs(5);
const NO_REPLY: Duration = Duration::from_millis(100);
const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const UNKNOWN: RecordType = RecordType(65400);

fn config(settings: Value) -> Value {
    json!({
        "inbounds": [{
            "listen":"127.0.0.1", "port":0, "tag":"tunnel", "protocol":"dokodemo-door",
            "settings":{"address":"192.0.2.53","port":53,"network":"tcp,udp"}
        }],
        "outbounds":[
            {"tag":"deny","protocol":"blackhole"},
            {"tag":"intercept","protocol":"dns","settings":settings}
        ],
        "routing":{"rules":[
            {"inboundTag":["tunnel"],"ip":["192.0.2.53"],"port":53,
             "network":"tcp,udp","outboundTag":"intercept"}
        ]}
    })
}

async fn start(value: Value) -> (Runtime, SocketAddr) {
    let runtime = Runtime::from_config_value(&ConfigValue::Json(value)).unwrap();
    runtime.start().await.unwrap();
    let addresses = runtime.local_addrs();
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses[0].network, Network::Tcp);
    assert_eq!(addresses[1].network, Network::Udp);
    assert_eq!(addresses[0].addr, addresses[1].addr);
    (runtime, addresses[0].addr)
}

fn query(name: &str, qtype: RecordType, id: u16) -> Vec<u8> {
    let mut message = Message::query(name, qtype).unwrap();
    message.header.id = id;
    message.to_bytes().unwrap()
}

fn checked(response: &[u8], request: &[u8], rcode: RCode) -> Message {
    let message = Message::parse(response).unwrap();
    let query = Message::parse(request).unwrap();
    assert_eq!(message.header.id, query.header.id);
    assert_eq!(message.questions, query.questions);
    assert!(message.header.is_response());
    assert_eq!(message.rcode(), rcode);
    message
}

fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(bytes);
    framed
}

async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    timeout(LIMIT, async {
        let size = stream.read_u16().await.unwrap();
        let mut bytes = vec![0; usize::from(size)];
        stream.read_exact(&mut bytes).await.unwrap();
        bytes
    })
    .await
    .unwrap()
}

async fn udp_client(addr: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(addr).await.unwrap();
    socket
}

async fn query_udp(socket: &UdpSocket, request: &[u8], rcode: RCode) -> Message {
    let mut buffer = vec![0; 8192];
    socket.send(request).await.unwrap();
    let size = timeout(LIMIT, socket.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    checked(&buffer[..size], request, rcode)
}

fn answer(mut message: Message) -> Message {
    let question = &message.questions[0];
    message.header.flags |= Header::RESPONSE;
    let (ttl, data) = match (question.name.as_str(), question.qtype) {
        ("alias.test.", _) => (40, RecordData::Cname("answer.test".parse().unwrap())),
        ("missing.test.", _) => {
            message.header.flags |= RCode::NX_DOMAIN.0;
            return message;
        }
        ("empty.test.", _) => return message,
        ("failed.test.", _) => {
            message.header.flags |= RCode::SERV_FAIL.0;
            return message;
        }
        (_, RecordType::A) => (60, RecordData::A(ADDRESS)),
        (_, RecordType::AAAA) => (80, RecordData::Aaaa(Ipv6Addr::LOCALHOST)),
        (_, rtype) => (
            120,
            RecordData::Unknown {
                rtype,
                data: vec![0xc0, 0x0c, 7],
            },
        ),
    };
    message.answers.push(Record {
        name: question.name.clone(),
        class: RecordClass::IN,
        ttl,
        data,
    });
    message
}

struct MockUdp {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    received: Arc<Notify>,
    task: JoinHandle<()>,
}

impl MockUdp {
    async fn start() -> Self {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let packets = seen.clone();
        let received = Arc::new(Notify::new());
        let notification = received.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0; 8192];
            loop {
                let (size, peer) = upstream.recv_from(&mut buffer).await.unwrap();
                let packet = &buffer[..size];
                packets.lock().unwrap().push(packet.to_vec());
                notification.notify_one();
                let query = Message::parse(packet).unwrap();
                if query.questions[0].name.as_str() != "timeout.test." {
                    let response = answer(query).to_bytes().unwrap();
                    upstream.send_to(&response, peer).await.unwrap();
                }
            }
        });
        Self {
            addr,
            seen,
            received,
            task,
        }
    }
}

impl Drop for MockUdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn stale_cache_settings_from_json_apply_to_dns_outbound_answers() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("udp+local://{}", upstream.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut buffer = [0; 512];
        let mut seen = std::collections::HashSet::new();
        loop {
            let (len, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            let mut response = answer(Message::parse(&buffer[..len]).unwrap());
            let first = seen.insert(response.questions[0].name.clone());
            response.answers[0].ttl = if first { 2 } else { 60 };
            if !first {
                response.answers[0].data = RecordData::A(Ipv4Addr::LOCALHOST);
            }
            upstream
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let mut value = config(json!({}));
    value["dns"] = json!({
        "serveStale": true,
        "serveExpiredTTL": 2,
        "servers": [
            {"address": endpoint, "domains": ["full:inherit.test", "full:expired.test"],
             "finalQuery": true},
            {"address": endpoint, "domains": ["full:unlimited.test"], "serveExpiredTTL": 0,
             "finalQuery": true},
            {"address": endpoint, "domains": ["full:disabled.test"], "serveStale": false,
             "finalQuery": true}
        ]
    });
    let (runtime, addr) = start(value).await;
    let socket = udp_client(addr).await;
    let lookup = async |name| {
        let request = query(name, RecordType::A, 10);
        let answer = query_udp(&socket, &request, RCode::NO_ERROR).await;
        (answer.answers[0].data.clone(), answer.answers[0].ttl)
    };
    for name in [
        "inherit.test",
        "expired.test",
        "unlimited.test",
        "disabled.test",
    ] {
        assert_eq!(lookup(name).await, (RecordData::A(ADDRESS), 2));
    }

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::time::resume();
    assert_eq!(lookup("inherit.test").await, (RecordData::A(ADDRESS), 1));
    assert_eq!(
        lookup("disabled.test").await,
        (RecordData::A(Ipv4Addr::LOCALHOST), 60)
    );

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    assert_eq!(
        lookup("expired.test").await,
        (RecordData::A(Ipv4Addr::LOCALHOST), 60)
    );
    assert_eq!(lookup("unlimited.test").await, (RecordData::A(ADDRESS), 1));
    runtime.close().await.unwrap();
    task.abort();
}

#[tokio::test]
async fn scripted_answers_preserve_ttl_fake_gating_and_typed_errors() {
    let upstream = MockUdp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dns.lua");
    std::fs::write(
        &path,
        r#"
        local servers = require("xray.dns").Servers
        function HandleDNSQuery(name, v4, v6, fake)
            assert(fake and v4 and not v6)
            local ips, ttl, err = servers[2]:Query(name, v4, v6, false)
            assert(not ips and ttl == 0 and tostring(err) == "empty response")
            if name == "fake.test" then return servers[2]:Query(name, v4, v6, fake) end
            if name == "ordinary.test" then return nil, 0, "rcode: 3" end
            if name == "exception.test" then error("lookup failed") end
            ips, ttl, err = servers[1]:Query(name, v4, v6, fake)
            if name == "missing.test" then assert(tostring(err) == "rcode: 3") end
            if name == "empty.test" then assert(tostring(err) == "empty response") end
            if err then return nil, 0, err end
            return ips, tonumber(string.match(name, "^%d+"))
        end
    "#,
    )
    .unwrap();
    let mut value = config(json!({}));
    value["dns"] = json!({
        "script": path, "servers":[format!("udp+local://{}", upstream.addr), "fakedns"]
    });
    let (runtime, addr) = start(value).await;
    let socket = udp_client(addr).await;
    for ttl in [0, i32::MAX as u32, 1 << 31, u32::MAX] {
        let request = query(&format!("{ttl}.test"), RecordType::A, 10);
        let response = query_udp(&socket, &request, RCode::NO_ERROR).await;
        assert_eq!(response.answers[0].ttl, ttl);
        assert_eq!(response.answers[0].data, RecordData::A(ADDRESS));
    }
    for (name, code) in [
        ("missing.test", RCode::NX_DOMAIN),
        ("empty.test", RCode::NO_ERROR),
    ] {
        assert!(
            query_udp(&socket, &query(name, RecordType::A, 11), code)
                .await
                .answers
                .is_empty()
        );
    }
    for name in ["ordinary.test", "exception.test"] {
        socket.send(&query(name, RecordType::A, 12)).await.unwrap();
        assert!(timeout(NO_REPLY, socket.recv(&mut [0; 512])).await.is_err());
    }
    let fake = query_udp(
        &socket,
        &query("fake.test", RecordType::A, 13),
        RCode::NO_ERROR,
    )
    .await;
    assert!(matches!(fake.answers[0].data, RecordData::A(ip) if ip.octets()[0] == 198));
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn udp_hijack_uses_dns_app_cache_and_reports_failures() {
    let upstream = MockUdp::start().await;
    let mut value = config(json!({"rewriteAddress":"127.0.0.2","rewritePort":1}));
    value["dns"] = json!({
        "servers":[{"address":format!("udp+local://{}", upstream.addr),"timeoutMs":100}],
        "hosts":{"static.test":"192.0.2.9"}
    });
    let (runtime, addr) = start(value).await;
    let first = udp_client(addr).await;
    let second = udp_client(addr).await;
    let request = query("alias.test.", RecordType::A, 42);
    let aliased = query_udp(&first, &request, RCode::NO_ERROR).await;
    assert_eq!(aliased.answers.len(), 1);
    assert_eq!(aliased.answers[0].name, aliased.questions[0].name);
    assert_eq!(aliased.answers[0].data, RecordData::A(ADDRESS));
    assert!(matches!(aliased.answers[0].ttl, 39..=40));

    let request = query("alias.test", RecordType::A, 43);
    let cached = query_udp(&second, &request, RCode::NO_ERROR).await;
    assert_eq!(cached.answers[0].data, RecordData::A(ADDRESS));
    assert!(cached.answers[0].ttl <= aliased.answers[0].ttl);
    assert_eq!(upstream.seen.lock().unwrap().len(), 2);

    let request = query("v6.test", RecordType::AAAA, 44);
    let v6 = query_udp(&first, &request, RCode::NO_ERROR).await;
    assert_eq!(v6.answers[0].data, RecordData::Aaaa(Ipv6Addr::LOCALHOST));
    assert!(matches!(v6.answers[0].ttl, 79..=80));

    for (name, rcode) in [
        ("missing.test", RCode::NX_DOMAIN),
        ("empty.test", RCode::NO_ERROR),
        ("failed.test", RCode::SERV_FAIL),
        ("timeout.test", RCode::SERV_FAIL),
    ] {
        let request = query(name, RecordType::A, 45);
        assert!(query_udp(&second, &request, rcode).await.answers.is_empty());
    }
    let request = query("static.test", RecordType::A, 46);
    let local = query_udp(&first, &request, RCode::NO_ERROR).await;
    assert_eq!(
        local.answers[0].data,
        RecordData::A(Ipv4Addr::new(192, 0, 2, 9))
    );
    assert_eq!(local.answers[0].ttl, 10);
    assert_eq!(upstream.seen.lock().unwrap().len(), 7);
    runtime.shutdown().await.unwrap();
    assert!(runtime.local_addrs().is_empty());
    UdpSocket::bind(addr).await.unwrap();
}

#[tokio::test]
async fn dns_status_log_uses_masked_access_sink_without_recursive_upstream_logging() {
    let upstream = MockUdp::start().await;
    let directory = tempfile::tempdir().unwrap();
    for (enabled, level, expected_records) in [
        (true, "warning", 6),
        (false, "warning", 0),
        (true, "none", 0),
    ] {
        let access = directory.path().join(format!("{enabled}-{level}.log"));
        let mut value = config(json!({}));
        value["log"] = json!({
            "access": access, "error": "none", "loglevel": level,
            "dnsLog": enabled, "maskAddress": "half"
        });
        value["dns"] = json!({
            "tag": "resolver", "servers": [format!("udp://{}", upstream.addr)],
            "hosts": {"static.test": "192.0.2.9"}
        });
        value["routing"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "inboundTag": ["resolver"], "outboundTag": "intercept"
            }));
        let (runtime, addr) = start(value).await;
        let socket = udp_client(addr).await;
        for (name, code, count) in [
            ("answer.test", RCode::NO_ERROR, 1),
            ("answer.test", RCode::NO_ERROR, 1),
            ("missing.test", RCode::NX_DOMAIN, 0),
            ("missing.test", RCode::NX_DOMAIN, 0),
            ("empty.test", RCode::NO_ERROR, 0),
            ("empty.test", RCode::NO_ERROR, 0),
            ("static.test", RCode::NO_ERROR, 1),
        ] {
            let reply = query_udp(&socket, &query(name, RecordType::A, 42), code).await;
            assert_eq!(reply.answers.len(), count);
        }
        runtime.close().await.unwrap();

        let text = if level == "none" {
            assert!(!access.exists());
            String::new()
        } else {
            std::fs::read_to_string(access).unwrap()
        };
        let lines: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with("UDP:"))
            .collect();
        assert_eq!(lines.len(), expected_records, "{text}");
        if expected_records != 0 {
            let prefix = format!("UDP:127.0.*.*:{}", upstream.addr.port());
            let elapsed = lines[0]
                .strip_prefix(&format!(
                    "{prefix} got answer: answer.test. -> [192.0.*.*] "
                ))
                .unwrap_or_else(|| panic!("unexpected DNS log: {}", lines[0]));
            assert!(elapsed.ends_with('s'), "{elapsed}");
            assert_eq!(
                lines[1],
                format!("{prefix} cache HIT: answer.test. -> [192.0.*.*]")
            );
            assert!(lines[2].starts_with(&format!("{prefix} got answer: missing.test. -> [] ")));
            assert!(lines[2].ends_with(" <rcode: 3>"));
            assert_eq!(
                lines[3],
                format!("{prefix} cache HIT: missing.test. -> [] <rcode: 3>")
            );
            assert!(lines[4].starts_with(&format!("{prefix} got answer: empty.test. -> [] ")));
            assert!(lines[4].ends_with(" <app/dns/types: empty response>"));
            assert_eq!(
                lines[5],
                format!("{prefix} cache HIT: empty.test. -> [] <app/dns/types: empty response>")
            );
        }
    }
    assert_eq!(upstream.seen.lock().unwrap().len(), 9);
}

#[tokio::test]
async fn tcp_and_udp_hijacks_share_an_uncached_routed_query_and_status() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let access = directory.path().join("dns.log");
    let mut value = config(json!({}));
    value["log"] = json!({"access": access, "loglevel": "warning", "dnsLog": true});
    value["dns"] = json!({
        "tag": "resolver", "disableCache": true,
        "servers": [format!("udp://{}", upstream.local_addr().unwrap())]
    });
    value["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({"inboundTag": ["resolver"], "outboundTag": "intercept"}));
    let (runtime, addr) = start(value).await;
    let udp = udp_client(addr).await;
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let first = query("shared.test", RecordType::A, 42);
    let second = query("shared.test", RecordType::A, 43);
    udp.send(&first).await.unwrap();
    let mut buffer = [0; 512];
    let (len, peer) = timeout(LIMIT, upstream.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let response = answer(Message::parse(&buffer[..len]).unwrap())
        .to_bytes()
        .unwrap();
    tcp.write_all(&frame(&second)).await.unwrap();
    assert!(
        timeout(NO_REPLY, upstream.recv_from(&mut buffer))
            .await
            .is_err()
    );
    upstream.send_to(&response, peer).await.unwrap();
    let len = timeout(LIMIT, udp.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let udp_reply = checked(&buffer[..len], &first, RCode::NO_ERROR);
    let tcp_reply = checked(&read_frame(&mut tcp).await, &second, RCode::NO_ERROR);
    assert_eq!(udp_reply.answers, tcp_reply.answers);
    assert_eq!(udp_reply.answers[0].data, RecordData::A(ADDRESS));
    drop(tcp);
    runtime.close().await.unwrap();

    let text = std::fs::read_to_string(access).unwrap();
    assert_eq!(
        text.matches("got answer: shared.test.").count(),
        1,
        "{text}"
    );
    assert!(!text.contains("cache HIT: shared.test."), "{text}");
}

#[tokio::test]
async fn rule_order_drop_and_malformed_queries_keep_flows_open() {
    let (runtime, addr) = start(config(json!({"rules":[
        {"action":"return", "qType":"1,28", "domain":"full:Exact.Test.", "rCode":5},
        {"action":"drop", "qType":1, "domain":"domain:test"},
        {"action":"return", "qType":28, "domain":"regexp:^sub\\.", "rCode":3},
        {"action":"return", "qType":28, "domain":"keyword:OTHER", "rCode":5},
        {"action":"hijack", "qType":16, "rCode":4}
    ]})))
    .await;
    let socket = udp_client(addr).await;
    let mut buffer = [0; 512];
    for bad in [&[0, 1, 2][..], &query("sub.test", RecordType::A, 1)] {
        socket.send(bad).await.unwrap();
        assert!(timeout(NO_REPLY, socket.recv(&mut buffer)).await.is_err());
    }
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let mut batch = frame(&[0, 1, 2]);
    batch.extend(frame(&query("sub.test", RecordType::A, 2)));
    let examples = [
        ("exact.test", RecordType::A, RCode::REFUSED),
        ("sub.test", RecordType::AAAA, RCode::NX_DOMAIN),
        ("a.other.test", RecordType::AAAA, RCode::REFUSED),
        ("x.test", RecordType::TXT, RCode::NOT_IMP),
        ("x.test", UNKNOWN, RCode::NO_ERROR),
    ];
    let mut expected = HashMap::new();
    for (index, (name, qtype, code)) in examples.into_iter().enumerate() {
        let id = 100 + index as u16;
        let mut request = query(name, qtype, id);
        request[13].make_ascii_uppercase();
        assert!(query_udp(&socket, &request, code).await.answers.is_empty());
        batch.extend(frame(&request));
        expected.insert(id, (request, code));
    }
    tcp.write_all(&batch[..1]).await.unwrap();
    tcp.write_all(&batch[1..]).await.unwrap();
    tcp.shutdown().await.unwrap();
    while !expected.is_empty() {
        let response = read_frame(&mut tcp).await;
        let id = Message::parse(&response).unwrap().header.id;
        let (request, code) = expected.remove(&id).unwrap();
        assert_eq!(&response[12..], &request[12..]);
        assert!(checked(&response, &request, code).answers.is_empty());
    }
    assert_eq!(
        timeout(LIMIT, tcp.read(&mut buffer))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_hijack_through_tcp_dns_server_and_idle_shutdown() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let mock = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let raw = read_frame(&mut stream).await;
        let response = answer(Message::parse(&raw).unwrap()).to_bytes().unwrap();
        stream.write_all(&frame(&response)).await.unwrap();
    });
    let mut value = config(json!({"userLevel":7}));
    value["policy"] = json!({"levels":{"7":{"connIdle":1}}});
    value["dns"] = json!({"servers":[format!("tcp+local://{address}")]});
    let (runtime, addr) = start(value).await;
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let request = query("tcp.test", RecordType::A, 5);
    for _ in 0..2 {
        tcp.write_all(&frame(&request)).await.unwrap();
        let response = checked(&read_frame(&mut tcp).await, &request, RCode::NO_ERROR);
        assert_eq!(response.answers[0].data, RecordData::A(ADDRESS));
    }
    timeout(LIMIT, mock).await.unwrap().unwrap();
    assert!(
        timeout(Duration::from_millis(100), tcp.read_u8())
            .await
            .is_err()
    );
    assert_eq!(
        timeout(Duration::from_secs(2), tcp.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );

    let mut active = TcpStream::connect(addr).await.unwrap();
    active.write_all(&[0]).await.unwrap(); // partial length prefix during shutdown
    runtime.shutdown().await.unwrap();
    let end = timeout(LIMIT, active.read(&mut [0])).await.unwrap();
    assert!(matches!(end, Ok(0)) || end.is_err(), "{end:?}");
    TcpListener::bind(addr).await.unwrap();
}

#[tokio::test]
async fn dns_direct_udp_redirect_uses_the_named_outbound() {
    let udp = MockUdp::start().await;
    let mut value = config(json!({
        "network":"udp","address":"127.0.0.1","port":9,
        "rules":[{"action":"direct","qType":UNKNOWN.0}]
    }));
    value["outbounds"][1]["streamSettings"] = json!({"sockopt":{"dialerProxy":"dns-wire"}});
    value["outbounds"].as_array_mut().unwrap().push(json!({
        "tag":"dns-wire","protocol":"freedom","settings":{
            "redirect":udp.addr.to_string(),"firewall":[{"action":"allow"}]
        }
    }));
    let (runtime, addr) = start(value).await;
    let request = query("opaque.test", UNKNOWN, 123);
    query_udp(&udp_client(addr).await, &request, RCode::NO_ERROR).await;
    assert_eq!(*udp.seen.lock().unwrap(), vec![request]);
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn direct_rewrite_bridges_both_networks_without_repacking() {
    let udp = MockUdp::start().await;
    let (runtime, addr) = start(config(json!({
        "network":"udp","address":"127.0.0.1","port":udp.addr.port(),
        "rules":[{"action":"direct","qType":UNKNOWN.0}]
    })))
    .await;
    let request = query("opaque.test", UNKNOWN, 123);
    let expected = answer(Message::parse(&request).unwrap())
        .to_bytes()
        .unwrap();
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let silent = query("timeout.test", UNKNOWN, 122);
    tcp.write_all(&frame(&silent)).await.unwrap();
    timeout(LIMIT, udp.received.notified()).await.unwrap();
    tcp.write_all(&frame(&request)).await.unwrap();
    assert_eq!(read_frame(&mut tcp).await, expected);
    let seen = udp.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen.contains(&request) && seen.contains(&silent));
    runtime.shutdown().await.unwrap();

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let mut bytes = request.clone();
    bytes[13].make_ascii_uppercase();
    let received = bytes.clone();
    let response = expected.clone();
    let mock = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut tcp, _) = upstream.accept().await.unwrap();
            assert_eq!(read_frame(&mut tcp).await, received);
            tcp.write_all(&frame(&response)).await.unwrap();
        }
    });
    let (runtime, addr) = start(config(json!({
        "rewriteNetwork":"tcp","rewriteAddress":"127.0.0.1","rewritePort":port,
        "rules":[{"action":"direct","qType":UNKNOWN.0}]
    })))
    .await;
    let socket = udp_client(addr).await;
    for _ in 0..2 {
        socket.send(&bytes).await.unwrap();
        let mut packet = [0; 512];
        let size = timeout(LIMIT, socket.recv(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&packet[..size], expected);
    }
    timeout(LIMIT, mock).await.unwrap().unwrap();
    runtime.shutdown().await.unwrap();
}

#[test]
fn malformed_proto_is_rejected_before_start() {
    let base = build_config(&ConfigValue::Json(config(json!({})))).unwrap();
    for (rule, expected) in [
        (
            dns::DnsRuleConfig {
                action: 99,
                ..Default::default()
            },
            "99",
        ),
        (
            dns::DnsRuleConfig {
                q_type: vec![-1],
                ..Default::default()
            },
            "qType",
        ),
        (
            dns::DnsRuleConfig {
                q_type: vec![65536],
                ..Default::default()
            },
            "qType",
        ),
        (
            dns::DnsRuleConfig {
                r_code: 16,
                ..Default::default()
            },
            "rCode",
        ),
        (
            dns::DnsRuleConfig {
                domain: vec![Default::default()],
                ..Default::default()
            },
            "domain",
        ),
    ] {
        let mut config = base.clone();
        config.outbound[1].proxy_settings = Some(TypedMessage::pack(&dns::Config {
            rule: vec![rule],
            ..Default::default()
        }));
        let Some(RuntimeError::Config(error)) = Runtime::from_proto(&config).err() else {
            panic!("expected runtime configuration error");
        };
        assert!(
            error.contains("intercept") && error.contains("rule #0") && error.contains(expected),
            "{error}"
        );
    }
    let json = config(json!({"rules":[{"action":"return","domain":"regexp:["}]}));
    assert!(Runtime::from_config_value(&ConfigValue::Json(json)).is_err());
}
