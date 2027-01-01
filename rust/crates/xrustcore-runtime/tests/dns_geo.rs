use std::{
    convert::Infallible,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::{Message as _, bytes::Bytes};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_dns::wire::{Message, Record, RecordClass, RecordData};
use xrustcore_geodata::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, domain};
use xrustcore_runtime::Runtime;
use xrustcore_util::PlatformEnv;

const LIMIT: Duration = Duration::from_secs(5);

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

fn config() -> Value {
    json!({
        "inbounds": [{"tag":"proxy", "listen":"127.0.0.1", "port":0, "protocol":"http"}],
        "outbounds": [
            {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}},
            {"tag":"deny","protocol":"blackhole"}
        ],
    })
}

async fn request(proxy: SocketAddr, host: &str, port: u16) -> bool {
    timeout(LIMIT, async {
        let endpoint = format!("{host}:{port}");
        let mut client = BufReader::new(TcpStream::connect(proxy).await.unwrap());
        client
            .write_all(
                format!("CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut status = String::new();
        client.read_line(&mut status).await.unwrap();
        assert!(status.starts_with("HTTP/1.1 200 "), "{status:?}");
        loop {
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            assert!(!line.is_empty());
            if line == "\r\n" {
                break;
            }
        }
        let echo = async {
            client.write_all(b"echo").await?;
            let mut echoed = [0; 4];
            client.read_exact(&mut echoed).await?;
            Ok::<_, std::io::Error>(echoed)
        };
        // CONNECT acknowledges before routing and dialing. A denied or
        // unresolved destination now closes the tunnel after the 200 reply.
        match echo.await {
            Ok(echoed) => {
                assert_eq!(&echoed, b"echo");
                true
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                false
            }
            Err(error) => panic!("read tunnel echo: {error}"),
        }
    })
    .await
    .unwrap()
}

async fn echo_server() -> (u16, JoinHandle<()>) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut data = [0; 4];
            stream.read_exact(&mut data).await.unwrap();
            stream.write_all(&data).await.unwrap();
        }
    });
    (port, task)
}

fn dns_response(mut message: Message) -> Option<Vec<u8>> {
    let question = &message.questions[0];
    let name = question.name.as_str();
    if name.starts_with("timeout.") {
        return None;
    }
    message.header.flags |= 0x8000;
    // DoH queries carry an EDNS0 OPT record whose TTL contains the extended
    // RCODE bits; this mock does not echo request options.
    message.additionals.clear();
    if name.starts_with("missing.") || name == "localhost." {
        message.header.flags |= 3;
    } else {
        message.answers.push(Record {
            name: question.name.clone(),
            class: RecordClass::IN,
            ttl: 60,
            data: RecordData::A(Ipv4Addr::LOCALHOST),
        });
    }
    Some(message.to_bytes().unwrap())
}

struct MockDns {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl MockDns {
    async fn udp() -> Self {
        Self::udp_with(dns_response).await
    }

    async fn udp_with(reply: fn(Message) -> Option<Vec<u8>>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let queries = seen.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (size, peer) = socket.recv_from(&mut buf).await.unwrap();
                let message = Message::parse(&buf[..size]).unwrap();
                queries
                    .lock()
                    .unwrap()
                    .push(message.questions[0].name.as_str().to_owned());
                if let Some(reply) = reply(message) {
                    socket.send_to(&reply, peer).await.unwrap();
                }
            }
        });
        Self { port, seen, task }
    }

    fn queries(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn nameserver_failure_falls_back_unless_policy_stops_it() {
    let silent = MockDns::udp_with(|_| None).await;
    let good = MockDns::udp().await;
    let (port, echo) = echo_server().await;
    for (parallel, disable_if_match, final_query) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let mut value = config();
        value["dns"] = json!({
            "queryStrategy":"UseIPv4",
            "enableParallelQuery":parallel,
            "disableFallbackIfMatch":disable_if_match,
            "servers":[
                {"address":"127.0.0.1","port":silent.port,"timeoutMs":60,
                 "domains":["full:policy.test"],"finalQuery":final_query},
                {"address":"127.0.0.1","port":good.port}
            ]
        });
        let before = good.queries().len();
        let runtime = runtime(value);
        runtime.start().await.unwrap();
        let falls_back = !disable_if_match && !final_query;
        assert_eq!(
            request(runtime.local_addrs()[0].addr, "policy.test", port).await,
            falls_back
        );
        assert_eq!(good.queries().len() - before, usize::from(falls_back));
        runtime.shutdown().await.unwrap();
    }
    assert_eq!(silent.queries(), ["policy.test."; 4]);
    echo.abort();
}

impl Drop for MockDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn dispatched_udp_uses_own_link_and_local_udp_bypasses_routing() {
    let upstream = MockDns::udp().await;
    let (port, echo) = echo_server().await;
    for (address, endpoint_port, name) in [
        ("127.0.0.1".to_owned(), 1, "dispatched.test"),
        (
            format!("udp+local://127.0.0.1:{}", upstream.port),
            1,
            "local.test",
        ),
    ] {
        let value = json!({
            "inbounds":config()["inbounds"],
            "outbounds":[
                {"tag":"deny","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}},
                {"tag":"intercept","protocol":"dns","settings":{
                    "address":"127.0.0.1","port":upstream.port,
                    "rules":[{"qType":1,"action":"return","rCode":5}]
                }}
            ],
            "dns":{"tag":"bootstrap","queryStrategy":"UseIPv4","servers":[
                {"address":address,"port":endpoint_port,"timeoutMs":400}
            ]},
            "routing":{"domainStrategy":"IPOnDemand","rules":[
                {"inboundTag":["bootstrap"],"port":"1","outboundTag":"intercept"},
                {"inboundTag":["proxy"],"outboundTag":"direct"}
            ]}
        });
        let runtime = runtime(value);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        assert!(request(proxy, name, port).await);
        assert!(request(proxy, name, port).await);
        runtime.shutdown().await.unwrap();
    }
    assert_eq!(upstream.queries(), ["dispatched.test.", "local.test."]);
    echo.abort();
}

#[tokio::test]
async fn tcp_and_h2c_route_tag_and_domain_without_reentering_dns() {
    let dns = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = dns.local_addr().unwrap().port();
    let (port, echo) = echo_server().await;
    let task = tokio::spawn(async move {
        let (mut tcp, _) = dns.accept().await.unwrap();
        let mut wire = vec![0; usize::from(tcp.read_u16().await.unwrap())];
        tcp.read_exact(&mut wire).await.unwrap();
        let query = Message::parse(&wire).unwrap();
        assert_eq!(query.questions[0].name.as_str(), "via-tcp.test.");
        let reply = dns_response(query).unwrap();
        tcp.write_u16(reply.len() as u16).await.unwrap();
        tcp.write_all(&reply).await.unwrap();

        let (stream, _) = dns.accept().await.unwrap();
        let http = service_fn(|request: hyper::Request<hyper::body::Incoming>| async {
            assert_eq!(request.uri().path(), "/dns-query");
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let query = Message::parse(&body).unwrap();
            assert_eq!(query.questions[0].name.as_str(), "via-h2.test.");
            Ok::<_, Infallible>(
                hyper::Response::builder()
                    .header("content-type", "application/dns-message")
                    .body(Full::new(Bytes::from(dns_response(query).unwrap())))
                    .unwrap(),
            )
        });
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), http)
            .await
            .unwrap();
    });

    for (scheme, protocol, name) in [
        ("tcp", "dns", "via-tcp.test"),
        ("h2c", "https", "via-h2.test"),
    ] {
        let mut value = config();
        value["outbounds"].as_array_mut().unwrap().swap(0, 1);
        value["outbounds"].as_array_mut().unwrap().push(json!({
            "tag":"bootstrap","protocol":"loopback","targetStrategy":"ForceIPv6",
            "settings":{"inboundTag":"dns-bootstrap"}
        }));
        value["dns"] = json!({
            "tag":"must-not-match","queryStrategy":"UseIPv4",
            "hosts":{"localhost":"192.0.2.1"},
            "servers":[{"address":format!("{scheme}://localhost:{upstream_port}/dns-query"),
                        "tag":"upstream","timeoutMs":800}]
        });
        value["routing"] = json!({"domainStrategy":"IPOnDemand","rules":[
            {"ip":["192.0.2.0/24"],"outboundTag":"deny"},
            {"inboundTag":["upstream"],"domain":["full:localhost"],"protocol":[protocol],"outboundTag":"bootstrap"},
            {"inboundTag":["dns-bootstrap"],"domain":["full:localhost"],"outboundTag":"direct"},
            {"inboundTag":["proxy"],"outboundTag":"direct"}
        ]});
        let runtime = runtime(value);
        runtime.start().await.unwrap();
        assert!(
            request(runtime.local_addrs()[0].addr, name, port).await,
            "{scheme}"
        );
        runtime.shutdown().await.unwrap();
    }
    timeout(LIMIT, task).await.unwrap().unwrap();
    echo.abort();
}

fn assets() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let ip = GeoIpList {
        entry: vec![GeoIp {
            code: "CN".into(),
            cidr: vec![Cidr {
                ip: vec![127, 0, 0, 1],
                prefix: 32,
            }],
            reverse_match: false,
        }],
    }
    .encode_to_vec();
    let attr = |key: &str| domain::Attribute {
        key: key.into(),
        typed_value: None,
    };
    let site = GeoSiteList {
        entry: vec![GeoSite {
            code: "CATEGORY-ADS".into(),
            domain: vec![
                Domain {
                    r#type: domain::Type::Domain.into(),
                    value: "ads.test".into(),
                    attribute: vec![attr("ads")],
                },
                Domain {
                    r#type: domain::Type::Domain.into(),
                    value: "double.test".into(),
                    attribute: vec![attr("ads"), attr("cn")],
                },
                Domain {
                    r#type: domain::Type::Domain.into(),
                    value: "cn.test".into(),
                    attribute: vec![attr("cn")],
                },
            ],
        }],
    }
    .encode_to_vec();
    for (name, bytes) in [
        ("geoip.dat", &ip),
        ("office.dat", &ip),
        ("geosite.dat", &site),
        ("sites.dat", &site),
    ] {
        std::fs::write(dir.path().join(name), bytes).unwrap();
    }
    dir
}

#[tokio::test]
async fn geoip_geosite_external_assets_and_inversion() {
    let dir = assets();
    let (port, echo) = echo_server().await;
    for (field, rule, blocked, allowed) in [
        ("ip", "geoip:cn", "127.0.0.1", "allowed.test"),
        ("ip", "geoip:!cn", "127.0.0.2", "127.0.0.1"),
        ("ip", "ext:office.dat:CN", "127.0.0.1", "allowed.test"),
        (
            "domain",
            "geosite:category-ads",
            "sub.ads.test",
            "allowed.test",
        ),
        (
            "domain",
            "geosite:!category-ads",
            "allowed.test",
            "ads.test",
        ),
        (
            "domain",
            "ext:sites.dat:category-ads",
            "ads.test",
            "allowed.test",
        ),
        (
            "domain",
            "geosite:category-ads@ads",
            "double.test",
            "cn.test",
        ),
        (
            "domain",
            "geosite:category-ads@ads@cn",
            "double.test",
            "ads.test",
        ),
    ] {
        let mut value = config();
        value["env"] = json!({"xray.location.asset":dir.path()});
        value["geodata"] = json!({});
        value["dns"] = json!({"hosts":{
            "allowed.test":"127.0.0.1",
            "ads.test":"127.0.0.1",
            "cn.test":"127.0.0.1",
            "double.test":"127.0.0.1",
            "domain:ads.test":"127.0.0.1"
        }});
        if rule == "geoip:!cn" {
            value["outbounds"][0]["settings"]["redirect"] = json!("127.0.0.1:0");
        }
        value["routing"] = json!({"rules":[{(field):[rule],"outboundTag":"deny"}]});
        let runtime = runtime(value);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        assert!(request(proxy, allowed, port).await, "{rule}");
        assert!(!request(proxy, blocked, port).await, "{rule}");
        runtime.shutdown().await.unwrap();
        assert!(runtime.local_addrs().is_empty());
    }
    echo.abort();
}

#[test]
fn missing_and_corrupt_assets_fail_before_listen() {
    let dir = assets();
    let mut value = config();
    value["env"] = json!({"XRAY_LOCATION_ASSET":dir.path()});
    value["routing"] = json!({"rules":[{"ip":["ext:office.dat:CN"],"outboundTag":"deny"}]});
    let config = ConfigValue::Json(value);
    let proto = build_config(&config).unwrap();
    let env = PlatformEnv::from_iter([("XRAY_LOCATION_ASSET", dir.path())]);
    let file = dir.path().join("office.dat");
    // Keep an intact code and entry length so schema Build accepts the asset,
    // but set a corrupt field tag inside the entry.
    let mut corrupt = std::fs::read(&file).unwrap();
    corrupt[6] = 0xff;
    std::fs::write(&file, corrupt).unwrap();
    for error in [
        Runtime::from_config_value(&config)
            .err()
            .unwrap()
            .to_string(),
        Runtime::from_proto_with_env(&proto, &env)
            .err()
            .unwrap()
            .to_string(),
    ] {
        assert!(
            error.contains("office.dat") && error.contains("decode"),
            "{error}"
        );
    }
    std::fs::remove_file(file).unwrap();
    let error = Runtime::from_proto_with_env(&proto, &env)
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("could not read GeoIP") && error.contains("office.dat"),
        "{error}"
    );
    assert!(Runtime::from_config_value(&config).is_err());
}

#[tokio::test]
async fn route_resolution_order_and_freedom_cache() {
    let dir = assets();
    let (port, echo) = echo_server().await;
    for (strategy, blocked, queries_after_route) in [
        ("AsIs", false, 0),
        ("IPIfNonMatch", false, 0),
        ("IPOnDemand", true, 1),
    ] {
        let dns = MockDns::udp().await;
        let mut value = config();
        value["env"] = json!({"XRAY_LOCATION_ASSET":dir.path()});
        value["dns"] = json!({
            "queryStrategy":"UseIPv4","servers":[format!("udp+local://127.0.0.1:{}", dns.port)]
        });
        value["outbounds"][0]["settings"]["redirect"] = json!("127.0.0.1:0");
        value["routing"] = json!({"domainStrategy":strategy,"rules":[
            {"ip":["geoip:cn"],"outboundTag":"deny"},
            {"domain":["full:priority.test"],"outboundTag":"direct"}
        ]});
        let runtime = runtime(value);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        assert_eq!(
            request(proxy, "priority.test", port).await,
            !blocked,
            "{strategy}"
        );
        assert_eq!(dns.queries().len(), queries_after_route, "{strategy}");
        assert_eq!(
            request(proxy, "ordinary.test", port).await,
            strategy == "AsIs",
            "{strategy}"
        );
        assert_eq!(
            request(proxy, "ordinary.test", port).await,
            strategy == "AsIs",
            "{strategy}"
        );
        assert_eq!(
            dns.queries().len(),
            queries_after_route + usize::from(strategy != "AsIs")
        );
        runtime.shutdown().await.unwrap();
    }
    echo.abort();
}

#[tokio::test]
async fn freedom_hosts_cache_and_nxdomain_timeout_fallback() {
    let dns = MockDns::udp().await;
    let (port, echo) = echo_server().await;
    let mut value = config();
    value["dns"] = json!({
        "queryStrategy":"UseIPv4",
        "servers":[{"address":"127.0.0.1","port":dns.port,"timeoutMs":60}],
        "hosts":{"cached-host.test":"127.0.0.1","alias.test":"cached-host.test"}
    });
    value["outbounds"].as_array_mut().unwrap().push(json!({
        "tag":"soft","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}
    }));
    value["routing"] = json!({"domainStrategy":"IPIfNonMatch","rules":[
        {"domain":["full:localhost"],"outboundTag":"soft"},
        {"ip":["127.0.0.1"],"outboundTag":"direct"}
    ]});
    let runtime = runtime(value);
    runtime.start().await.unwrap();
    let proxy = runtime.local_addrs()[0].addr;
    for name in [
        "alias.test",
        "cached-host.test",
        "wire.test",
        "WIRE.TEST.",
        "localhost",
    ] {
        assert!(request(proxy, name, port).await, "{name}");
    }
    for name in ["missing.test", "timeout.test"] {
        assert!(!request(proxy, name, port).await, "{name}");
    }
    // The fallback dial reads the router's cached NXDOMAIN and joins its
    // still-running fetch after the router's timeout.
    assert_eq!(
        dns.queries(),
        ["wire.test.", "localhost.", "missing.test.", "timeout.test."]
    );
    runtime.shutdown().await.unwrap();
    echo.abort();
}

#[tokio::test]
async fn tcp_nameserver_domain_selection_and_cache_disable() {
    let fallback = MockDns::udp().await;
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let names = tokio::spawn(async move {
        let mut names = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let size = stream.read_u16().await.unwrap();
            let mut bytes = vec![0; usize::from(size)];
            stream.read_exact(&mut bytes).await.unwrap();
            let query = Message::parse(&bytes).unwrap();
            names.push(query.questions[0].name.as_str().to_owned());
            let reply = dns_response(query).unwrap();
            stream
                .write_u16(u16::try_from(reply.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(&reply).await.unwrap();
        }
        names
    });
    let (port, echo) = echo_server().await;
    let mut value = config();
    value["dns"] = json!({
        "queryStrategy":"UseIPv4",
        "disableCache":true,
        "hosts":{"full:alias.test":"a.selected.test"},
        "servers":[
            {"address":"127.0.0.1","port":fallback.port},
            {"address":format!("tcp+local://127.0.0.1:{tcp_port}"),"domains":["domain:selected.test"],
                "skipFallback":true,"finalQuery":true,"expectIPs":["127.0.0.1"]}
        ],
    });
    let runtime = runtime(value);
    runtime.start().await.unwrap();
    let proxy = runtime.local_addrs()[0].addr;
    // The alias needs a fresh domain query for nameserver selection.
    for name in [
        "a.selected.test",
        "a.selected.test",
        "Alias.TEST",
        "other.test",
    ] {
        assert!(request(proxy, name, port).await, "{name}");
    }
    assert_eq!(
        timeout(LIMIT, names).await.unwrap().unwrap(),
        ["a.selected.test."; 3]
    );
    assert_eq!(fallback.queries(), ["other.test."]);
    runtime.shutdown().await.unwrap();
    echo.abort();
}

#[tokio::test]
async fn unrecognized_nameserver_urls_route_as_classic_udp() {
    let dns = MockDns::udp().await;
    let (port, echo) = echo_server().await;
    for scheme in ["quic", "tls", "tls+local", "ftp", "foo"] {
        let address = format!("{scheme}://resolver.test:8443/path");
        let mut value = config();
        value["dns"] = json!({
            "queryStrategy":"UseIPv4",
            "servers":[{"address":address,"port":dns.port,"tag":"dns-bootstrap"}],
        });
        value["outbounds"].as_array_mut().unwrap().push(json!({
            "tag":"bootstrap","protocol":"freedom","settings":{"redirect":"127.0.0.1:0"},
        }));
        value["routing"] = json!({"rules":[
            {"inboundTag":["dns-bootstrap"],"network":"udp",
             "port":dns.port.to_string(),"outboundTag":"bootstrap"},
            {"inboundTag":["dns-bootstrap"],"outboundTag":"deny"},
        ]});
        let runtime = runtime(value);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        assert!(request(proxy, "through-udp.test", port).await, "{scheme}");
        runtime.shutdown().await.unwrap();
    }
    assert_eq!(dns.queries(), ["through-udp.test."; 5]);
    echo.abort();
}

#[test]
fn recognized_dns_nameserver_urls_are_accepted() {
    for address in [
        "udp://127.0.0.1:5353",
        "udp+local://127.0.0.1:5353",
        "tcp://127.0.0.1:5353",
        "tcp+local://127.0.0.1:5353",
        "https://127.0.0.1/dns-query",
        "https+local://127.0.0.1:8443/dns-query?x=1",
        "h2c://127.0.0.1:8080/dns-query",
        "h2c+local://127.0.0.1:8080/dns-query",
        "quic+local://127.0.0.1:8853",
    ] {
        let mut value = config();
        value["dns"] = json!({"servers":[address]});
        Runtime::from_config_value(&ConfigValue::Json(value))
            .unwrap_or_else(|error| panic!("{address}: {error}"));
    }
}
