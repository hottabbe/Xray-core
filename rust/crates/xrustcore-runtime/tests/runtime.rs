use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};

use prost::Message as _;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::{sleep, timeout},
};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_geodata::{Cidr, GeoIp, GeoIpList};
use xrustcore_net::{Address, Destination, Network, Port, ProcessFinder, set_process_finder};
use xrustcore_proto::{
    TypedMessage,
    xray::proxy::freedom::{self as freedom_proto, Reply, RuleAction},
};
use xrustcore_proxy::socks::{
    Socks5ReplyCode, SocksCommand, SocksRequest, decode_reply, decode_udp_packet, encode_request,
    encode_udp_packet,
};
use xrustcore_runtime::{BoundInbound, Runtime, RuntimeError};
use xrustcore_util::PlatformEnv;

const LIMIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn browser_dialer_follows_runtime_lifecycle_and_environment() {
    timeout(LIMIT, async {
        let env = PlatformEnv::from_iter([("XRAY_BROWSER_DIALER", "127.0.0.1:0")]);
        let runtime = Runtime::from_proto_with_env(&Default::default(), &env).unwrap();
        let other =
            Runtime::from_proto_with_env(&Default::default(), &PlatformEnv::default()).unwrap();
        assert_eq!(runtime.browser_dialer_addr().await, None);
        runtime.start().await.unwrap();
        other.start().await.unwrap();
        let addr = runtime.browser_dialer_addr().await.unwrap();
        assert_eq!(other.browser_dialer_addr().await, None);
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut page = String::new();
        socket.read_to_string(&mut page).await.unwrap();
        assert!(page.contains("<title>Browser Dialer</title>"));
        assert_eq!(
            runtime.reload_browser_dialer(&env).await.unwrap(),
            Some(addr)
        );
        runtime.shutdown().await.unwrap();
        assert_eq!(runtime.browser_dialer_addr().await, None);
        assert!(TcpStream::connect(addr).await.is_err());
        other.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn socks(proxy: SocketAddr, auth: bool, target: &str) -> (TcpStream, Socks5ReplyCode) {
    socks_from(proxy, None, auth, target).await
}

async fn socks_from(
    proxy: SocketAddr,
    source: Option<&str>,
    auth: bool,
    target: &str,
) -> (TcpStream, Socks5ReplyCode) {
    let mut client = if let Some(source) = source {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
        socket.connect(proxy).await.unwrap()
    } else {
        TcpStream::connect(proxy).await.unwrap()
    };
    client.write_all(&[5, 2, 0, 2]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, if auth { 2 } else { 0 }]);
    if auth {
        client.write_all(b"\x01\x04user\x04pass").await.unwrap();
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [1, 0]);
    }
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::Connect,
            destination: target.parse().unwrap(),
        },
        &mut request,
    )
    .unwrap();
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    let (reply, _) = decode_reply(&reply).unwrap();
    (client, reply.code)
}

async fn echo(stream: TcpStream) {
    let (mut read, mut write) = stream.into_split();
    tokio::io::copy(&mut read, &mut write).await.unwrap();
    // Data in the reverse direction after EOF from the original client.
    write.write_all(b"!").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_password_concurrent_connections_half_close_and_stats() {
    timeout(LIMIT, async {
        let target = listener().await;
        let target_addr = target.local_addr().unwrap();
        let runtime = runtime(json!({
            "inbounds": [{
                "tag":"socks", "listen":"localhost", "port":0, "protocol":"socks",
                "settings":{"auth":"password","accounts":[{"user":"user","pass":"pass"}]},
                "streamSettings":{"network":"tcp","security":"none","tcpSettings":{"header":{"type":"none"}}}
            }],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "stats":{},
            "policy":{"system":{
                "statsInboundUplink":true, "statsInboundDownlink":true,
                "statsOutboundUplink":true, "statsOutboundDownlink":true
            }}
        }));
        runtime.start().await.unwrap();
        let [bound]: [BoundInbound; 1] = runtime.local_addrs().try_into().unwrap();
        assert_eq!(bound.tag, "socks");
        let mut clients = JoinSet::new();
        let mut origins = JoinSet::new();
        for id in 0..8 {
            clients.spawn(async move {
                let (mut stream, status) = socks(bound.addr, true, &target_addr.to_string()).await;
                assert_eq!(status, Socks5ReplyCode::Success);
                stream.write_all(&[id]).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, [id, b'!']);
            });
        }
        for _ in 0..8 {
            origins.spawn(echo(target.accept().await.unwrap().0));
        }
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
        while let Some(result) = origins.join_next().await {
            result.unwrap();
        }
        let stats = runtime.stats().unwrap().snapshot();
        assert_eq!(stats["outbound>>>direct>>>traffic>>>uplink"], 8);
        assert_eq!(stats["outbound>>>direct>>>traffic>>>downlink"], 16);
        assert!(stats["inbound>>>socks>>>traffic>>>uplink"] > 8);
        assert!(stats["inbound>>>socks>>>traffic>>>downlink"] > 16);
        runtime.shutdown().await.unwrap();
        assert!(runtime.local_addrs().is_empty());
        TcpListener::bind(bound.addr).await.unwrap();
        runtime.close().await.unwrap();
        assert!(runtime.start().await.is_err());
    }).await.unwrap();
}

#[tokio::test]
async fn http_basic_connect_and_absolute_get() {
    timeout(LIMIT, async {
        let target = listener().await;
        let addr = target.local_addr().unwrap();
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"http",
                "settings":{"accounts":[{"user":"user","pass":"pass"}]}}],
            "outbounds":[{"protocol":"freedom"}]
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let mut rejected = TcpStream::connect(proxy).await.unwrap();
        rejected
            .write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        rejected.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 407 "));

        let origin = tokio::spawn(async move {
            echo(target.accept().await.unwrap().0).await;
            let mut plain = BufReader::new(target.accept().await.unwrap().0);
            let head = read_head(&mut plain).await;
            assert!(head.starts_with("GET /hello?q=1 HTTP/1.1\r\n"), "{head}");
            assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
            plain
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .await
                .unwrap();
        });
        let auth = "Proxy-Authorization: Basic dXNlcjpwYXNz";
        let mut tunnel = BufReader::new(TcpStream::connect(proxy).await.unwrap());
        tunnel
            .get_mut()
            .write_all(
                format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n\r\nping").as_bytes(),
            )
            .await
            .unwrap();
        assert!(read_head(&mut tunnel).await.starts_with("HTTP/1.1 200 "));
        let mut ping = [0; 4];
        tunnel.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        tunnel.get_mut().shutdown().await.unwrap();
        let mut tail = Vec::new();
        tunnel.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"!");

        let mut client = BufReader::new(TcpStream::connect(proxy).await.unwrap());
        client
            .get_mut()
            .write_all(
                format!("GET http://{addr}/hello?q=1 HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        let mut body = [0u8; 5];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"hello");
        origin.await.unwrap();
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_plain_routing_uses_method_path_and_first_end_to_end_header() {
    timeout(LIMIT, async {
        let target = listener().await;
        let address = target.local_addr().unwrap();
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"http"}],
            "outbounds":[
                {"tag":"blocked","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom"}
            ],
            "routing":{"rules":[{
                "attrs":{":method":"^PUT$",":path":"^/one/two$","x-route":"^ok$"},
                "outboundTag":"direct"
            }]}
        }));
        runtime.start().await.unwrap();
        let origin = tokio::spawn(async move {
            let mut socket = BufReader::new(target.accept().await.unwrap().0);
            let request = read_head(&mut socket).await;
            assert!(
                request.starts_with("pUt /one%2Ftwo?q=1 HTTP/1.1\r\n"),
                "{request}"
            );
            socket
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let mut client = BufReader::new(
            TcpStream::connect(runtime.local_addrs()[0].addr)
                .await
                .unwrap(),
        );
        client.get_mut().write_all(format!(
            "pUt http://{address}/one%2Ftwo?q=1 HTTP/1.1\r\nX-Route: ok\r\nX-Route: other\r\n\r\n"
        ).as_bytes()).await.unwrap();
        assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200 "));
        origin.await.unwrap();
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

async fn read_head(stream: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    loop {
        let before = head.len();
        assert_ne!(
            stream.read_line(&mut head).await.unwrap(),
            0,
            "unexpected EOF"
        );
        if &head[before..] == "\r\n" {
            return head;
        }
    }
}

#[tokio::test]
async fn routing_cidr_port_network_and_tags_then_untagged_default() {
    timeout(LIMIT, async {
        let target = listener().await;
        let destination = target.local_addr().unwrap();
        let config = build_config(&ConfigValue::Json(json!({
            "inbounds":[
                {"listen":"127.0.0.1","port":0,"tag":"denied","protocol":"socks"},
                {"listen":"127.0.0.1","port":0,"tag":"allowed","protocol":"socks"}
            ],
            "outbounds":[{"protocol":"freedom"},{"tag":"drop","protocol":"blackhole"}],
            "routing":{"rules":[{
                "inboundTag":["denied"],"ip":["127.0.0.0/8"],"source":["127.0.0.1"],
                "port":destination.port(),"network":"tcp","outboundTag":"drop"
            }]}
        })))
        .unwrap();
        let runtime = Runtime::from_proto(&config).unwrap();
        runtime.start().await.unwrap();
        let addresses = runtime.local_addrs();
        let (mut blocked, status) = socks(addresses[0].addr, false, &destination.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::GeneralFailure);
        assert_eq!(blocked.read(&mut [0]).await.unwrap(), 0);
        let (mut allowed, status) = socks(addresses[1].addr, false, &destination.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        // A single accepted upstream belongs to the allowed client.
        allowed.write_all(b"allowed").await.unwrap();
        let (mut socket, _) = target.accept().await.unwrap();
        let mut bytes = [0; 7];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"allowed");
        runtime.close().await.unwrap();
        assert_eq!(allowed.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn domain_routes_round_robin_to_tagged_redirects_without_resolving_original_host() {
    timeout(LIMIT, async {
        let first = listener().await;
        let second = listener().await;
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[
                {"protocol":"blackhole"},
                {"tag":"direct-b","protocol":"freedom","settings":{"redirect":second.local_addr().unwrap().to_string()}},
                {"tag":"direct-a","protocol":"freedom","settings":{"redirect":first.local_addr().unwrap().to_string()}}
            ],
            "routing":{
                "rules":[{"domain":["full:loopback.invalid"],"balancerTag":"pool"}],
                "balancers":[{"tag":"pool","selector":["direct-","direct-a"],"strategy":{"type":"roundRobin"}}]
            }
        }));
        runtime.start().await.unwrap();
        for (origin, payload) in [(&first, 1), (&second, 2), (&first, 3)] {
            let (mut client, status) = socks(runtime.local_addrs()[0].addr, false, "loopback.invalid:80").await;
            assert_eq!(status, Socks5ReplyCode::Success);
            let (mut server, _) = origin.accept().await.unwrap();
            server.write_all(&[payload]).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), payload);
        }
        let (_, status) = socks(runtime.local_addrs()[0].addr, false, "unmatched.invalid:80").await;
        assert_eq!(status, Socks5ReplyCode::GeneralFailure);
        runtime.close().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn occupied_port_rolls_back_earlier_binds() {
    timeout(LIMIT, async {
        let occupied = listener().await;
        let first = listener().await;
        let port = first.local_addr().unwrap().port();
        drop(first);
        let runtime = runtime(json!({
            "inbounds":[
                {"listen":"127.0.0.1","port":port,"protocol":"socks"},
                {"listen":"127.0.0.1","port":occupied.local_addr().unwrap().port(),"tag":"busy","protocol":"http"}
            ],
            "outbounds":[{"protocol":"freedom"}]
        }));
        let error = runtime.start().await.unwrap_err().to_string();
        assert!(error.contains("could not bind") && error.contains("busy"), "{error}");
        assert!(runtime.local_addrs().is_empty());
        assert!(TcpListener::bind(("127.0.0.1", port)).await.is_ok());
        runtime.close().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn dropping_runtime_closes_active_handshakes_and_releases_port() {
    timeout(LIMIT, async {
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"blackhole"}]
        }));
        runtime.start().await.unwrap();
        let addr = runtime.local_addrs()[0].addr;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        drop(runtime);
        assert_eq!(stream.read(&mut reply).await.unwrap(), 0);
        TcpListener::bind(addr).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn unsupported_settings_fail_before_start() {
    for (outbound, expected) in [
        (
            json!({"protocol":"freedom","streamSettings":{"network":"chimera"}}),
            "chimera requires TLS security",
        ),
        (
            json!({"protocol":"freedom","settings":{"firewall":[{"action":"block","reply":{"type":"smtp"}}]}}),
            "unknown firewall reply",
        ),
    ] {
        let config = ConfigValue::Json(json!({"outbounds":[outbound]}));
        let error = Runtime::from_config_value(&config)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn malformed_proto_and_missing_route_target_fail_before_start() {
    let mut config = build_config(&ConfigValue::Json(json!({
        "outbounds":[{"tag":"direct","protocol":"freedom"}]
    })))
    .unwrap();
    config.outbound[0].proxy_settings = Some(TypedMessage {
        r#type: "xray.proxy.freedom.Config".into(),
        value: vec![0x80],
    });
    let error = Runtime::from_proto(&config).err().unwrap().to_string();
    assert!(error.contains("invalid protobuf payload"), "{error}");
    let config = ConfigValue::Json(json!({
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[{"inboundTag":["one"],"outboundTag":"absent"}]}
    }));
    let error = Runtime::from_config_value(&config)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("unknown outbound tag \"absent\""), "{error}");

    let config = ConfigValue::Json(json!({
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[{"network":"tcp","port":"","outboundTag":"direct"}]}
    }));
    let error = Runtime::from_config_value(&config)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("empty routing port list"), "{error}");
}

type ProcessCall = (String, String, u16, String, u16);

struct MockProcessFinder {
    uid: AtomicI64,
    calls: Mutex<Vec<ProcessCall>>,
}

impl ProcessFinder for MockProcessFinder {
    fn find_process(
        &self,
        network: &str,
        src_ip: &str,
        src_port: u16,
        dest_ip: &str,
        dest_port: u16,
    ) -> i64 {
        self.calls.lock().unwrap().push((
            network.to_owned(),
            src_ip.to_owned(),
            src_port,
            dest_ip.to_owned(),
            dest_port,
        ));
        self.uid.load(Ordering::SeqCst)
    }
}

struct ResetMockProcessFinder;

impl Drop for ResetMockProcessFinder {
    fn drop(&mut self) {
        set_process_finder(None, 0);
    }
}

#[tokio::test]
async fn process_rule_selects_outbound_from_mock_process_finder_uid() {
    timeout(LIMIT, async {
        let _reset = ResetMockProcessFinder;
        let finder = Arc::new(MockProcessFinder {
            uid: AtomicI64::new(12345),
            calls: Mutex::new(Vec::new()),
        });
        set_process_finder(Some(finder.clone()), 0);
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"tag":"socks","protocol":"socks"}],
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"drop","protocol":"blackhole"}
            ],
            "routing":{"rules":[{"process":["12345"],"outboundTag":"drop"}]}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;

        let (mut blocked, status) = socks(proxy, false, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::GeneralFailure);
        assert_eq!(blocked.read(&mut [0]).await.unwrap(), 0);
        {
            let calls = finder.calls.lock().unwrap();
            let (network, src_ip, src_port, dest_ip, dest_port) =
                calls.last().expect("process finder was not called");
            assert_eq!(network, "tcp");
            assert_eq!(src_ip, "127.0.0.1");
            assert_ne!(*src_port, 0);
            assert_eq!(dest_ip, &origin_addr.ip().to_string());
            assert_eq!(*dest_port, origin_addr.port());
        }

        // The same rule must stop matching when the finder reports another UID.
        finder.uid.store(67890, Ordering::SeqCst);
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut bytes = [0u8; 2];
            stream.read_exact(&mut bytes).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
        });
        let (mut allowed, status) = socks(proxy, false, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        allowed.write_all(b"ok").await.unwrap();
        let mut reply = [0u8; 2];
        allowed.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        origin_task.await.unwrap();
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn runtime_lists_tun_tags_and_validates_logs_without_starting() {
    let dir = tempfile::tempdir().unwrap();
    let error_log = dir.path().join("error.log");
    let access_log = dir.path().join("access.log");
    let config = json!({
        "log":{
            "loglevel":"debug",
            "error":error_log.to_string_lossy(),
            "access":access_log.to_string_lossy()
        },
        "inbounds":[
            {"tag":"tun-first","protocol":"tun","settings":{"name":"tunfirst","mtu":1400}},
            {"tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks"},
            {"tag":"tun-second","protocol":"tun","settings":{"name":"tunsecond","mtu":1400}}
        ],
        "outbounds":[{"tag":"direct","protocol":"freedom"}]
    });
    let validated = runtime(config);
    assert_eq!(validated.tun_inbound_tags(), ["tun-first", "tun-second"]);
    assert!(!validated.is_running());
    assert!(!error_log.exists());
    assert!(!access_log.exists());
    validated.validate_for_test().unwrap();
    assert!(error_log.exists());
    assert!(access_log.exists());
    assert!(!validated.is_running());
    assert!(validated.local_addrs().is_empty());
    // Validation is repeatable and leaves the runtime startable/inactive.
    validated.validate_for_test().unwrap();
    drop(validated);

    let missing = dir.path().join("missing").join("error.log");
    let broken = runtime(json!({
        "log":{"loglevel":"debug","error":missing.to_string_lossy()},
        "outbounds":[{"tag":"direct","protocol":"freedom"}]
    }));
    let error = broken.validate_for_test().unwrap_err();
    assert!(matches!(error, RuntimeError::Config(_)));
    assert!(error.to_string().contains("could not open log"), "{error}");
}

#[test]
fn routing_attributes_local_os_and_user_level_are_accepted() {
    let value = json!({
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[
            {"attrs":{"X-Test":"^v"},"outboundTag":"direct"},
            {"localOS":["Linux"],"outboundTag":"direct"},
            {"userLevel":"1-3","outboundTag":"direct"}
        ]}
    });
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap();

    let invalid = json!({
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[
            {"userLevel":"70000","outboundTag":"direct"}
        ]}
    });
    assert!(Runtime::from_config_value(&ConfigValue::Json(invalid)).is_err());
}

#[tokio::test]
async fn dial_tcp_outbound_uses_named_outbound_and_reports_errors() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let target: Destination = origin_addr.to_string().parse().unwrap();
        let runtime = runtime(json!({
            "outbounds":[
                {"tag":"direct","protocol":"freedom"},
                {"tag":"drop","protocol":"blackhole"}
            ]
        }));
        assert!(!runtime.is_running());
        let error = runtime
            .dial_tcp_outbound("direct", target.clone())
            .await
            .err()
            .expect("dial before start must fail");
        assert!(matches!(error, RuntimeError::Dial(_)));
        assert!(error.to_string().contains("not running"), "{error}");

        runtime.start().await.unwrap();
        assert!(runtime.is_running());
        let server = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut bytes = [0u8; 4];
            stream.read_exact(&mut bytes).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
        });
        let mut stream = runtime
            .dial_tcp_outbound("direct", target.clone())
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        server.await.unwrap();

        let error = runtime
            .dial_tcp_outbound("drop", target.clone())
            .await
            .err()
            .expect("blackhole outbound must fail");
        assert!(matches!(error, RuntimeError::Dial(_)));
        assert!(error.to_string().contains("blackhole"), "{error}");

        let error = runtime
            .dial_tcp_outbound("missing", target.clone())
            .await
            .err()
            .expect("unknown outbound tag must fail");
        assert!(matches!(error, RuntimeError::Dial(_)));
        assert!(
            error.to_string().contains("unknown outbound tag"),
            "{error}"
        );

        runtime.shutdown().await.unwrap();
        assert!(!runtime.is_running());
        let error = runtime
            .dial_tcp_outbound("direct", target)
            .await
            .err()
            .expect("dial after shutdown must fail");
        assert!(matches!(error, RuntimeError::Dial(_)));
    })
    .await
    .unwrap();
}

async fn socks_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    tcp.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::UdpAssociate,
            destination: "udp:0.0.0.0:0".parse().unwrap(),
        },
        &mut request,
    )
    .unwrap();
    tcp.write_all(&request).await.unwrap();
    let mut reply = vec![0; 4];
    tcp.read_exact(&mut reply).await.unwrap();
    let address_size = match reply[3] {
        1 => 4,
        4 => 16,
        other => panic!("unexpected relay ATYP {other}"),
    };
    reply.resize(4 + address_size + 2, 0);
    tcp.read_exact(&mut reply[4..]).await.unwrap();
    let (reply, _) = decode_reply(&reply).unwrap();
    assert_eq!(reply.code, Socks5ReplyCode::Success);
    (
        tcp,
        format!("{}:{}", reply.address, reply.port).parse().unwrap(),
    )
}

#[tokio::test]
async fn freedom_firewall_blocks_by_rule_order_network_port_and_ip() {
    timeout(Duration::from_secs(10), async {
        let blocked = listener().await;
        let blocked_addr = blocked.local_addr().unwrap();
        let allowed = listener().await;
        let allowed_addr = allowed.local_addr().unwrap();
        let port = blocked_addr.port();
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[
                {"action":"block","network":"udp","port":port,"ip":["127.0.0.1/32"],"delay":"0-0"},
                {"action":"block","network":"tcp","port":format!("{port}-{port}"),"ip":["127.0.0.0/8"],"delay":"0-0"},
                {"action":"allow","ip":["127.0.0.1/32"]}
            ]}}]
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;

        let (mut blocked_client, status) = socks(proxy, false, &blocked_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), blocked_client.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(
            timeout(Duration::from_millis(200), blocked.accept())
                .await
                .is_err(),
            "blocked target was dialed"
        );
        drop(blocked_client);

        let origin = tokio::spawn(async move {
            let (mut stream, _) = allowed.accept().await.unwrap();
            let mut payload = [0u8; 4];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let (mut allowed_client, status) = socks(proxy, false, &allowed_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        allowed_client.write_all(b"ping").await.unwrap();
        let mut payload = [0u8; 4];
        allowed_client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ping");
        origin.await.unwrap();
        drop(allowed_client);
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn freedom_firewall_udp_rules_block_and_allow_datagrams() {
    timeout(Duration::from_secs(10), async {
        let blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blocked_addr = blocked.local_addr().unwrap();
        let allowed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let allowed_addr = allowed.local_addr().unwrap();
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks","settings":{"udp":true}}],
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[
                {"action":"block","network":"udp","port":blocked_addr.port(),
                 "ip":["127.0.0.1/32"],"delay":"0-0"}
            ]}}]
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (_control, relay) = socks_associate(proxy).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let blocked_target = Destination::new(
            Network::Udp,
            Address::from(blocked_addr.ip()),
            Port::new(blocked_addr.port()),
        )
        .unwrap();
        let mut frame = Vec::new();
        encode_udp_packet(&blocked_target, b"denied", &mut frame).unwrap();
        client.send_to(&frame, relay).await.unwrap();
        let mut buffer = [0u8; 2048];
        assert!(
            timeout(Duration::from_millis(250), client.recv_from(&mut buffer))
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(250), blocked.recv_from(&mut buffer))
                .await
                .is_err(),
            "blocked UDP target received a datagram"
        );

        let allowed_task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            let (size, peer) = allowed.recv_from(&mut buffer).await.unwrap();
            allowed.send_to(&buffer[..size], peer).await.unwrap();
        });
        let allowed_target = Destination::new(
            Network::Udp,
            Address::from(allowed_addr.ip()),
            Port::new(allowed_addr.port()),
        )
        .unwrap();
        let mut frame = Vec::new();
        encode_udp_packet(&allowed_target, b"allowed", &mut frame).unwrap();
        client.send_to(&frame, relay).await.unwrap();
        let (size, from) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, relay);
        let (source, payload) = decode_udp_packet(&buffer[..size]).unwrap();
        assert_eq!(source, allowed_target);
        assert_eq!(payload, b"allowed");
        allowed_task.await.unwrap();
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn freedom_udp_blackhole_delivers_one_reply_then_closes_xudp() {
    use xrustcore_proxy::vless::{VlessClientConfig, connect_vless_mux};

    const ID: &str = "11111111-2222-4333-8444-555555555555";
    timeout(Duration::from_secs(10), async {
        let rule = json!({
            "action":"block", "delay":"1-1",
            "reply":{"type":"custom","customResponseData":"YmxvY2tlZA=="}
        });
        let mut resolved_rule = rule.clone();
        resolved_rule["network"] = json!("udp");
        resolved_rule["ip"] = json!(["127.0.0.1/32"]);
        for (rule, targets) in [
            (rule, ["udp:no-lookup.invalid:9", "udp:[::1]:9"]),
            (resolved_rule, ["udp:blocked.test:9", "udp:127.0.0.1:9"]),
        ] {
            let runtime = runtime(json!({
                "dns":{"hosts":{"blocked.test":"127.0.0.1"}},
                "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"vless",
                    "settings":{"decryption":"none","clients":[{"id":ID}]}}],
                "outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"ForceIPv4","userLevel":1,"firewall":[rule]}}],
                "policy":{"levels":{"1":{"connIdle":1}}}
            }));
            runtime.start().await.unwrap();
            let wire = TcpStream::connect(runtime.local_addrs()[0].addr).await.unwrap();
            let mux = connect_vless_mux(wire, &VlessClientConfig::new(ID.parse().unwrap())).await.unwrap();
            let exchange = async |address: &str, global_id| {
                let target: Destination = address.parse().unwrap();
                let flow = mux.open_udp_session_with_global_id(target.clone(), global_id).await.unwrap();
                flow.send_to(target.clone(), b"request").await.unwrap();
                let (source, reply) = timeout(Duration::from_millis(750), flow.recv_packet()).await.unwrap().unwrap().unwrap();
                assert_eq!(source, target);
                assert_eq!(reply, b"blocked");
                // Freedom's own shorter connIdle must not end the blackhole
                // before the one-second reply grace and one-second delay.
                assert!(timeout(Duration::from_millis(1200), flow.recv_packet()).await.is_err());
                let terminal = timeout(Duration::from_secs(2), flow.recv_packet()).await.unwrap();
                assert!(matches!(terminal, Ok(None) | Err(_)), "{terminal:?}");
            };
            tokio::join!(exchange(targets[0], *b"domain!!"), exchange(targets[1], *b"literal!"));
            runtime.shutdown().await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn freedom_firewall_reply_custom_http_and_blackhole_response() {
    timeout(Duration::from_secs(10), async {
        const HTTP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        for (outbound, expected) in [
            (
                json!({"protocol":"freedom","settings":{"firewall":[{
                    "action":"block","delay":"0-0",
                    "reply":{"type":"custom","customResponseData":"YmxvY2tlZA=="}
                }]}}),
                b"blocked".as_slice(),
            ),
            (
                json!({"protocol":"freedom","settings":{"firewall":[{
                    "action":"block","delay":"0-0","reply":{"type":"http"}
                }]}}),
                HTTP_403,
            ),
            (
                json!({"protocol":"blackhole","settings":{"response":{
                    "type":"custom","customResponseData":"Y3VzdG9t"
                }}}),
                b"custom".as_slice(),
            ),
        ] {
            let runtime = runtime(json!({
                "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
                "outbounds":[outbound]
            }));
            runtime.start().await.unwrap();
            let proxy = runtime.local_addrs()[0].addr;
            let (mut client, status) = socks(proxy, false, "127.0.0.1:9").await;
            assert_eq!(status, Socks5ReplyCode::Success);
            let mut reply = Vec::new();
            timeout(Duration::from_secs(3), client.read_to_end(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply, expected);
            drop(client);
            runtime.close().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn freedom_final_rules_alias_and_firewall_precedence() {
    timeout(Duration::from_secs(10), async {
        let blocked = listener().await;
        let blocked_addr = blocked.local_addr().unwrap();
        let blocked_runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"freedom","settings":{
                "firewall":null,
                "finalRules":[{"action":"block","port":blocked_addr.port(),"delay":"0-0"}]
            }}]
        }));
        blocked_runtime.start().await.unwrap();
        let proxy = blocked_runtime.local_addrs()[0].addr;
        let (mut client, status) = socks(proxy, false, &blocked_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), client.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(
            timeout(Duration::from_millis(200), blocked.accept())
                .await
                .is_err()
        );
        drop(client);
        blocked_runtime.close().await.unwrap();

        let allowed = listener().await;
        let allowed_addr = allowed.local_addr().unwrap();
        let allowed_runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"freedom","settings":{
                "firewall":[{"action":"allow"}],
                "finalRules":[{"action":"block","delay":"0-0"}]
            }}]
        }));
        allowed_runtime.start().await.unwrap();
        let proxy = allowed_runtime.local_addrs()[0].addr;
        let origin = tokio::spawn(async move {
            let (mut stream, _) = allowed.accept().await.unwrap();
            let mut payload = [0u8; 2];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let (mut client, status) = socks(proxy, false, &allowed_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client.write_all(b"ok").await.unwrap();
        let mut payload = [0u8; 2];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ok");
        origin.await.unwrap();
        drop(client);
        allowed_runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn freedom_legacy_fragment_splits_and_rewrites_tls_hello() {
    timeout(Duration::from_secs(10), async {
        let first_listener = listener().await;
        let first_addr = first_listener.local_addr().unwrap();
        let chunks = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let collected = chunks.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = first_listener.accept().await.unwrap();
            loop {
                let mut buffer = [0u8; 64];
                match timeout(Duration::from_millis(250), stream.read(&mut buffer)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(size)) => collected.lock().unwrap().push(buffer[..size].to_vec()),
                }
            }
        });
        let first_runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"freedom","settings":{
                "fragment":{"packets":"","length":"2-2","interval":"50-50","maxSplit":"0-0"}
            }}]
        }));
        first_runtime.start().await.unwrap();
        let proxy = first_runtime.local_addrs()[0].addr;
        let (mut client, status) = socks(proxy, false, &first_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client.write_all(b"abcdef").await.unwrap();
        client.shutdown().await.unwrap();
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *chunks.lock().unwrap(),
            [b"ab".to_vec(), b"cd".to_vec(), b"ef".to_vec()]
        );
        drop(client);
        first_runtime.close().await.unwrap();

        let second_listener = listener().await;
        let second_addr = second_listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = second_listener.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            received
        });
        let second_runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"freedom","settings":{
                "fragment":{"packets":"tlshello","length":"2-2","interval":"5-5","maxSplit":"0-0"}
            }}]
        }));
        second_runtime.start().await.unwrap();
        let proxy = second_runtime.local_addrs()[0].addr;
        let (mut client, status) = socks(proxy, false, &second_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client
            .write_all(&[22, 3, 1, 0, 6, b'a', b'b', b'c', b'd', b'e', b'f'])
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let received = timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received,
            [
                22, 3, 1, 0, 2, b'a', b'b', 22, 3, 1, 0, 2, b'c', b'd', 22, 3, 1, 0, 2, b'e', b'f'
            ]
        );
        drop(client);
        second_runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn freedom_legacy_fragment_max_split_preserves_trailing_bytes() {
    timeout(Duration::from_secs(10), async {
        let target = listener().await;
        let target_addr = target.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            received
        });
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
            "outbounds":[{"protocol":"freedom","settings":{
                "fragment":{"packets":"tlshello","length":"2-2","interval":"0-0","maxSplit":"3-3"}
            }}]
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (mut client, status) = socks(proxy, false, &target_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client
            .write_all(b"\x16\x03\x03\x00\x07abcdefgtail")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let received = timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received,
            b"\x16\x03\x03\x00\x02ab\x16\x03\x03\x00\x02cd\x16\x03\x03\x00\x03efgtail"
        );
        drop(client);
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn freedom_legacy_noises_precede_first_udp_packet_by_apply_to() {
    timeout(Duration::from_secs(10), async {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let recorded = seen.clone();
        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let Ok(Ok((size, peer))) =
                    timeout(Duration::from_secs(2), target.recv_from(&mut buffer)).await
                else {
                    break;
                };
                let data = buffer[..size].to_vec();
                recorded.lock().unwrap().push(data.clone());
                if data == b"payload" {
                    target.send_to(b"reply", peer).await.unwrap();
                    break;
                }
            }
        });
        let runtime = runtime(json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks","settings":{"udp":true}}],
            "outbounds":[{"protocol":"freedom","settings":{"noises":[
                {"type":"str","packet":"skip-v6","applyTo":"ipv6"},
                {"type":"str","packet":"noise-v4","applyTo":"ipv4","delay":"0-0"},
                {"type":"str","packet":"noise-ip","applyTo":"ip","delay":"0-0"}
            ]}}]
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (_control, relay) = socks_associate(proxy).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = Destination::new(
            Network::Udp,
            Address::from(target_addr.ip()),
            Port::new(target_addr.port()),
        )
        .unwrap();
        let mut frame = Vec::new();
        encode_udp_packet(&destination, b"payload", &mut frame).unwrap();
        client.send_to(&frame, relay).await.unwrap();
        let mut buffer = [0u8; 2048];
        let (size, from) = timeout(Duration::from_secs(3), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, relay);
        let (source, payload) = decode_udp_packet(&buffer[..size]).unwrap();
        assert_eq!(source, destination);
        assert_eq!(payload, b"reply");
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [
                b"noise-v4".to_vec(),
                b"noise-ip".to_vec(),
                b"payload".to_vec()
            ]
        );
        runtime.close().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn finalmask_filter_geoip_assets_use_runtime_env() {
    timeout(Duration::from_secs(10), async {
        let dir = tempfile::tempdir().unwrap();
        let list = GeoIpList {
            entry: vec![
                GeoIp {
                    code: "BLOCK".into(),
                    cidr: vec![Cidr {
                        ip: vec![127, 0, 0, 1],
                        prefix: 32,
                    }],
                    // The dataset's own reverse flag must be ignored by filter rules.
                    reverse_match: true,
                },
                GeoIp {
                    code: "OFFICE".into(),
                    cidr: vec![Cidr {
                        ip: vec![127, 0, 0, 2],
                        prefix: 32,
                    }],
                    reverse_match: false,
                },
            ],
        }
        .encode_to_vec();
        for file in ["geoip.dat", "office.dat"] {
            std::fs::write(dir.path().join(file), &list).unwrap();
        }
        let origin = listener().await;
        let target = origin.local_addr().unwrap();
        let runtime = runtime(json!({
            "env": {"xray.location.asset": dir.path()},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "socks",
                "streamSettings": {"finalmask": {"tcp": [{
                    "type": "filter",
                    "settings": {
                        "blockedSourceIPs": ["geoip:block"],
                        "allowedSourceIPs": ["ext:office.dat:office"]
                    }
                }]}}
            }],
            "outbounds": [{
                "protocol": "freedom",
                "streamSettings": {"finalmask": {"tcp": [{
                    "type": "filter",
                    "settings": {"blockedSourceIPs": ["geoip:block"]}
                }]}}
            }]
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        for source in ["127.0.0.1", "127.0.0.3"] {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
            let mut client = socket.connect(proxy).await.unwrap();
            match timeout(LIMIT, client.read(&mut [0])).await.unwrap() {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!("{source}: expected filter rejection, got {other:?}"),
            }
        }
        let (mut client, status) =
            socks_from(proxy, Some("127.0.0.2"), false, &target.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        client.write_all(b"ok").await.unwrap();
        let (mut server, _) = origin.accept().await.unwrap();
        let mut payload = [0u8; 2];
        server.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ok");
        server.write_all(b"ok").await.unwrap();
        client.read_exact(&mut payload).await.unwrap();
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn freedom_firewall_geoip_assets_and_inversion() {
    timeout(Duration::from_secs(10), async {
        let dir = tempfile::tempdir().unwrap();
        let list = GeoIpList {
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
        for file in ["geoip.dat", "office.dat"] {
            std::fs::write(dir.path().join(file), &list).unwrap();
        }
        for (rule, blocked) in [
            ("geoip:cn", true),
            ("ext:office.dat:CN", true),
            ("!geoip:cn", false),
        ] {
            let origin = listener().await;
            let addr = origin.local_addr().unwrap();
            let firewall = if blocked {
                json!([{"action":"block","ip":[rule],"delay":"0-0"}])
            } else {
                json!([
                    {"action":"block","ip":[rule],"delay":"0-0"},
                    {"action":"allow"}
                ])
            };
            let runtime = runtime(json!({
                "env":{"xray.location.asset":dir.path()},
                "geodata":{},
                "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],
                "outbounds":[{"protocol":"freedom","settings":{"firewall":firewall}}]
            }));
            runtime.start().await.unwrap();
            let proxy = runtime.local_addrs()[0].addr;
            if blocked {
                let (mut client, status) = socks(proxy, false, &addr.to_string()).await;
                assert_eq!(status, Socks5ReplyCode::Success, "{rule}");
                let mut byte = [0u8; 1];
                assert_eq!(
                    timeout(Duration::from_secs(2), client.read(&mut byte))
                        .await
                        .unwrap()
                        .unwrap(),
                    0
                );
                assert!(
                    timeout(Duration::from_millis(200), origin.accept())
                        .await
                        .is_err(),
                    "{rule}"
                );
                drop(client);
            } else {
                let task = tokio::spawn(async move {
                    let (mut stream, _) = origin.accept().await.unwrap();
                    let mut payload = [0u8; 2];
                    stream.read_exact(&mut payload).await.unwrap();
                    stream.write_all(&payload).await.unwrap();
                });
                let (mut client, status) = socks(proxy, false, &addr.to_string()).await;
                assert_eq!(status, Socks5ReplyCode::Success, "{rule}");
                client.write_all(b"ok").await.unwrap();
                let mut payload = [0u8; 2];
                client.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"ok", "{rule}");
                task.await.unwrap();
                drop(client);
            }
            runtime.close().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[test]
fn freedom_proto_accepts_reversed_fragment_and_noise_ranges() {
    let mut config = build_config(&ConfigValue::Json(json!({
        "outbounds":[{"tag":"direct","protocol":"freedom"}]
    })))
    .unwrap();
    config.outbound[0].proxy_settings = Some(TypedMessage::pack(&freedom_proto::Config {
        fragment: Some(freedom_proto::Fragment {
            packets_from: 0,
            packets_to: 1,
            length_min: 5,
            length_max: 0,
            interval_min: 0,
            interval_max: 0,
            max_split_min: 1,
            max_split_max: 0,
        }),
        noises: vec![freedom_proto::Noise {
            apply_to: "ip".into(),
            length_min: 5,
            length_max: 0,
            ..Default::default()
        }],
        ..Default::default()
    }));
    Runtime::from_proto(&config).unwrap();
}

#[test]
fn freedom_proto_validation_rejects_invalid_fragment_noise_reply_and_action() {
    let cases = [
        (
            freedom_proto::Config {
                fragment: Some(freedom_proto::Fragment {
                    length_min: 0,
                    length_max: 16,
                    ..Default::default()
                }),
                ..Default::default()
            },
            "LengthMin",
        ),
        (
            freedom_proto::Config {
                noises: vec![freedom_proto::Noise {
                    packet: b"x".to_vec(),
                    apply_to: "ipv5".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            "applyTo",
        ),
        (
            freedom_proto::Config {
                noises: vec![freedom_proto::Noise {
                    apply_to: "ip".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            "lengthMin",
        ),
        (
            freedom_proto::Config {
                firewall: vec![freedom_proto::FirewallConfig {
                    action: RuleAction::Block.into(),
                    reply: Some(Reply {
                        r#type: "smtp".into(),
                        custom_response_data: Vec::new(),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            },
            "unknown firewall reply",
        ),
        (
            freedom_proto::Config {
                firewall: vec![freedom_proto::FirewallConfig {
                    action: 99,
                    ..Default::default()
                }],
                ..Default::default()
            },
            "unknown firewall action",
        ),
    ];
    for (settings, expected) in cases {
        let mut config = build_config(&ConfigValue::Json(json!({
            "outbounds":[{"tag":"direct","protocol":"freedom"}]
        })))
        .unwrap();
        config.outbound[0].proxy_settings = Some(TypedMessage::pack(&settings));
        let Err(error) = Runtime::from_proto(&config) else {
            panic!("invalid Freedom settings were accepted");
        };
        let error = error.to_string();
        assert!(error.contains(expected), "{error}");
    }
}

async fn read_webhook_request<S>(stream: &mut S) -> (String, Vec<u8>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut data = Vec::new();
    let mut buffer = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut buffer).await.unwrap();
        assert!(read > 0, "unexpected EOF while reading webhook request");
        data.extend_from_slice(&buffer[..read]);
        if let Some(index) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break index;
        }
    };
    let head = String::from_utf8_lossy(&data[..header_end]).into_owned();
    let mut content_length = 0usize;
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().unwrap();
        }
    }
    let body_start = header_end + 4;
    while data.len() < body_start + content_length {
        let read = stream.read(&mut buffer).await.unwrap();
        assert!(read > 0, "unexpected EOF while reading webhook body");
        data.extend_from_slice(&buffer[..read]);
    }
    (head, data[body_start..body_start + content_length].to_vec())
}

async fn respond_webhook<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
}

fn webhook_socks_runtime(rule: Value) -> Runtime {
    runtime(json!({
        "inbounds":[{
            "tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks",
            "settings":{"auth":"password","accounts":[{"user":"user","pass":"pass"}]}
        }],
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[rule]}
    }))
}

#[tokio::test]
async fn routing_webhook_posts_event_and_deduplicates_by_email_ttl() {
    timeout(Duration::from_secs(10), async {
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let webhook = listener().await;
        let webhook_addr = webhook.local_addr().unwrap();
        let rule = json!({
            "inboundTag":["socks"],
            "outboundTag":"direct",
            "webhook":{
                "url":format!("http://{webhook_addr}/hook?x=1"),
                "deduplication":1,
                "headers":{"X-Custom":"value","Content-Type":"application/json"}
            }
        });
        let runtime = webhook_socks_runtime(rule);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;

        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        let source_port = client.local_addr().unwrap().port();
        drop(client);
        let (mut stream, _) = timeout(LIMIT, webhook.accept()).await.unwrap().unwrap();
        let (head, body) = read_webhook_request(&mut stream).await;
        respond_webhook(&mut stream, 200, "ok").await;
        let lower = head.to_ascii_lowercase();
        assert!(head.starts_with("POST /hook?x=1 HTTP/1.1\r\n"), "{head}");
        assert!(
            lower.contains("\r\ncontent-type: application/json\r\n"),
            "{head}"
        );
        assert!(lower.contains("\r\nx-custom: value\r\n"), "{head}");
        let event: Value = serde_json::from_slice(&body).unwrap();
        let object = event.as_object().unwrap();
        assert_eq!(object.len(), 13, "{event}");
        for key in [
            "email",
            "level",
            "protocol",
            "network",
            "source",
            "destination",
            "originalTarget",
            "routeTarget",
            "inboundTag",
            "inboundName",
            "inboundLocal",
            "outboundTag",
            "ts",
        ] {
            assert!(object.contains_key(key), "missing {key}: {event}");
        }
        assert_eq!(event["email"], "user");
        assert_eq!(event["level"], 0);
        assert_eq!(event["protocol"], "");
        assert_eq!(event["network"], "tcp");
        assert_eq!(event["source"], format!("127.0.0.1:{source_port}"));
        assert_eq!(
            event["destination"],
            format!("127.0.0.1:{}", origin_addr.port())
        );
        assert_eq!(
            event["originalTarget"],
            format!("tcp:127.0.0.1:{}", origin_addr.port())
        );
        assert!(event["routeTarget"].is_null());
        assert_eq!(event["inboundTag"], "socks");
        assert_eq!(event["inboundName"], "socks");
        assert_eq!(event["inboundLocal"], format!("127.0.0.1:{}", proxy.port()));
        assert_eq!(event["outboundTag"], "direct");
        let timestamp = event["ts"].as_i64().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((now - timestamp).abs() <= 5, "{timestamp} vs {now}");

        // A duplicate email inside the TTL is suppressed.
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        assert!(
            timeout(Duration::from_millis(300), webhook.accept())
                .await
                .is_err(),
            "duplicate email within TTL must not be posted"
        );
        sleep(Duration::from_millis(900)).await;

        // Once the TTL has elapsed the same email fires again.
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = timeout(LIMIT, webhook.accept()).await.unwrap().unwrap();
        let (head, body) = read_webhook_request(&mut stream).await;
        respond_webhook(&mut stream, 200, "ok").await;
        assert!(head.starts_with("POST /hook?x=1 HTTP/1.1\r\n"), "{head}");
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["email"], "user");
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_webhook_fires_once_per_loopback_hop_with_original_user() {
    timeout(Duration::from_secs(10), async {
        let origin = listener().await;
        let origin_port = origin.local_addr().unwrap().port();
        let webhook = listener().await;
        let url = format!("http://{}/hook", webhook.local_addr().unwrap());
        let runtime = runtime(json!({
            "dns":{"hosts":{"resolved.test":"127.0.0.1"}},
            "inbounds":[{
                "tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks",
                "sniffing":{"enabled":true,"destOverride":["http"],"routeOnly":true},
                "settings":{
                    "auth":"password","accounts":[{"user":"user","pass":"pass"}],"userLevel":7
                }
            }],
            "outbounds":[
                {"tag":"drop","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom"},
                {"tag":"loop","protocol":"loopback","targetStrategy":"ForceIPv4",
                 "settings":{"inboundTag":"redispatched"}}
            ],
            "routing":{
                "balancers":[{"tag":"egress","selector":["direct"]}],
                "rules":[
                    {"inboundTag":["socks"],"outboundTag":"loop","webhook":{"url":url}},
                    {
                        "inboundTag":["redispatched"],"userLevel":"7","balancerTag":"egress",
                        "webhook":{"url":url}
                    }
                ]
            }
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (mut client, status) =
            socks(proxy, true, &format!("resolved.test:{origin_port}")).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        let request = b"GET / HTTP/1.1\r\nHost: route-only.test\r\n\r\n";
        client.write_all(request).await.unwrap();
        let (mut target, _) = origin.accept().await.unwrap();
        let mut received = vec![0; request.len()];
        target.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request);
        let source = client.local_addr().unwrap().to_string();
        let mut inbound_tags = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = timeout(LIMIT, webhook.accept()).await.unwrap().unwrap();
            let (_, body) = read_webhook_request(&mut stream).await;
            respond_webhook(&mut stream, 200, "ok").await;
            let event: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(event["email"], "user");
            assert_eq!(event["level"], 7);
            assert_eq!(event["source"], source);
            assert_eq!(event["inboundName"], "socks");
            assert_eq!(
                event["routeTarget"],
                format!("tcp:route-only.test:{origin_port}")
            );
            let inbound_tag = event["inboundTag"].as_str().unwrap();
            match inbound_tag {
                "socks" => {
                    assert_eq!(event["outboundTag"], "loop");
                    assert_eq!(
                        event["originalTarget"],
                        format!("tcp:resolved.test:{origin_port}")
                    );
                }
                "redispatched" => {
                    assert_eq!(event["outboundTag"], "direct");
                    assert_eq!(
                        event["originalTarget"],
                        format!("tcp:127.0.0.1:{origin_port}")
                    );
                }
                _ => panic!("unexpected webhook: {event}"),
            }
            inbound_tags.push(inbound_tag.to_owned());
        }
        inbound_tags.sort();
        assert_eq!(inbound_tags, ["redispatched", "socks"]);
        assert!(
            timeout(Duration::from_millis(200), webhook.accept())
                .await
                .is_err(),
            "each winning hop must fire only once"
        );
        drop(client);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn routing_webhook_config_is_accepted() {
    let runtime = runtime(json!({
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[{
            "inboundTag":["in"],"outboundTag":"direct",
            "webhook":{
                "url":"http://127.0.0.1:1/hook",
                "deduplication":60,
                "headers":{"X-Test":"value"}
            }
        }]}
    }));
    assert!(!runtime.is_running());
    assert!(
        Runtime::from_config_value(&ConfigValue::Json(json!({
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{"rules":[{
                "network":"tcp",
                "outboundTag":"direct",
                "webhook":{"url":"/tmp/missing.sock:/hook"}
            }]}
        })))
        .is_ok()
    );
}

#[tokio::test]
async fn routing_webhook_only_fires_for_the_winning_rule() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let winning = listener().await;
        let winning_addr = winning.local_addr().unwrap();
        let other = listener().await;
        let other_addr = other.local_addr().unwrap();
        let runtime = runtime(json!({
            "inbounds":[{
                "tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks",
                "settings":{"auth":"password","accounts":[{"user":"user","pass":"pass"}]}
            }],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{"rules":[
                {
                    "inboundTag":["other"],
                    "outboundTag":"direct",
                    "webhook":{"url":format!("http://{other_addr}/never")}
                },
                {
                    "inboundTag":["socks"],
                    "outboundTag":"direct",
                    "webhook":{"url":format!("http://{winning_addr}/winner")}
                }
            ]}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = timeout(LIMIT, winning.accept()).await.unwrap().unwrap();
        let (head, _) = read_webhook_request(&mut stream).await;
        respond_webhook(&mut stream, 200, "ok").await;
        assert!(head.starts_with("POST /winner HTTP/1.1\r\n"), "{head}");
        assert!(
            timeout(Duration::from_millis(200), other.accept())
                .await
                .is_err(),
            "non-winning rule webhook must not fire"
        );
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn routing_webhook_unix_socket_posts_event() {
    timeout(LIMIT, async {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("webhook.sock");
        let socket_listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let rule = json!({
            "inboundTag":["socks"],
            "outboundTag":"direct",
            "webhook":{"url":format!("{}:/hook", socket.to_string_lossy())}
        });
        let runtime = webhook_socks_runtime(rule);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = timeout(LIMIT, socket_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let (head, body) = read_webhook_request(&mut stream).await;
        respond_webhook(&mut stream, 200, "ok").await;
        assert!(head.starts_with("POST /hook HTTP/1.1\r\n"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("\r\nhost: localhost\r\n"),
            "{head}"
        );
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["email"], "user");
        assert_eq!(event["outboundTag"], "direct");
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_webhook_shutdown_cancels_in_flight_and_logs_failures() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let webhook = listener().await;
        let webhook_addr = webhook.local_addr().unwrap();
        let rule = json!({
            "inboundTag":["socks"],
            "outboundTag":"direct",
            "webhook":{"url":format!("http://{webhook_addr}/hang")}
        });
        let first_runtime = webhook_socks_runtime(rule);
        first_runtime.start().await.unwrap();
        let proxy = first_runtime.local_addrs()[0].addr;
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = timeout(LIMIT, webhook.accept()).await.unwrap().unwrap();
        let (_head, _body) = read_webhook_request(&mut stream).await;
        let started = std::time::Instant::now();
        timeout(Duration::from_secs(2), first_runtime.shutdown())
            .await
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "shutdown waited for the webhook timeout"
        );
        drop(stream);

        // Malformed URLs are accepted at config time and logged when fired.
        let directory = tempfile::tempdir().unwrap();
        let error_log = directory.path().join("error.log");
        let runtime = runtime(json!({
            "log":{"loglevel":"debug","error":error_log.to_string_lossy()},
            "inbounds":[{
                "tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks",
                "settings":{"auth":"password","accounts":[{"user":"user","pass":"pass"}]}
            }],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{"rules":[{
                "inboundTag":["socks"],"outboundTag":"direct",
                "webhook":{"url":"://bad url"}
            }]}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let mut logged = false;
        for _ in 0..100 {
            if std::fs::read_to_string(&error_log)
                .is_ok_and(|log| log.contains("webhook: request build failed"))
            {
                logged = true;
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        assert!(logged, "malformed webhook URL should log a build warning");
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn routing_webhook_abstract_unix_socket_supports_padded_at() {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as StdSocketAddr, UnixListener as StdUnixListener};

    timeout(LIMIT, async {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("xrust-webhook-{}-{unique}", std::process::id());
        let mut padded = name.as_bytes().to_vec();
        padded.resize(107, 0);
        let address = StdSocketAddr::from_abstract_name(&padded).unwrap();
        let std_listener = StdUnixListener::bind_addr(&address).unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let socket_listener = tokio::net::UnixListener::from_std(std_listener).unwrap();
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let rule = json!({
            "inboundTag":["socks"],
            "outboundTag":"direct",
            "webhook":{"url":format!("@@{name}:/hook")}
        });
        let runtime = webhook_socks_runtime(rule);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = timeout(LIMIT, socket_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let (head, body) = read_webhook_request(&mut stream).await;
        respond_webhook(&mut stream, 200, "ok").await;
        assert!(head.starts_with("POST /hook HTTP/1.1\r\n"), "{head}");
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["email"], "user");
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_webhook_reuses_a_connection_after_draining_the_response() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let webhook = listener().await;
        let runtime = webhook_socks_runtime(json!({
            "inboundTag":["socks"],"outboundTag":"direct",
            "webhook":{"url":format!("http://{}/hook", webhook.local_addr().unwrap())}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = webhook.accept().await.unwrap();
        let (head, _) = read_webhook_request(&mut stream).await;
        assert!(head.starts_with("POST /hook HTTP/1.1\r\n"), "{head}");
        assert!(
            head.contains("\r\nUser-Agent: Go-http-client/1.1\r\n"),
            "{head}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (head, _) = read_webhook_request(&mut stream).await;
        assert!(head.starts_with("POST /hook HTTP/1.1\r\n"), "{head}");
        respond_webhook(&mut stream, 200, "ok").await;
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_webhook_follows_redirects_with_go_method_rules() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let redirect = listener().await;
        let redirect_addr = redirect.local_addr().unwrap();
        let final_target = listener().await;
        let final_addr = final_target.local_addr().unwrap();
        let final_url = format!("http://{final_addr}/final?x=1");
        let rule = json!({
            "inboundTag":["socks"],
            "outboundTag":"direct",
            "webhook":{"url":format!("http://{redirect_addr}/start")}
        });
        let runtime = webhook_socks_runtime(rule);
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;

        // 307 preserves the POST method and JSON body.
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = timeout(LIMIT, redirect.accept()).await.unwrap().unwrap();
        let (head, body) = read_webhook_request(&mut stream).await;
        assert!(head.starts_with("POST /start HTTP/1.1\r\n"), "{head}");
        assert!(!body.is_empty());
        let response = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {final_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let (mut stream, _) = timeout(LIMIT, final_target.accept()).await.unwrap().unwrap();
        let (head, body) = read_webhook_request(&mut stream).await;
        respond_webhook(&mut stream, 200, "ok").await;
        assert!(head.starts_with("POST /final?x=1 HTTP/1.1\r\n"), "{head}");
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["email"], "user");

        // 302 changes the redirected request to GET without a body.
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = timeout(LIMIT, redirect.accept()).await.unwrap().unwrap();
        let (head, _body) = read_webhook_request(&mut stream).await;
        assert!(head.starts_with("POST /start HTTP/1.1\r\n"), "{head}");
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: {final_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let (mut stream, _) = timeout(LIMIT, final_target.accept()).await.unwrap().unwrap();
        let (head, body) = read_webhook_request(&mut stream).await;
        respond_webhook(&mut stream, 200, "ok").await;
        assert!(head.starts_with("GET /final?x=1 HTTP/1.1\r\n"), "{head}");
        assert!(body.is_empty(), "302 redirect should drop the POST body");
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_webhook_empty_email_skips_dedup_and_failed_balancer_does_not_fire() {
    timeout(Duration::from_secs(10), async {
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let webhook = listener().await;
        let webhook_addr = webhook.local_addr().unwrap();
        let first_runtime = runtime(json!({
            "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks","settings":{}}],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{"rules":[{
                "inboundTag":["socks"],
                "outboundTag":"direct",
                "webhook":{
                    "url":format!("http://{webhook_addr}/event"),
                    "deduplication":60
                }
            }]}
        }));
        first_runtime.start().await.unwrap();
        let proxy = first_runtime.local_addrs()[0].addr;
        for _ in 0..3 {
            let (client, status) = socks(proxy, false, &origin_addr.to_string()).await;
            assert_eq!(status, Socks5ReplyCode::Success);
            drop(client);
        }
        for _ in 0..3 {
            let (mut stream, _) = timeout(LIMIT, webhook.accept()).await.unwrap().unwrap();
            let (head, body) = read_webhook_request(&mut stream).await;
            respond_webhook(&mut stream, 200, "ok").await;
            assert!(head.starts_with("POST /event HTTP/1.1\r\n"), "{head}");
            let event: Value = serde_json::from_slice(&body).unwrap();
            assert!(event["email"].is_null(), "{event}");
            assert_eq!(event["level"], 0);
        }
        first_runtime.shutdown().await.unwrap();

        let failing = listener().await;
        let failing_addr = failing.local_addr().unwrap();
        let failing_runtime = runtime(json!({
            "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks","settings":{}}],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{
                "balancers":[{"tag":"empty","selector":["does-not-match"]}],
                "rules":[{
                    "inboundTag":["socks"],
                    "balancerTag":"empty",
                    "webhook":{"url":format!("http://{failing_addr}/never")}
                }]
            }
        }));
        failing_runtime.start().await.unwrap();
        let proxy = failing_runtime.local_addrs()[0].addr;
        let (client, status) = socks(proxy, false, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        assert!(
            timeout(Duration::from_millis(200), failing.accept())
                .await
                .is_err(),
            "failed balancer must not fire its rule webhook"
        );
        failing_runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_webhook_status_errors_log_warning_only() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let origin_addr = origin.local_addr().unwrap();
        let webhook = listener().await;
        let webhook_addr = webhook.local_addr().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let error_log = directory.path().join("error.log");
        let runtime = runtime(json!({
            "log":{"loglevel":"debug","error":error_log.to_string_lossy()},
            "inbounds":[{
                "tag":"socks","listen":"127.0.0.1","port":0,"protocol":"socks",
                "settings":{"auth":"password","accounts":[{"user":"user","pass":"pass"}]}
            }],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{"rules":[{
                "inboundTag":["socks"],"outboundTag":"direct",
                "webhook":{"url":format!("http://{webhook_addr}/fail")}
            }]}
        }));
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let (client, status) = socks(proxy, true, &origin_addr.to_string()).await;
        assert_eq!(status, Socks5ReplyCode::Success);
        drop(client);
        let (mut stream, _) = timeout(LIMIT, webhook.accept()).await.unwrap().unwrap();
        let (_head, _body) = read_webhook_request(&mut stream).await;
        respond_webhook(&mut stream, 500, "failure body").await;
        let mut logged = false;
        for _ in 0..100 {
            if std::fs::read_to_string(&error_log)
                .is_ok_and(|log| log.contains("[Warning] webhook: POST returned status 500"))
            {
                logged = true;
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        assert!(logged, "HTTP 500 should log a warning");
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
