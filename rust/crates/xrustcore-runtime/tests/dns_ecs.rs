use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_dns::wire::{Header, Message, Record, RecordClass, RecordData, RecordType};
use xrustcore_proto::{TypedMessage, xray::app::dns};
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(5);

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

fn config() -> Value {
    json!({
        "inbounds": [{"tag":"proxy", "listen":"127.0.0.1", "port":0, "protocol":"http"}],
        "outbounds": [
            {"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}],"domainStrategy":"ForceIPv4"}},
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

fn answer(query: &Message) -> Message {
    let mut reply = Message {
        header: Header {
            id: query.header.id,
            flags: query.header.flags | Header::RESPONSE,
        },
        questions: query.questions.clone(),
        ..Default::default()
    };
    for question in &query.questions {
        if question.qtype == RecordType::A {
            reply.answers.push(Record {
                name: question.name.clone(),
                class: RecordClass::IN,
                ttl: 60,
                data: RecordData::A(Ipv4Addr::LOCALHOST),
            });
        }
    }
    reply
}

struct MockDns {
    port: u16,
    seen: Arc<Mutex<Vec<Message>>>,
    task: JoinHandle<()>,
}

impl Drop for MockDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockDns {
    async fn udp() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let queries = seen.clone();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; 2048];
            loop {
                let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let query = Message::parse(&buffer[..size]).unwrap();
                queries.lock().unwrap().push(query.clone());
                let bytes = answer(&query).to_bytes().unwrap();
                socket.send_to(&bytes, peer).await.unwrap();
            }
        });
        Self { port, seen, task }
    }

    fn queries(&self) -> Vec<Message> {
        self.seen.lock().unwrap().clone()
    }
}

fn ecs_data(query: &Message) -> Vec<u8> {
    assert_eq!(query.additionals.len(), 1);
    let opt = &query.additionals[0];
    assert_eq!(opt.class, RecordClass(1350));
    assert_eq!(opt.ttl, 0xe000_8000);
    let RecordData::Opt(options) = &opt.data else {
        panic!("expected OPT record data");
    };
    assert_eq!(options.len(), 1);
    assert_eq!(options[0].code, 8);
    options[0].data.clone()
}

#[tokio::test]
async fn dns_client_subnet_global_override_and_cache() {
    let override_dns = MockDns::udp().await;
    let global_dns = MockDns::udp().await;
    let (port, echo) = echo_server().await;
    let mut value = config();
    value["dns"] = json!({
        "queryStrategy":"UseIPv4",
        "clientIp":"203.0.113.77",
        "servers":[
            {
                "address":"127.0.0.1","port":override_dns.port,
                "clientIp":"2001:db8::1",
                "domains":["full:override.test"],
                "skipFallback":true,"finalQuery":true
            },
            {"address":"127.0.0.1","port":global_dns.port}
        ]
    });
    let runtime = runtime(value);
    runtime.start().await.unwrap();
    let proxy = runtime.local_addrs()[0].addr;
    for name in [
        "override.test",
        "override.test",
        "global.test",
        "global.test",
    ] {
        assert!(request(proxy, name, port).await, "{name}");
    }
    runtime.shutdown().await.unwrap();

    let override_queries = override_dns.queries();
    assert_eq!(override_queries.len(), 1, "cached override lookup");
    assert_eq!(
        ecs_data(&override_queries[0]),
        [
            0x00, 0x02, 96, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    let global_queries = global_dns.queries();
    assert_eq!(global_queries.len(), 1, "cached global lookup");
    assert_eq!(
        ecs_data(&global_queries[0]),
        [0x00, 0x01, 24, 0, 0xcb, 0x00, 0x71]
    );
    echo.abort();
}

#[tokio::test]
async fn dns_without_client_ip_sends_no_opt() {
    let dns = MockDns::udp().await;
    let (port, echo) = echo_server().await;
    let mut value = config();
    value["dns"] = json!({
        "queryStrategy":"UseIPv4",
        "servers":[format!("udp+local://127.0.0.1:{}", dns.port)]
    });
    let runtime = runtime(value);
    runtime.start().await.unwrap();
    assert!(request(runtime.local_addrs()[0].addr, "no-ecs.test", port).await);
    runtime.shutdown().await.unwrap();
    let queries = dns.queries();
    assert_eq!(queries.len(), 1);
    assert!(queries[0].additionals.is_empty());
    echo.abort();
}

#[tokio::test]
async fn dns_use_system_strategy_starts_and_resolves_over_loopback() {
    let (ipv4, _ipv6) = xrustcore_dns::check_routes();
    for (global_strategy, server_strategy) in [("UseSystem", None), ("UseIPv4", Some("UseSystem"))]
    {
        let dns = MockDns::udp().await;
        let (port, echo) = echo_server().await;
        let mut server = json!({
            "address":"127.0.0.1","port":dns.port,"timeoutMs":500
        });
        if let Some(strategy) = server_strategy {
            server["queryStrategy"] = json!(strategy);
        }
        let mut value = config();
        value["dns"] = json!({
            "queryStrategy":global_strategy,
            "servers":[server]
        });
        let runtime = runtime(value);
        runtime.start().await.unwrap();
        if ipv4 {
            assert!(
                request(runtime.local_addrs()[0].addr, "usesystem.test", port).await,
                "{global_strategy}/{server_strategy:?}"
            );
            let queries = dns.queries();
            assert_eq!(queries.len(), 1, "{global_strategy}/{server_strategy:?}");
            assert_eq!(queries[0].questions[0].qtype, RecordType::A);
        }
        runtime.shutdown().await.unwrap();
        echo.abort();
    }
}

fn invalid_client_ip_error(global: &[u8], server: &[u8]) -> String {
    let mut value = config();
    value["dns"] = json!({
        "queryStrategy":"UseIPv4",
        "servers":["127.0.0.1"]
    });
    let mut built = build_config_with_env(&ConfigValue::Json(value)).unwrap();
    let app = built
        .config
        .app
        .iter_mut()
        .find(|message| message.r#type == "xray.app.dns.Config")
        .unwrap();
    let mut dns_config = app.unpack::<dns::Config>().unwrap();
    dns_config.client_ip = global.to_vec();
    dns_config.name_server[0].client_ip = server.to_vec();
    *app = TypedMessage::pack(&dns_config);
    Runtime::from_proto_with_env(&built.config, &built.platform_env())
        .err()
        .unwrap()
        .to_string()
}

#[test]
fn invalid_client_ip_lengths_are_rejected() {
    for (global, server) in [
        (vec![10, 0, 0], vec![]),
        (vec![10, 0, 0, 0, 1], vec![]),
        (vec![], vec![10, 0, 0]),
        (vec![], vec![10, 0, 0, 0, 1]),
    ] {
        let expected = format!(
            "unexpected client IP length {}",
            if global.is_empty() {
                server.len()
            } else {
                global.len()
            }
        );
        let error = invalid_client_ip_error(&global, &server);
        assert!(error.contains(&expected), "{error:?}");
    }
}
