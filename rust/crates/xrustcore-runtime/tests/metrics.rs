use std::{net::SocketAddr, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};
use xrustcore_config::ConfigValue;
use xrustcore_proto::{TypedMessage, xray};
use xrustcore_runtime::{Runtime, RuntimeError};

const LIMIT: Duration = Duration::from_secs(8);

fn runtime(config: Value) -> Result<Runtime, RuntimeError> {
    Runtime::from_config_value(&ConfigValue::Json(config))
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn tunnel(port: u16) -> Value {
    json!({
        "tag": "metrics-in", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1", "port": 1, "network": "tcp"}
    })
}

struct Reply {
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn status(&self) -> u16 {
        self.head
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then(|| value.trim()))
    }

    fn json(&self) -> Value {
        assert_eq!(self.status(), 200);
        assert_eq!(
            self.header("content-type"),
            Some("application/json; charset=utf-8")
        );
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn request(addr: SocketAddr, method: &str, path: &str) -> Reply {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).await.unwrap();
    let end = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    Reply {
        head: String::from_utf8(bytes[..end].to_vec()).unwrap(),
        body: bytes.split_off(end + 4),
    }
}

async fn http_origin(listener: TcpListener) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(socket.read_u8().await.unwrap());
    }
    sleep(Duration::from_millis(20)).await;
    socket
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}

async fn echo_through_socks(proxy: SocketAddr) {
    let origin = listener().await;
    let target = origin.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut bytes = [0; 4];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");
        socket.write_all(b"pong").await.unwrap();
    });
    let mut socket = TcpStream::connect(proxy).await.unwrap();
    socket.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let [port_high, port_low] = target.port().to_be_bytes();
    socket
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port_high, port_low])
        .await
        .unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket.write_all(b"ping").await.unwrap();
    let mut pong = [0; 4];
    socket.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
    echo.await.unwrap();
}

#[tokio::test]
async fn debug_vars_reports_live_traffic_and_observations_to_concurrent_clients() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let probe_url = format!("http://{}/health", origin.local_addr().unwrap());
        let probe = tokio::spawn(http_origin(origin));
        let runtime = runtime(json!({
            "metrics": {"tag": "diagnostics", "listen": "127.0.0.1:0"},
            "stats": {},
            "policy": {"system": {
                "statsInboundUplink": true, "statsInboundDownlink": true,
                "statsOutboundUplink": true, "statsOutboundDownlink": true
            }},
            "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 0, "protocol": "socks"}],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}},
                {"tag": "probe-alive", "protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}},
                {"tag": "probe-dead", "protocol": "blackhole"}
            ],
            "observatory": {"subjectSelector": ["probe-"], "probeUrl": probe_url,
                "probeInterval": "1h", "enableConcurrency": true}
        }))
        .unwrap();
        assert!(runtime.metrics_addrs().is_empty());
        runtime.start().await.unwrap();
        let addr = runtime.metrics_addrs()[0];
        assert_ne!(addr.port(), 0);
        assert_eq!(runtime.local_addrs().len(), 1);
        let before = request(addr, "GET", "/debug/vars").await.json();
        assert_eq!(before["stats"]["outbound"]["direct"], json!({"uplink": 0, "downlink": 0}));
        echo_through_socks(runtime.local_addrs()[0].addr).await;
        probe.await.unwrap();
        loop {
            if runtime.observatory_snapshot().unwrap().statuses.len() == 2 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }

        let stats = runtime.stats().unwrap();
        stats.add("user>>>test@example.org>>>traffic>>>uplink", i64::MAX);
        stats.add("user>>>test@example.org>>>traffic>>>downlink", i64::MIN);
        stats.add("user>>>test@example.org>>>online", 1);
        let mut requests = JoinSet::new();
        for _ in 0..16 {
            requests.spawn(request(addr, "GET", "/debug/vars?query=ignored"));
        }
        while let Some(reply) = requests.join_next().await {
            let vars = reply.unwrap().json();
            assert_eq!(vars.as_object().unwrap().len(), 4);
            assert!(vars["cmdline"][0].is_string());
            assert!(vars["memstats"].is_object());
            assert_eq!(vars["stats"]["outbound"]["direct"], json!({"uplink": 4, "downlink": 4}));
            assert!(vars["stats"]["inbound"]["socks"]["uplink"].as_i64().unwrap() >= 4);
            assert!(vars["stats"]["inbound"]["socks"]["downlink"].as_i64().unwrap() >= 4);
            assert_eq!(vars["stats"]["user"], json!({"test@example.org": {
                "uplink": i64::MAX, "downlink": i64::MIN
            }}));
            let alive = &vars["observatory"]["probe-alive"];
            assert_eq!(alive, &json!({
                "outbound_tag": "probe-alive", "alive": true, "delay": alive["delay"],
                "last_seen_time": alive["last_seen_time"], "last_try_time": alive["last_try_time"]
            }));
            assert!(alive["delay"].as_i64().unwrap() >= 1);
            assert_eq!(alive["last_seen_time"], alive["last_try_time"]);
            assert!(alive["last_try_time"].as_i64().unwrap() > 0);
            let dead = &vars["observatory"]["probe-dead"];
            assert_eq!(dead, &json!({
                "outbound_tag": "probe-dead", "delay": 99999999,
                "last_error_reason": dead["last_error_reason"], "last_try_time": dead["last_try_time"]
            }));
            assert!(!dead["last_error_reason"].as_str().unwrap().is_empty());
            assert!(dead["last_try_time"].as_i64().unwrap() > 0);
        }
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn burst_observatory_exports_health_ping_in_nanoseconds() {
    timeout(LIMIT, async {
        let origin = listener().await;
        let destination = format!("http://{}/health", origin.local_addr().unwrap());
        let probe = tokio::spawn(http_origin(origin));
        let runtime = runtime(json!({
            "metrics": {"listen": "127.0.0.1:0"},
            "outbounds": [{"tag": "direct", "protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "burstObservatory": {"subjectSelector": ["direct"], "pingConfig": {
                "destination": destination, "interval": "1h", "sampling": 1
            }}
        }))
        .unwrap();
        runtime.start().await.unwrap();
        probe.await.unwrap();
        let addr = runtime.metrics_addrs()[0];
        let status = loop {
            let vars = request(addr, "GET", "/debug/vars").await.json();
            if !vars["observatory"]["direct"].is_null() {
                break vars["observatory"]["direct"].clone();
            }
            sleep(Duration::from_millis(10)).await;
        };
        let ping = &status["health_ping"];
        assert_eq!(status, json!({
            "outbound_tag": "direct", "alive": true, "delay": status["delay"], "health_ping": ping,
        }));
        let average = ping["average"].as_i64().unwrap();
        assert!(average >= 1_000_000);
        assert_eq!(status["delay"], average / 1_000_000);
        assert_eq!(ping, &json!({
            "all": 1, "min": average, "max": average, "average": average, "deviation": average / 2
        }));
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn http_routes_shutdown_and_a_new_instance_on_the_same_port() {
    timeout(LIMIT, async {
        // A raw proto with no tag uses only the listener; JSON assigns "Metrics".
        let config = |listen: String| {
            Runtime::from_proto(&xray::core::Config {
                app: vec![TypedMessage::pack(&xray::app::metrics::Config {
                    listen,
                    tag: String::new(),
                })],
                ..Default::default()
            })
            .unwrap()
        };
        let first = config("127.0.0.1:0".into());
        first.start().await.unwrap();
        let addr = first.metrics_addrs()[0];
        let vars = request(addr, "GET", "/debug/vars").await.json();
        assert_eq!(
            vars["stats"],
            json!({"inbound": {}, "outbound": {}, "user": {}})
        );
        assert!(vars["observatory"].is_null());

        let head = request(addr, "HEAD", "/debug/vars").await;
        assert_eq!(head.status(), 200);
        assert_eq!(
            head.header("content-type"),
            Some("application/json; charset=utf-8")
        );
        assert!(head.body.is_empty());
        let denied = request(addr, "POST", "/debug/vars").await;
        assert_eq!(denied.status(), 405);
        assert_eq!(denied.header("allow"), Some("GET, HEAD"));

        let redirect = request(addr, "GET", "/debug/pprof").await;
        assert_eq!(redirect.status(), 301);
        assert_eq!(redirect.header("location"), Some("/debug/pprof/"));
        let index = request(addr, "GET", "/debug/pprof/").await;
        assert_eq!(index.status(), 200);
        assert_eq!(
            index.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        let cmdline = request(addr, "GET", "/debug/pprof/cmdline").await;
        assert_eq!(cmdline.status(), 200);
        assert_eq!(
            cmdline.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            String::from_utf8(cmdline.body)
                .unwrap()
                .split('\0')
                .collect::<Vec<_>>(),
            vars["cmdline"]
                .as_array()
                .unwrap()
                .iter()
                .map(|arg| arg.as_str().unwrap())
                .collect::<Vec<_>>()
        );
        for name in [
            "allocs",
            "block",
            "goroutine?debug=1",
            "heap",
            "mutex",
            "profile",
            "symbol",
            "threadcreate",
            "trace",
        ] {
            let profile = request(addr, "GET", &format!("/debug/pprof/{name}")).await;
            assert_eq!(profile.status(), 501, "{name}");
            assert_eq!(
                profile.header("content-type"),
                Some("text/plain; charset=utf-8")
            );
        }
        for path in ["/debug/pprof/unknown", "/metrics", "/debug/vars/"] {
            assert_eq!(request(addr, "GET", path).await.status(), 404, "{path}");
        }

        let mut partial = TcpStream::connect(addr).await.unwrap();
        partial
            .write_all(b"GET /debug/vars HTTP/1.1\r\n")
            .await
            .unwrap();
        first.shutdown().await.unwrap();
        assert!(first.metrics_addrs().is_empty());
        match partial.read_u8().await {
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) => {}
            other => panic!("expected closed HTTP connection, got {other:?}"),
        }
        first.shutdown().await.unwrap();
        assert!(first.start().await.is_err());
        let second = config(addr.to_string());
        second.start().await.unwrap();
        assert_eq!(second.metrics_addrs(), [addr]);
        assert_eq!(request(addr, "GET", "/debug/vars").await.json(), vars);
        second.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tag_only_and_default_json_tag_route_to_the_same_http_service() {
    timeout(LIMIT, async {
        for (setup, tag) in [
            (json!({"tag": "diagnostics"}), "diagnostics"),
            (json!({"listen": "[::1]:0"}), "Metrics"),
        ] {
            let runtime = runtime(json!({
                "metrics": setup, "stats": {},
                "policy": {"system": {"statsOutboundUplink": true, "statsOutboundDownlink": true}},
                "inbounds": [tunnel(0)],
                "outbounds": [{"tag": "direct", "protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}],
                "observatory": {},
                "routing": {"rules": [{"inboundTag": ["metrics-in"], "outboundTag": tag}]}
            }))
            .unwrap();
            runtime.start().await.unwrap();
            let vars = request(runtime.local_addrs()[0].addr, "GET", "/debug/vars")
                .await
                .json();
            assert_eq!(vars["observatory"], json!({}));
            assert!(vars["stats"]["outbound"].get(tag).is_none());
            if setup.get("listen").is_some() {
                let addr = runtime.metrics_addrs()[0];
                assert!(addr.ip().is_loopback() && addr.is_ipv6());
                assert_eq!(request(addr, "GET", "/debug/vars").await.json(), vars);
            } else {
                assert!(runtime.metrics_addrs().is_empty());
            }
            runtime.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_metrics_or_proxy_bind_rolls_back_earlier_listeners() {
    timeout(LIMIT, async {
        let blocked = listener().await;
        let reserved = listener().await;
        let taken = blocked.local_addr().unwrap();
        let available = reserved.local_addr().unwrap();
        drop(reserved);
        let metrics_busy = runtime(json!({
            "api": {"tag": "api", "listen": available.to_string()},
            "metrics": {"listen": taken.to_string()},
            "inbounds": [tunnel(0)]
        }))
        .unwrap();
        let error = metrics_busy.start().await.err().unwrap();
        assert!(error.to_string().contains("metrics listen"), "{error}");
        assert!(metrics_busy.metrics_addrs().is_empty());
        assert!(metrics_busy.local_addrs().is_empty());
        drop(TcpListener::bind(available).await.unwrap());

        let proxy_busy = runtime(json!({
            "metrics": {"listen": available.to_string()},
            "inbounds": [tunnel(taken.port())]
        }))
        .unwrap();
        let error = proxy_busy.start().await.err().unwrap();
        assert!(error.to_string().contains("metrics-in"), "{error}");
        assert!(proxy_busy.metrics_addrs().is_empty());
        TcpListener::bind(available).await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn rejects_invalid_metrics_configuration_before_binding() {
    for listen in [
        "/tmp/metrics.sock",
        "localhost",
        "::1:80",
        "[bad]:80",
        ":65536",
        "127.0.0.1:wrong",
    ] {
        let error = runtime(json!({"metrics": {"listen": listen}}))
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("invalid metrics listen address"),
            "{error}"
        );
    }
    let error = runtime(json!({
        "metrics": {"tag": "direct"},
        "outbounds": [{"tag": "direct", "protocol": "freedom","settings":{"firewall":[{"action":"allow"}]}}],
    }))
    .err()
    .unwrap();
    assert!(
        error.to_string().contains("conflicts with outbound"),
        "{error}"
    );

    let proto = |app| xray::core::Config {
        app,
        ..Default::default()
    };
    let empty = TypedMessage::pack(&xray::app::metrics::Config::default());
    let error = Runtime::from_proto(&proto(vec![empty])).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("must have a tag or listen address"),
        "{error}"
    );
    let tagged = TypedMessage::pack(&xray::app::metrics::Config {
        tag: "metrics".into(),
        listen: String::new(),
    });
    let error = Runtime::from_proto(&proto(vec![tagged.clone(), tagged]))
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("duplicate application \"xray.app.metrics.Config\""),
        "{error}"
    );
}
