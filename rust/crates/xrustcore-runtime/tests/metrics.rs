use std::{io::Read, net::SocketAddr, time::Duration};

use http::{Request, Response, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use prost::Message;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};
use xrustcore_api::{ApiClient, observatory::GetOutboundStatusRequest};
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
    parts: http::response::Parts,
    body: Bytes,
}

impl Reply {
    fn status(&self) -> u16 {
        self.parts.status.as_u16()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.parts.headers.get(name)?.to_str().ok()
    }

    fn json(&self) -> Value {
        assert_eq!(self.status(), 200);
        assert_eq!(
            self.header("content-type"),
            Some("application/json; charset=utf-8")
        );
        serde_json::from_slice(&self.body).unwrap()
    }

    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }

    fn profile(&self) -> Profile {
        assert!(self.body.starts_with(b"\x1f\x8b"));
        let mut bytes = Vec::new();
        flate2::read::GzDecoder::new(&self.body[..])
            .read_to_end(&mut bytes)
            .unwrap();
        Profile::decode(&*bytes).unwrap()
    }
}

async fn request(addr: SocketAddr, method: &str, path: &str) -> Reply {
    request_with_body(addr, method, path, "", "").await
}

async fn request_with_body(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: &str,
    body: &str,
) -> Reply {
    let socket = TcpStream::connect(addr).await.unwrap();
    let (mut client, connection) = http1::handshake(TokioIo::new(socket)).await.unwrap();
    let runner = tokio::spawn(connection);
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .header(header::CONNECTION, "close");
    if !content_type.is_empty() {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    let response: Response<_> = client
        .send_request(
            builder
                .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
                .unwrap(),
        )
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    runner.await.unwrap().unwrap();
    Reply { parts, body }
}

// Decode the independent minimum profile.proto fields used by these HTTP tests.
#[derive(Clone, PartialEq, Message)]
struct Profile {
    #[prost(message, repeated, tag = "1")]
    sample_type: Vec<ValueType>,
    #[prost(message, repeated, tag = "2")]
    sample: Vec<ProfileSample>,
    #[prost(string, repeated, tag = "6")]
    string_table: Vec<String>,
    #[prost(int64, tag = "9")]
    time_nanos: i64,
    #[prost(int64, tag = "10")]
    duration_nanos: i64,
}

#[derive(Clone, Copy, PartialEq, Message)]
struct ValueType {
    #[prost(int64, tag = "1")]
    kind: i64,
    #[prost(int64, tag = "2")]
    unit: i64,
}

#[derive(Clone, PartialEq, Message)]
struct ProfileSample {
    #[prost(uint64, repeated, tag = "1")]
    location_id: Vec<u64>,
    #[prost(int64, repeated, tag = "2")]
    value: Vec<i64>,
}

fn attachment(reply: &Reply, filename: &str) {
    assert_eq!(reply.status(), 200);
    assert_eq!(
        reply.header("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        reply.header("content-disposition"),
        Some(format!("attachment; filename=\"{filename}\"").as_str())
    );
    assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(reply.header("x-go-pprof"), None);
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
            "api": {"tag": "api", "listen": "127.0.0.1:0", "services": ["ObservatoryService"]},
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
        let mut api = ApiClient::connect(&runtime.api_addrs()[0].to_string(), LIMIT).await.unwrap();
        let mut response = api.observatory.get_outbound_status(GetOutboundStatusRequest {})
            .await.unwrap().into_inner().status.unwrap().status;
        let status = response.pop().unwrap();
        assert_eq!((status.last_seen_time, status.last_try_time), (0, 0));
        assert!(status.last_error_reason.is_empty());
        assert_eq!(status.health_ping.unwrap().average, average);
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
        let posted = request(addr, "POST", "/debug/vars").await;
        assert_eq!(posted.json()["cmdline"], vars["cmdline"]);
        assert_eq!(posted.header("x-content-type-options"), None);
        assert_eq!(posted.header("transfer-encoding"), Some("chunked"));
        assert_eq!(head.header("content-length"), None);
        let memory = vars["memstats"].as_object().unwrap();
        let integers = [
            "Alloc",
            "TotalAlloc",
            "Sys",
            "Lookups",
            "Mallocs",
            "Frees",
            "HeapAlloc",
            "HeapSys",
            "HeapIdle",
            "HeapInuse",
            "HeapReleased",
            "HeapObjects",
            "StackInuse",
            "StackSys",
            "MSpanInuse",
            "MSpanSys",
            "MCacheInuse",
            "MCacheSys",
            "BuckHashSys",
            "GCSys",
            "OtherSys",
            "NextGC",
            "LastGC",
            "PauseTotalNs",
            "NumGC",
            "NumForcedGC",
        ];
        assert_eq!(memory.len(), 32);
        for key in integers {
            assert!(memory[key].is_u64(), "{key}");
        }
        for key in ["PauseNs", "PauseEnd"] {
            let values = memory[key].as_array().unwrap();
            assert_eq!(values.len(), 256);
            assert!(values.iter().all(Value::is_u64));
        }
        for key in ["EnableGC", "DebugGC"] {
            assert!(memory[key].is_boolean());
        }
        assert!(memory["GCCPUFraction"].is_number());
        let sizes = memory["BySize"].as_array().unwrap();
        assert_eq!(sizes.len(), 61);
        assert_eq!(sizes[0], json!({"Size": 0, "Mallocs": 0, "Frees": 0}));
        assert_eq!(sizes[60]["Size"], 18432);
        assert_eq!(memory["Alloc"], memory["HeapAlloc"]);
        #[cfg(target_os = "linux")]
        assert!(memory["Sys"].as_u64().unwrap() > 0);

        for method in ["GET", "HEAD", "POST"] {
            let redirect = request(addr, method, "/debug/pprof?a=1&b=2").await;
            assert_eq!(redirect.status(), 307);
            assert_eq!(redirect.header("location"), Some("/debug/pprof/?a=1&b=2"));
            assert_eq!(redirect.header("x-content-type-options"), None);
            if method == "GET" {
                assert_eq!(
                    redirect.text(),
                    "<a href=\"/debug/pprof/?a=1&amp;b=2\">Temporary Redirect</a>.\n\n"
                );
            } else {
                assert!(redirect.body.is_empty());
            }
        }
        let index = request(addr, "GET", "/debug/pprof/?debug=1").await;
        assert_eq!(index.status(), 200);
        assert_eq!(
            index.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert!(index.text().contains("href='allocs?debug=1'"));
        assert!(index.text().contains("href=\"goroutine?debug=2\""));
        assert_eq!(index.header("x-content-type-options"), Some("nosniff"));
        let cmdline = request(addr, "GET", "/debug/pprof/cmdline").await;
        assert_eq!(cmdline.status(), 200);
        assert_eq!(
            cmdline.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            cmdline.text().split('\0').collect::<Vec<_>>(),
            vars["cmdline"]
                .as_array()
                .unwrap()
                .iter()
                .map(|arg| arg.as_str().unwrap())
                .collect::<Vec<_>>()
        );
        let unknown = request(addr, "POST", "/debug/pprof/unknown").await;
        assert_eq!(unknown.header("x-go-pprof"), Some("1"));
        assert_eq!(unknown.text(), "Unknown profile\n");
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
        assert_eq!(
            request(addr, "GET", "/debug/vars").await.json()["stats"],
            vars["stats"]
        );
        second.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pprof_named_profiles_match_go_query_and_payload_contract() {
    timeout(LIMIT, async {
        let runtime = runtime(json!({"metrics": {"listen": "127.0.0.1:0"}, "stats": {}})).unwrap();
        runtime.start().await.unwrap();
        let addr = runtime.metrics_addrs()[0];

        for (name, sample_type, prefix) in [
            ("allocs", "alloc_space", "heap profile:"),
            ("block", "delay", "--- contention:"),
            ("goroutine", "goroutine", "goroutine profile: total "),
            (
                "goroutineleak",
                "goroutineleak",
                "goroutineleak profile: total ",
            ),
            ("heap", "inuse_space", "heap profile:"),
            ("mutex", "contentions", "--- mutex:"),
            (
                "threadcreate",
                "threadcreate",
                "threadcreate profile: total ",
            ),
        ] {
            let path = format!("/debug/pprof/{name}");
            let binary = request(addr, "GET", &format!("{path}?debug=0&gc=1")).await;
            attachment(&binary, name);
            let profile = binary.profile();
            assert_eq!(profile.string_table[0], "");
            assert!(profile.time_nanos > 0);
            assert!(
                profile.sample_type.iter().any(|value| {
                    profile.string_table[value.kind as usize] == sample_type
                        && !profile.string_table[value.unit as usize].is_empty()
                }),
                "{name}"
            );
            for sample in &profile.sample {
                assert_eq!(sample.value.len(), profile.sample_type.len());
                assert!(!sample.location_id.is_empty());
            }
            let text = request(addr, "GET", &format!("{path}?debug=1")).await;
            assert_eq!(
                text.header("content-type"),
                Some("text/plain; charset=utf-8")
            );
            assert_eq!(text.header("content-disposition"), None);
            assert!(text.text().starts_with(prefix), "{}", text.text());
            let verbose = request(addr, "GET", &format!("{path}?debug=2")).await;
            assert_eq!(verbose.status(), 200);
            assert!(
                verbose
                    .text()
                    .starts_with(if name.starts_with("goroutine") {
                        "# XRustCore:"
                    } else {
                        prefix
                    })
            );
        }

        let negative = request(addr, "GET", "/debug/pprof/block?debug=-1").await;
        assert_eq!(
            negative.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
        assert!(negative.body.starts_with(b"\x1f\x8b"));
        let malformed = request(addr, "GET", "/debug/pprof/heap?debug=oops").await;
        attachment(&malformed, "heap");
        let head = request(addr, "HEAD", "/debug/pprof/heap").await;
        attachment(&head, "heap");
        assert!(head.body.is_empty());
        for (query, expected) in [
            (
                "seconds=0",
                "invalid value for \"seconds\" - must be a positive integer\n",
            ),
            (
                "seconds=0.25",
                "invalid value for \"seconds\" - must be a positive integer\n",
            ),
            (
                "seconds=9223372036854775808",
                "invalid value for \"seconds\" - must be a positive integer\n",
            ),
            (
                "seconds=1&debug=2",
                "seconds and debug params are incompatible\n",
            ),
        ] {
            let problem = request(addr, "GET", &format!("/debug/pprof/heap?{query}")).await;
            assert_eq!(problem.status(), 400);
            assert_eq!(problem.text(), expected);
            assert_eq!(problem.header("x-go-pprof"), Some("1"));
            assert_eq!(problem.header("x-content-type-options"), Some("nosniff"));
            assert_eq!(problem.header("content-disposition"), None);
        }

        let delta = request_with_body(
            addr,
            "POST",
            "/debug/pprof/heap?seconds=0",
            "application/x-www-form-urlencoded",
            "seconds=1",
        )
        .await;
        attachment(&delta, "heap-delta");
        assert!(delta.profile().duration_nanos >= 1_000_000_000);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[inline(never)]
fn pprof_symbol_probe() -> usize {
    std::hint::black_box(1234)
}

#[tokio::test]
async fn pprof_cpu_trace_and_symbol_and_disconnect() {
    timeout(LIMIT, async {
        let runtime = runtime(json!({"metrics": {"listen": "127.0.0.1:0"}, "stats": {}})).unwrap();
        runtime.start().await.unwrap();
        let addr = runtime.metrics_addrs()[0];

        let pc = pprof_symbol_probe as *const () as usize;
        let query = format!("{pc:#x}+0+invalid");
        let get = request(addr, "GET", &format!("/debug/pprof/symbol?{query}")).await;
        let post = request_with_body(addr, "POST", "/debug/pprof/symbol?0", "text/plain", &query).await;
        assert_eq!(get.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(get.header("content-type"), Some("text/plain; charset=utf-8"));
        assert!(get.text().starts_with("num_symbols: 1\n"));
        assert_eq!(get.body, post.body);
        #[cfg(all(target_os = "linux", debug_assertions))]
        assert!(get.text().contains(&format!("{pc:#x} metrics::pprof_symbol_probe")), "{}", get.text());
        let no_query = request(addr, "POST", &format!("/debug/pprof/symbol?{pc:#x}")).await;
        assert_eq!(no_query.text(), "num_symbols: 1\n");

        let busy = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(100));
            let until = std::time::Instant::now() + Duration::from_millis(350);
            while std::time::Instant::now() < until {
                std::hint::spin_loop();
            }
        });
        let (cpu, trace) = tokio::join!(
            request(addr, "GET", "/debug/pprof/profile?seconds=1"),
            request(addr, "GET", "/debug/pprof/trace?seconds=0.02"),
        );
        busy.join().unwrap();
        attachment(&cpu, "profile");
        let profile = cpu.profile();
        assert!(profile.duration_nanos >= 1_000_000_000);
        assert_eq!(profile.string_table[profile.sample_type[1].kind as usize], "cpu");
        assert_eq!(profile.string_table[profile.sample_type[1].unit as usize], "nanoseconds");
        #[cfg(target_os = "linux")]
        assert!(profile.sample.iter().any(|sample| sample.value[1] > 0));
        attachment(&trace, "trace");
        assert!(trace.body.starts_with(b"go 1.26 trace\0\0\0"));
        assert_eq!(trace.body.last(), Some(&52)); // EndOfGeneration
        let head_trace = request(addr, "HEAD", "/debug/pprof/trace?seconds=0.01").await;
        attachment(&head_trace, "trace");
        assert!(head_trace.body.is_empty());
        assert_eq!(head_trace.header("content-length"), None);

        let mut pending = TcpStream::connect(addr).await.unwrap();
        pending.write_all(b"GET /debug/pprof/profile?seconds=30 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        // Go's signed duration overflow makes this an immediate profile
        // whenever it can acquire the exclusive CPU profiling slot.
        let instant_profile = "/debug/pprof/profile?seconds=9223372036854775807";
        loop {
            let overlap = request(addr, "GET", instant_profile).await;
            if overlap.status() == 500 {
                assert_eq!(overlap.header("x-go-pprof"), Some("1"));
                assert_eq!(overlap.text(), "Could not enable CPU profiling: cpu profiling already in use\n");
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(request(addr, "GET", "/debug/vars").await.status(), 200);
        drop(pending);
        loop {
            let next = request(addr, "GET", instant_profile).await;
            if next.status() == 200 {
                attachment(&next, "profile");
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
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
                assert_eq!(request(addr, "GET", "/debug/vars").await.json()["stats"], vars["stats"]);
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
            .contains("core: duplicate app configuration: xray.app.metrics.Config"),
        "{error}"
    );
}
