use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use xrustcore_api::{
    ApiClient,
    handler::{AddOutboundRequest, RemoveOutboundRequest},
    routing::GetBalancerInfoRequest,
};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_runtime::{ObservationSnapshot, ObservatoryKind, OutboundStatus, Runtime};

const LIMIT: Duration = Duration::from_secs(3);
const OK: u8 = 0;
const DROP: u8 = 1;
const HANG: u8 = 2;
const TRUNCATE: u8 = 3;

struct Origin {
    addr: SocketAddr,
    mode: Arc<AtomicU8>,
    events: mpsc::Receiver<String>,
    task: JoinHandle<()>,
}

impl Origin {
    async fn start(marker: &'static str, delay: Duration, initial: u8) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mode = Arc::new(AtomicU8::new(initial));
        let server_mode = mode.clone();
        let (sender, events) = mpsc::channel(32);
        let task = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    Some(result) = clients.join_next(), if !clients.is_empty() => result.unwrap(),
                    accepted = listener.accept() => {
                        let (mut client, _) = accepted.unwrap();
                        let sender = sender.clone();
                        let server_mode = server_mode.clone();
                        clients.spawn(async move {
                            let Some(request) = read_header(&mut client).await else { return };
                            let probe = request.contains(" /health");
                            if probe {
                                let _ = sender.try_send(request.clone());
                                match server_mode.load(Ordering::Relaxed) {
                                    DROP => return,
                                    HANG => {
                                        let _ = client.read_u8().await;
                                        let _ = sender.try_send("closed".into());
                                        return;
                                    }
                                    TRUNCATE => {
                                        let _ = client.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nx").await;
                                        return;
                                    }
                                    _ => sleep(delay).await,
                                }
                            }
                            let (status, body) = if probe {
                                // Non-2xx is a successful reachability check in Go.
                                ("503 Service Unavailable", "")
                            } else {
                                ("200 OK", marker)
                            };
                            let response = format!(
                                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = client.write_all(response.as_bytes()).await;
                        });
                    }
                }
            }
        });
        Self {
            addr,
            mode,
            events,
            task,
        }
    }

    fn outbound(&self, tag: &str) -> Value {
        json!({"tag":tag, "protocol":"freedom", "settings":{"firewall":[{"action":"allow"}],"redirect":self.addr.to_string()}})
    }

    fn mode(&self, mode: u8) {
        self.mode.store(mode, Ordering::Relaxed);
    }

    async fn event(&mut self) -> String {
        timeout(LIMIT, self.events.recv()).await.unwrap().unwrap()
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_header(stream: &mut TcpStream) -> Option<String> {
    let mut bytes = Vec::new();
    while bytes.len() < 8192 {
        bytes.push(stream.read_u8().await.ok()?);
        if bytes.ends_with(b"\r\n\r\n") {
            return String::from_utf8(bytes).ok();
        }
    }
    None
}

fn routing_config(outbounds: Vec<Value>, strategy: Value, fallback: Option<&str>) -> Value {
    let mut balancer = json!({"tag":"pool", "selector":["node-"], "strategy":strategy});
    if let Some(tag) = fallback {
        balancer["fallbackTag"] = json!(tag);
    }
    json!({
        "inbounds":[{"tag":"proxy", "listen":"127.0.0.1", "port":0, "protocol":"http"}],
        "outbounds":outbounds,
        "dns":{"hosts":{"route.test":"127.0.0.1"}},
        "routing":{
            "domainStrategy":"IPIfNonMatch",
            "rules":[{"type":"field","ip":["127.0.0.1"],"balancerTag":"pool"}],
            "balancers":[balancer]
        }
    })
}

fn runtime(config: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(config)).unwrap()
}

async fn via_proxy(runtime: &Runtime) -> String {
    timeout(LIMIT, async {
        let mut client = TcpStream::connect(runtime.local_addrs()[0].addr)
            .await
            .unwrap();
        client
            .write_all(b"CONNECT route.test:80 HTTP/1.1\r\nHost: route.test:80\r\n\r\n")
            .await
            .unwrap();
        let response = read_header(&mut client).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        client
            .write_all(b"GET /route HTTP/1.1\r\nHost: route.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response.split_once("\r\n\r\n").unwrap().1.to_owned()
    })
    .await
    .unwrap()
}

fn status<'a>(snapshot: &'a ObservationSnapshot, tag: &str) -> &'a OutboundStatus {
    snapshot
        .statuses
        .iter()
        .find(|status| status.outbound_tag == tag)
        .unwrap()
}

async fn wait_snapshot(
    runtime: &Runtime,
    limit: Duration,
    ready: impl Fn(&ObservationSnapshot) -> bool,
) -> ObservationSnapshot {
    timeout(limit, async {
        loop {
            let snapshot = runtime.observatory_snapshot().unwrap();
            if ready(&snapshot) {
                return snapshot;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("expected observations before deadline")
}

#[tokio::test]
async fn least_ping_uses_tagged_probes_and_fails_over_after_dns_routing() {
    let mut fast = Origin::start("fast", Duration::from_millis(5), OK).await;
    let slow = Origin::start("slow", Duration::from_millis(140), OK).await;
    let backup = Origin::start("backup", Duration::ZERO, OK).await;
    let mut config = routing_config(
        vec![
            backup.outbound("backup"),
            slow.outbound("node-slow"),
            fast.outbound("node-fast"),
        ],
        json!({"type":"leastPing"}),
        Some("backup"),
    );
    config["observatory"] = json!({
        "subjectSelector":["node-", "node-fast"], "probeUrl":"http://probe.invalid/health?tagged=yes",
        "probeInterval":"50ms", "enableConcurrency":true
    });
    let runtime = runtime(config);
    assert!(runtime.observatory_snapshot().unwrap().statuses.is_empty());
    runtime.start().await.unwrap();
    let request = fast.event().await;
    assert!(
        request.starts_with("GET /health?tagged=yes HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request
            .to_ascii_lowercase()
            .contains("host: probe.invalid\r\n"),
        "{request}"
    );
    let both = wait_snapshot(&runtime, LIMIT, |snapshot| snapshot.statuses.len() == 2).await;
    let fast_status = status(&both, "node-fast");
    let slow_status = status(&both, "node-slow");
    assert!(fast_status.alive && slow_status.alive);
    assert!(fast_status.delay.unwrap() < slow_status.delay.unwrap());
    assert_eq!(via_proxy(&runtime).await, "fast");

    fast.mode(DROP);
    let failed = wait_snapshot(&runtime, LIMIT, |snapshot| {
        !status(snapshot, "node-fast").alive
    })
    .await;
    let failed = status(&failed, "node-fast");
    assert!(failed.last_seen.is_some());
    assert!(failed.last_try >= failed.last_seen.unwrap());
    assert!(failed.last_error.is_some());
    assert_eq!(via_proxy(&runtime).await, "slow");
    slow.mode(DROP);
    wait_snapshot(&runtime, LIMIT, |snapshot| {
        !status(snapshot, "node-slow").alive
    })
    .await;
    assert_eq!(via_proxy(&runtime).await, "backup");
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn observatory_and_shortlist_follow_new_and_removed_outbounds() {
    let node = Origin::start("added", Duration::ZERO, OK).await;
    let backup = Origin::start("backup", Duration::ZERO, OK).await;
    let mut config = routing_config(
        vec![backup.outbound("backup")],
        json!({"type":"leastPing"}),
        Some("backup"),
    );
    config["api"] =
        json!({"tag":"api","listen":"127.0.0.1:0","services":["HandlerService","RoutingService"]});
    config["observatory"] = json!({
        "subjectSelector":["node-"], "probeUrl":"http://probe.invalid/health", "probeInterval":"20ms"
    });
    let runtime = runtime(config);
    runtime.start().await.unwrap();
    assert_eq!(via_proxy(&runtime).await, "backup");
    let mut api = ApiClient::connect(&runtime.api_addrs()[0].to_string(), LIMIT)
        .await
        .unwrap();
    let config = build_config_with_env(&ConfigValue::Json(json!({
        "outbounds":[node.outbound("node-new")]
    })))
    .unwrap()
    .config
    .outbound
    .pop()
    .unwrap();
    api.handler
        .add_outbound(AddOutboundRequest {
            outbound: Some(config),
        })
        .await
        .unwrap();
    wait_snapshot(&runtime, LIMIT, |snapshot| {
        snapshot.statuses.iter().any(|entry| entry.alive)
    })
    .await;
    let info = GetBalancerInfoRequest { tag: "pool".into() };
    let shortlist = api
        .routing
        .get_balancer_info(info.clone())
        .await
        .unwrap()
        .into_inner()
        .balancer
        .unwrap()
        .principle_target
        .unwrap()
        .tag;
    assert_eq!(shortlist, ["node-new"]);
    assert_eq!(via_proxy(&runtime).await, "added");
    api.handler
        .remove_outbound(RemoveOutboundRequest {
            tag: "node-new".into(),
        })
        .await
        .unwrap();
    assert!(runtime.observatory_snapshot().unwrap().statuses.is_empty());
    let shortlist = api
        .routing
        .get_balancer_info(info)
        .await
        .unwrap()
        .into_inner()
        .balancer
        .unwrap()
        .principle_target
        .unwrap()
        .tag;
    assert_eq!(shortlist, [""]);
    assert_eq!(via_proxy(&runtime).await, "backup");
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn basic_probe_concurrency_and_shutdown_cancel_in_flight_requests() {
    for concurrent in [false, true] {
        let mut first = Origin::start("first", Duration::ZERO, HANG).await;
        let mut second = Origin::start("second", Duration::ZERO, OK).await;
        let runtime = runtime(json!({
            "outbounds":[first.outbound("a-first"), second.outbound("b-second")],
            "observatory":{"subjectSelector":[""], "probeUrl":"http://probe.invalid/health",
                "enableConcurrency":concurrent,"probeInterval":"1s"}
        }));
        runtime.start().await.unwrap();
        assert!(first.event().await.starts_with("GET "));
        let other_probe = timeout(Duration::from_millis(150), second.events.recv()).await;
        assert_eq!(other_probe.is_ok(), concurrent);
        timeout(Duration::from_secs(1), runtime.shutdown())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.event().await, "closed");
        let stopped = runtime.observatory_snapshot().unwrap();
        runtime.shutdown().await.unwrap();
        assert_eq!(runtime.observatory_snapshot().unwrap(), stopped);
        assert!(
            timeout(Duration::from_millis(50), first.events.recv())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn burst_uses_rolling_rtt_and_failure_rate_for_least_load() {
    let mut fast = Origin::start("fast", Duration::from_millis(3), OK).await;
    let slow = Origin::start("slow", Duration::from_millis(70), OK).await;
    let stalled = Origin::start("stalled", Duration::ZERO, HANG).await;
    let backup = Origin::start("backup", Duration::ZERO, OK).await;
    let mut config = routing_config(
        vec![
            backup.outbound("backup"),
            fast.outbound("node-fast"),
            slow.outbound("node-slow"),
            stalled.outbound("node-stalled"),
        ],
        json!({"type":"leastLoad","settings":{"tolerance":0.4,"expected":1}}),
        Some("backup"),
    );
    config["burstObservatory"] = json!({
        "subjectSelector":["node-"], "pingConfig":{
            "destination":"http://probe.invalid/health", "httpMethod":"GET",
            "sampling":2,"interval":"10s","timeout":"300ms"
        }
    });
    let runtime = runtime(config);
    runtime.start().await.unwrap();
    assert!(fast.event().await.starts_with("GET "));
    let first = wait_snapshot(&runtime, LIMIT, |snapshot| snapshot.statuses.len() == 3).await;
    assert_eq!(first.kind, ObservatoryKind::Burst);
    let quick = status(&first, "node-fast").burst.unwrap();
    assert_eq!((quick.all, quick.fail), (1, 0));
    assert_eq!(quick.average, quick.min);
    assert_eq!(quick.average, quick.max);
    assert_eq!(quick.deviation, quick.average / 2);
    let error = status(&first, "node-stalled");
    assert_eq!(error.burst.unwrap().fail, 1);
    assert_eq!(error.last_error.as_deref(), Some("HTTP probe timed out"));
    assert!(!error.alive);
    assert_eq!(via_proxy(&runtime).await, "fast");
    fast.mode(TRUNCATE);

    let second = wait_snapshot(&runtime, Duration::from_secs(13), |snapshot| {
        status(snapshot, "node-fast").burst.unwrap().all == 2
            && status(snapshot, "node-slow").burst.unwrap().all == 2
    })
    .await;
    let quick = status(&second, "node-fast");
    assert!(quick.alive);
    assert!(
        quick.last_error.is_some(),
        "GET must consume the response body"
    );
    assert_eq!(quick.burst.unwrap().fail, 1);
    assert_eq!(via_proxy(&runtime).await, "slow");
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn missing_observatory_uses_fallback_or_default() {
    let default = Origin::start("default", Duration::ZERO, OK).await;
    let candidate = Origin::start("candidate", Duration::ZERO, OK).await;
    let backup = Origin::start("backup", Duration::ZERO, OK).await;
    for (strategy, fallback, expected) in [
        ("leastPing", Some("backup"), "backup"),
        ("leastLoad", None, "default"),
    ] {
        let runtime = runtime(routing_config(
            vec![
                default.outbound("default"),
                candidate.outbound("node-one"),
                backup.outbound("backup"),
            ],
            json!({"type":strategy}),
            fallback,
        ));
        assert!(runtime.observatory_snapshot().is_none());
        runtime.start().await.unwrap();
        assert_eq!(via_proxy(&runtime).await, expected);
        runtime.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn both_observers_run_and_burst_connectivity_discounts_offline_failures() {
    let basic = Origin::start("basic", Duration::ZERO, OK).await;
    let burst = Origin::start("burst", Duration::ZERO, DROP).await;
    let mut connectivity = Origin::start("connectivity", Duration::ZERO, DROP).await;
    for offline in [true, false] {
        connectivity.mode(if offline { DROP } else { OK });
        let runtime = runtime(json!({
            "outbounds":[basic.outbound("basic"),burst.outbound("burst")],
            "observatory":{"subjectSelector":["basic"],"probeUrl":"http://probe.invalid/health"},
            "burstObservatory":{"subjectSelector":["burst"],"pingConfig":{
                "destination":"http://probe.invalid/health",
                "connectivity":format!("http://{}/health",connectivity.addr),
                "timeout":"200ms"
            }}
        }));
        runtime.start().await.unwrap();
        assert!(connectivity.event().await.starts_with("HEAD "));
        let preferred =
            wait_snapshot(&runtime, LIMIT, |snapshot| !snapshot.statuses.is_empty()).await;
        assert_eq!(preferred.kind, ObservatoryKind::Basic);
        assert!(status(&preferred, "basic").alive);
        if offline {
            sleep(Duration::from_millis(50)).await;
        } else {
            timeout(LIMIT, async {
                while runtime
                    .observatory_snapshot_for(ObservatoryKind::Burst)
                    .unwrap()
                    .statuses
                    .is_empty()
                {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }
        let burst_snapshot = runtime
            .observatory_snapshot_for(ObservatoryKind::Burst)
            .unwrap();
        if offline {
            assert!(burst_snapshot.statuses.is_empty());
        } else {
            let result = status(&burst_snapshot, "burst");
            assert!(!result.alive);
            assert_eq!(result.burst.unwrap().fail, 1);
        }
        runtime.shutdown().await.unwrap();
    }
}

#[test]
fn malformed_observatory_configs_fail_at_construction() {
    for (app, settings, diagnostic) in [
        (
            "observatory",
            json!({"probeUrl":"file:///health"}),
            "probe URL",
        ),
        (
            "observatory",
            json!({"probeUrl":"http://host:abc/health"}),
            "probe URL",
        ),
        (
            "observatory",
            json!({"probeUrl":"http://[host]/health"}),
            "probe URL",
        ),
        (
            "observatory",
            json!({"probeUrl":"http://user@host/health"}),
            "credentials",
        ),
        (
            "observatory",
            json!({"probeInterval":"-1s"}),
            "probeInterval",
        ),
        (
            "burstObservatory",
            json!({"pingConfig":{"sampling":1025}}),
            "sampling",
        ),
        (
            "burstObservatory",
            json!({"pingConfig":{"interval":"-1s"}}),
            "interval",
        ),
        (
            "burstObservatory",
            json!({"pingConfig":{"timeout":"-1s"}}),
            "timeout",
        ),
        (
            "burstObservatory",
            json!({"pingConfig":{"httpMethod":"NOT HTTP"}}),
            "HTTP method",
        ),
        (
            "burstObservatory",
            json!({"pingConfig":{"connectivity":"/relative"}}),
            "probe URL",
        ),
    ] {
        let mut config = json!({"outbounds":[{"tag":"node","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]});
        config[app] = settings;
        let error = Runtime::from_config_value(&ConfigValue::Json(config))
            .err()
            .unwrap();
        assert!(
            error.to_string().contains(diagnostic),
            "{diagnostic}: {error}"
        );
    }
}
