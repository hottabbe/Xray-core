//! Real CLI processes against a pre-bound, ephemeral loopback tonic listener.
//! Set XRUSTCORE_GO_XRAY and pass `-- --ignored` for both interop directions.

use std::{
    ffi::OsStr,
    process::{Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket},
    process::Command,
    task::JoinHandle,
    time::timeout,
};
use xrustcore_api::{ApiServer, ServerError, testing::MemoryBackend};
use xrustcore_apps::stats::{Direction, user_traffic};
use xrustcore_core::CancellationToken;
use xrustcore_proxy::trojan::{TrojanClientConfig, TrojanUser, connect_trojan};

const RUST: &str = env!("CARGO_BIN_EXE_xrustcore");
const INBOUND: &str =
    r#"{"inbounds":[{"tag":"in","protocol":"trojan","port":1234,"settings":{"users":[]}}]}"#;
const USERS: &str = r#"{"inbounds":[{"tag":"in","protocol":"trojan","port":1234,
    "settings":{"users":[{"email":"a@x","password":"example","level":4}]}}]}"#;
const OUTBOUND: &str = r#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#;
const ROUTING: &str = r#"{"routing":{"rules":[{"inboundTag":["in"],"outboundTag":"direct","ruleTag":"one"}],
    "balancers":[{"tag":"pool","selector":["direct"]}]}}"#;

async fn run_on(address: &str, binary: impl AsRef<OsStr>, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(binary)
        .args(["api", args[0], "-s", address])
        .args(&args[1..])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .await
        .unwrap();
    timeout(Duration::from_secs(8), child.wait_with_output())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_and_rust_cli_mutate_live_runtime_and_read_its_online_stats() {
    let go = std::env::var_os("XRUSTCORE_GO_XRAY").unwrap();
    timeout(Duration::from_secs(30), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap().to_string();
        let target_worker = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = origin.accept().await.unwrap();
                let mut payload = [0; 4];
                stream.read_exact(&mut payload).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                let _ = stream.read(&mut payload).await;
            }
        });
        for (server_binary, api_binary) in [
            (OsStr::new(RUST), go.as_os_str()),
            (go.as_os_str(), OsStr::new(RUST)),
        ] {
            let api_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = api_socket.local_addr().unwrap().to_string();
            let proxy = proxy_socket.local_addr().unwrap();
            let config = json!({
                "log":{"loglevel":"none"},"stats":{},
                "policy":{"levels":{"4":{"statsUserOnline":true,"statsUserUplink":true,"statsUserDownlink":true}}},
                "api":{"tag":"api","listen":api,"services":["HandlerService","StatsService","RoutingService"]},
                "outbounds":[{"tag":"blocked","protocol":"blackhole"}],
                "routing":{"balancers":[{"tag":"pool","selector":["blocked"]}],
                    "rules":[{"inboundTag":["in"],"balancerTag":"pool"}]}
            });
            drop((api_socket, proxy_socket));
            let mut server = Command::new(server_binary)
                .args(["run", "-c", "stdin:"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .kill_on_drop(true)
                .spawn().unwrap();
            server.stdin.take().unwrap().write_all(config.to_string().as_bytes()).await.unwrap();
            // Go's CLI uses a blocking gRPC dial, on either runtime.
            let ready = run_on(&api, &go, &["statsquery", "-t=5"], "").await;
            assert!(ready.status.success(), "{ready:?}");
            let inbound = json!({"inbounds":[{"tag":"in","protocol":"trojan","listen":"127.0.0.1",
                "port":proxy.port(), "settings":{"users":[{"email":"base","password":"base-password"}]}}]}).to_string();
            for (args, input) in [
                (&["adi", "stdin:"][..], inbound.as_str()),
                (&["adu", "stdin:"][..], USERS),
                (&["ado", "stdin:"], r#"{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]}"#),
                (&["bo", "-b=pool", "direct"], ""),
            ] {
                let result = run_on(&api, api_binary, args, input).await;
                assert!(result.status.success(), "{args:?} {result:?}");
            }
            let source = TcpSocket::new_v4().unwrap();
            source.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            let credentials = TrojanClientConfig::new(TrojanUser::new("example"));
            let mut stream = connect_trojan(source.connect(proxy).await.unwrap(), &credentials, target.parse().unwrap()).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            let stats = run_on(&api, api_binary, &["statsonline", "-email=a@x"], "").await;
            assert!(stats.status.success(), "{stats:?}");
            assert_eq!(serde_json::from_slice::<Value>(&stats.stdout).unwrap()["stat"]["value"], 1);
            let ips = run_on(&api, api_binary, &["statsonlineiplist", "-email=a@x"], "").await;
            assert!(ips.status.success(), "{ips:?}");
            assert!(serde_json::from_slice::<Value>(&ips.stdout).unwrap()["ips"]["127.0.0.2"].as_i64().unwrap() > 0);
            let users = run_on(&api, api_binary, &["statsonlineiplist", "-all", "-include-traffic"], "").await;
            assert!(users.status.success(), "{users:?}");
            assert_eq!(serde_json::from_slice::<Value>(&users.stdout).unwrap()["users"][0]["traffic"]["uplink"], 4);
            for args in [&["rmu", "-tag=in", "a@x"][..], &["rmi", "in"], &["rmo", "direct"], &["bo", "-b=pool", "-r"]] {
                let result = run_on(&api, api_binary, args, "").await;
                assert!(result.status.success(), "{args:?} {result:?}");
            }
            assert_eq!(stream.read(&mut payload).await.unwrap(), 0);
            assert!(tokio::net::TcpStream::connect(proxy).await.is_err());
            TcpListener::bind(proxy).await.unwrap();
            server.kill().await.unwrap();
        }
        target_worker.await.unwrap();
    }).await.unwrap();
}

struct Fixture {
    address: String,
    task: JoinHandle<Result<(), ServerError>>,
    stop: CancellationToken,
    restarts: Arc<AtomicUsize>,
}

impl Fixture {
    async fn start() -> Self {
        let state = Arc::new(MemoryBackend::default());
        state.counters.add("counter", 123);
        state
            .counters
            .add(&user_traffic("a@x", Direction::Uplink), 7);
        state
            .online
            .lock()
            .await
            .insert("a@x".into(), [("192.0.2.1".into(), 42)].into());
        let restarts = Arc::new(AtomicUsize::new(0));
        let count = restarts.clone();
        let server = ApiServer {
            logger: Some(Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            })),
            ..state.server()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let stop = CancellationToken::new();
        let task =
            tokio::spawn(server.serve_with_shutdown(listener, stop.clone().cancelled_owned()));
        Self {
            address,
            task,
            stop,
            restarts,
        }
    }

    async fn run(&self, binary: impl AsRef<OsStr>, args: &[&str], input: &str) -> Output {
        run_on(&self.address, binary, args, input).await
    }

    async fn ok(&self, args: &[&str], input: &str) -> String {
        let out = self.run(RUST, args, input).await;
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "{args:?} {out:?}"
        );
        String::from_utf8(out.stdout).unwrap()
    }

    async fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.ok(args, "").await).unwrap()
    }

    async fn shutdown(self) {
        self.stop.cancel();
        timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn stats_system_online_and_logger_use_the_reference_json_layout() {
    let f = Fixture::start().await;
    let server = format!("--server={}", f.address);
    let response = f
        .ok(
            &[
                "stats",
                &server,
                "--timeout=2",
                "-name",
                "counter",
                "--reset",
            ],
            "",
        )
        .await;
    assert_eq!(
        response,
        "{\n    \"stat\": {\n        \"name\": \"counter\",\n        \"value\": 123\n    }\n}\n\n"
    );
    // As in Go, omit default numeric values and empty repeated fields.
    assert_eq!(
        f.json(&["statsquery", "-t", "2", "-pattern=count"]).await,
        json!({"stat":[{"name":"counter"}]})
    );
    assert_eq!(f.ok(&["statsquery", "-pattern=none"], "").await, "{}\n\n");
    assert!(
        f.json(&["statssys"]).await["NumGoroutine"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(
        f.json(&["statsonline", "-email=a@x"]).await,
        json!({"stat":{"name":"user>>>a@x>>>online","value":1}})
    );
    assert_eq!(
        f.json(&["statsgetallonlineusers"]).await,
        json!({"users":["user>>>a@x>>>online"]})
    );
    assert_eq!(
        f.json(&["statsonlineiplist", "-email", "a@x"]).await,
        json!({"name":"user>>>a@x>>>online","ips":{"192.0.2.1":42}})
    );
    assert_eq!(
        f.json(&["statsonlineiplist", "-all", "-include-traffic", "-reset"])
            .await,
        json!({
            "users":[{"email":"a@x","ips":[{"ip":"192.0.2.1","lastSeen":42}],"traffic":{"uplink":7}}]
        })
    );
    assert_eq!(f.ok(&["restartlogger"], "").await, "{}\n\n");
    assert_eq!(f.restarts.load(Ordering::SeqCst), 1);
    f.shutdown().await;
}

#[tokio::test]
async fn handler_changes_users_lists_and_removal_by_file_or_tag() {
    let f = Fixture::start().await;
    assert_eq!(
        f.ok(&["adi"], INBOUND).await,
        "reading from stdin:\nadding: in\n{}\n\n"
    );
    assert_eq!(
        f.json(&["lsi", "-isOnlyTags=true"]).await,
        json!({"inbounds":[{"tag":"in"}]})
    );
    assert_eq!(
        f.json(&["lsi"]).await["inbounds"][0]["proxySettings"]["_TypedMessage_"],
        "xray.proxy.trojan.ServerConfig"
    );
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), USERS).unwrap();
    let path = file.path().to_str().unwrap();
    assert_eq!(
        f.ok(&["adu", path], "").await,
        "processing inbound: in\nadd user: a@x\nresult: ok\nAdded 1 user(s) in total.\n"
    );
    assert_eq!(
        f.json(&["inboundusercount", "-tag=in"]).await,
        json!({"count":1})
    );
    assert_eq!(
        f.json(&["inbounduser", "-tag=in", "-email=a@x"]).await,
        json!({
            "users":[{"email":"a@x","level":4,"account":{"_TypedMessage_":"xray.proxy.trojan.Account","password":"example"}}]
        })
    );
    let result = f.ok(&["rmu", "-tag=in", "a@x", "missing"], "").await;
    assert_eq!(
        result,
        "remove user: a@x\nremove user: missing\nrpc error: code = NotFound desc = user not found\nRemoved 1 user(s) in total.\n"
    );
    assert_eq!(
        f.ok(&["rmi", path], "").await,
        "removing inbounds: [in]\nremoving: in\n{}\n\n"
    );
    assert_eq!(
        f.ok(&["ado", "stdin:"], OUTBOUND).await,
        "adding: direct\n{}\n\n"
    );
    assert_eq!(
        f.json(&["lso"]).await,
        json!({"outbounds":[{
            "tag":"direct","proxySettings":{"_TypedMessage_":"xray.proxy.freedom.Config"},
            "senderSettings":{"_TypedMessage_":"xray.app.proxyman.SenderConfig"}
        }]})
    );
    assert_eq!(
        f.ok(&["rmo", "direct"], "").await,
        "removing: direct\n{}\n\n"
    );
    assert_eq!(f.ok(&["lso"], "").await, "{}\n\n");
    f.shutdown().await;
}

#[tokio::test]
async fn rules_and_balancer_overrides_support_json_and_table_output() {
    let f = Fixture::start().await;
    assert_eq!(f.ok(&["adrules", "stdin:"], ROUTING).await, "{}\n\n");
    assert_eq!(f.ok(&["bo", "-b", "pool", "direct"], "").await, "");
    let table = f.ok(&["bi", "pool"], "").await;
    assert_eq!(
        table,
        "  - Selecting Override:\n    1   direct        \n  - Selects:\n    1   direct        \n"
    );
    assert_eq!(
        f.json(&["bi", "--json", "pool"]).await,
        json!({"balancer":{
            "override":{"target":"direct"},"principleTarget":{"tag":["direct"]}
        }})
    );
    f.ok(&["bo", "--balancer=pool", "--remove"], "").await;
    assert_eq!(
        f.json(&["bi", "-json", "pool"]).await["balancer"]["override"],
        json!({})
    );
    let output = f
        .ok(
            &[
                "sib",
                "-inbound=in",
                "-outbound=blocked",
                "-reset",
                "192.0.2.7",
            ],
            "",
        )
        .await;
    assert_eq!(output, "{}\n\n{}\n\n");
    assert_eq!(
        f.json(&["lsrules"]).await,
        json!({"rules":[
            {"ruleTag":"one","tag":"direct"}, {"ruleTag":"sourceIpBlock","tag":"blocked"}
        ]})
    );
    assert_eq!(
        f.ok(&["rmrules", "one", "sourceIpBlock"], "").await,
        "{}\n\n{}\n\n"
    );
    assert_eq!(f.ok(&["lsrules"], "").await, "{}\n\n");
    f.shutdown().await;
}

#[tokio::test]
async fn failures_distinguish_usage_preflight_dial_and_grpc_status() {
    let f = Fixture::start().await;
    for (args, code, error) in [
        (
            &["stats", "-name=missing"][..],
            1,
            "failed to get stats: rpc error: code = NotFound desc = missing not found.",
        ),
        (&["stats", "-t=0"], 1, "failed to dial 127.0.0.1:"),
        (&["stats", "-t=bad"], 2, "invalid value \"bad\" for flag -t"),
        (
            &["statsquery", "-name=x"],
            2,
            "flag provided but not defined: -name",
        ),
        (
            &["statsonlineiplist", "-all", "-email=x"],
            1,
            "-all and -email are mutually exclusive",
        ),
        (
            &["statsonlineiplist"],
            1,
            "either -all or -email must be specified",
        ),
        (&["rmu"], 1, "inbound tag not specified"),
        (&["bo", "-b=pool"], 1, "outbound tag not specified"),
        (
            &["sib", "192.0.2.7"],
            1,
            "failed to build conf: infra/conf: invalid field rule > infra/conf: neither outboundTag nor balancerTag is specified in routing rule",
        ),
        (
            &["adrules", "stdin:"],
            1,
            "failed to add routing rule: config did not have \"routing\" field",
        ),
    ] {
        let output = f.run(RUST, args, "{}").await;
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).starts_with(error),
            "{output:?}"
        );
    }
    f.shutdown().await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_and_rust_cli_match_on_the_same_rust_server() {
    let go = std::env::var_os("XRUSTCORE_GO_XRAY").unwrap();
    let f = Fixture::start().await;
    // Each mutation is made by one implementation and observed by both.
    for (args, input) in [
        (&["adi", "stdin:"][..], INBOUND),
        (&["ado", "stdin:"], OUTBOUND),
        (&["adu", "stdin:"], USERS),
        (&["adrules", "stdin:"], ROUTING),
        (&["bo", "-b=pool", "direct"], ""),
    ] {
        let output = f.run(&go, args, input).await;
        assert!(output.status.success(), "{output:?}");
    }
    for args in [
        &["stats", "-name=counter"][..],
        &["stats", "-name=missing"],
        &["statsquery"],
        &["lsi"],
        &["lsi", "-isOnlyTags=true"],
        &["lso"],
        &["inbounduser", "-tag=in"],
        &["inboundusercount", "-tag=in"],
        &["lsrules"],
        &["bi", "pool"],
        &["bi", "-json", "pool"],
        &["statsonline", "-email=a@x"],
        &["statsgetallonlineusers"],
        &["statsonlineiplist", "-all", "-include-traffic"],
        &["statsonlineiplist", "-email=a@x"],
        &["restartlogger"],
    ] {
        let reference = f.run(&go, args, "").await;
        let rust = f.run(RUST, args, "").await;
        assert_eq!(rust.status.code(), reference.status.code(), "{args:?}");
        assert_eq!(rust.stdout, reference.stdout, "{args:?}");
        assert_eq!(rust.stderr, reference.stderr, "{args:?}");
    }
    for (command, input) in [
        ("adi", "{"),
        ("adi", r#"{"inbounds":[{"tag":2}]}"#),
        ("adi", r#"{"inbounds":[{"tag":"x","protocol":"bogus"}]}"#),
        ("ado", r#"{"outbounds":[{"tag":"x","protocol":"bogus"}]}"#),
        ("adrules", r#"{"routing":{"rules":[{}]}}"#),
    ] {
        let args = &[command, "stdin:"];
        let reference = f.run(&go, args, input).await;
        let rust = f.run(RUST, args, input).await;
        assert_eq!(rust.status.code(), Some(1), "{rust:?}");
        assert_eq!(rust, reference, "{command} {input}");
    }
    // The Rust schema doesn't include Go struct names for array type errors.
    for binary in [go.as_os_str(), OsStr::new(RUST)] {
        let out = f.run(binary, &["adi", "stdin:"], r#"{"inbounds":4}"#).await;
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(out.stderr.starts_with(
            b"failed to decode stdin:: infra/conf/serial: failed to read config file"
        ));
    }
    f.shutdown().await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn rust_cli_mutates_the_go_server_and_go_cli_observes_the_changes() {
    let go = std::env::var_os("XRUSTCORE_GO_XRAY").unwrap();
    // The Go command accepts an address, not an already bound listener.
    let local = async || {
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let address = local().await.to_string();
    let config = json!({
        "log":{"loglevel":"none"}, "stats":{},
        "api":{"tag":"api", "listen":address, "services":[
            "HandlerService","StatsService","RoutingService","LoggerService"
        ]},
        "outbounds":[{"tag":"default","protocol":"freedom"}],
        "routing":{"rules":[{"inboundTag":["initial"],"outboundTag":"default"}]}
    });
    let mut server = Command::new(&go)
        .args(["run", "-c", "stdin:"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    server
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .await
        .unwrap();
    // Go's blocking dial is the readiness barrier; no fixed startup delay.
    let ready = run_on(&address, &go, &["statsquery", "-t=5"], "").await;
    assert!(ready.status.success(), "{ready:?}");
    let mut inbound: Value = serde_json::from_str(INBOUND).unwrap();
    inbound["inbounds"][0]["listen"] = json!("127.0.0.1");
    inbound["inbounds"][0]["port"] = json!(local().await.port());
    let inbound = inbound.to_string();
    for (args, input) in [
        (&["adi", "stdin:"][..], inbound.as_str()),
        (&["ado", "stdin:"], OUTBOUND),
        (&["adu", "stdin:"], USERS),
        (&["adrules", "stdin:"], ROUTING),
        (&["bo", "-b=pool", "direct"], ""),
        (
            &[
                "sib",
                "-inbound=in",
                "-outbound=direct",
                "-reset",
                "192.0.2.7",
            ],
            "",
        ),
        (&["restartlogger"], ""),
    ] {
        let out = run_on(&address, RUST, args, input).await;
        assert!(out.status.success(), "{args:?} {out:?}");
    }
    for args in [
        &["stats", "-name=missing"][..],
        &["statsquery"],
        &["statsonline", "-email=a@x"],
        &["statsonlineiplist", "-all"],
        &["statsgetallonlineusers"],
        &["lsi"],
        &["inbounduser", "-tag=in"],
        &["inboundusercount", "-tag=in"],
        &["bi", "pool"],
        &["bi", "-json", "pool"],
        &["lsrules"],
    ] {
        let reference = run_on(&address, &go, args, "").await;
        let rust = run_on(&address, RUST, args, "").await;
        assert_eq!(rust, reference, "{args:?}");
        if args[0] == "inboundusercount" {
            assert_eq!(
                serde_json::from_slice::<Value>(&rust.stdout).unwrap(),
                json!({"count":1})
            );
        }
    }
    for args in [
        &["rmu", "-tag=in", "a@x"][..],
        &["rmi", "in"],
        &["rmrules", "one", "sourceIpBlock"],
        &["rmo", "direct"],
    ] {
        let out = run_on(&address, RUST, args, "").await;
        assert!(out.status.success(), "{args:?} {out:?}");
    }
    for cmd in ["lsi", "lsrules"] {
        let out = run_on(&address, &go, &[cmd], "").await;
        assert_eq!(out.stdout, b"{}\n\n", "{cmd} {out:?}");
    }
    server.kill().await.unwrap();
}
