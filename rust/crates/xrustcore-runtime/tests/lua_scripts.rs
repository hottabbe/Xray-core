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
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_dns::wire::{Message, Record, RecordClass, RecordData};
use xrustcore_net::{ProcessFinder, set_process_finder};
use xrustcore_runtime::Runtime;

const LIMIT: Duration = Duration::from_secs(10);

fn runtime(value: Value) -> Runtime {
    Runtime::from_config_value(&ConfigValue::Json(value)).unwrap()
}

async fn echo_server() -> (u16, JoinHandle<()>) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = server.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut data = [0; 4];
                if stream.read_exact(&mut data).await.is_ok() {
                    let _ = stream.write_all(&data).await;
                }
            });
        }
    });
    (port, task)
}

async fn request(proxy: SocketAddr, host: &str, port: u16) -> bool {
    let endpoint = format!("{host}:{port}");
    let Ok(mut client) = TcpStream::connect(proxy).await else {
        return false;
    };
    if client
        .write_all(format!("CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n").as_bytes())
        .await
        .is_err()
    {
        return false;
    }
    let mut reader = BufReader::new(client);
    let mut status = String::new();
    if reader.read_line(&mut status).await.is_err() || !status.starts_with("HTTP/1.1 200 ") {
        return false;
    }
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.is_err() || line.is_empty() {
            return false;
        }
        if line == "\r\n" {
            break;
        }
    }
    if reader.get_mut().write_all(b"echo").await.is_err() {
        return false;
    }
    let mut echoed = [0; 4];
    if reader.read_exact(&mut echoed).await.is_err() {
        return false;
    }
    echoed == *b"echo"
}

async fn mock_dns() -> (u16, Arc<Mutex<Vec<String>>>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let queries = Arc::new(Mutex::new(Vec::new()));
    let seen = queries.clone();
    let task = tokio::spawn(async move {
        let mut buffer = [0; 512];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let Ok(mut message) = Message::parse(&buffer[..size]) else {
                continue;
            };
            let question = &message.questions[0];
            seen.lock().unwrap().push(question.name.as_str().to_owned());
            message.header.flags |= 0x8000;
            message.header.flags &= !0x000f;
            if !question.name.as_str().starts_with("blocked.") {
                message.answers.push(Record {
                    name: question.name.clone(),
                    class: RecordClass::IN,
                    ttl: 60,
                    data: RecordData::A(Ipv4Addr::LOCALHOST),
                });
            } else {
                message.header.flags |= 3;
            }
            if let Ok(reply) = message.to_bytes() {
                let _ = socket.send_to(&reply, peer).await;
            }
        }
    });
    (port, queries, task)
}

#[tokio::test]
async fn dns_script_resolves_through_server_and_hosts_before_script() {
    timeout(LIMIT, async {
        let (dns_port, queries, dns_task) = mock_dns().await;
        let (origin, echo) = echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("query.lua");
        std::fs::write(
            &path,
            r#"
local dns = require("xray.dns")
local server = dns.Servers[1]
assert(dns.Query == nil)
assert(server.ID == "primary")
local calls = 0
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    calls = calls + 1
    assert(domain == "scripted.test" or domain == "blocked.test")
    assert(ipv4 and not ipv6 and not fake)
    local ips, ttl, err = server:Query(domain, ipv4, ipv6, fake)
    if err then return nil, 0, err end
    assert(ttl == 60 and #ips == 1)
    return ips, 42, nil
end
"#,
        )
        .unwrap();
        let value = json!({
            "inbounds":[{"tag":"proxy","listen":"127.0.0.1","port":0,"protocol":"http"}],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}}],
            "dns":{
                "hosts":{"from-hosts.test":"127.0.0.1","example.test":"127.0.0.1"},
                "servers":[{"id":"primary","address":"127.0.0.1","port":dns_port,"queryStrategy":"UseIPv4"}],
                "script":path.to_string_lossy(),
            }
        });
        let config = runtime(value);
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        assert!(request(proxy, "scripted.test", origin).await);
        assert_eq!(&*queries.lock().unwrap(), &["scripted.test.".to_owned()]);
        assert!(request(proxy, "from-hosts.test", origin).await);
        assert_eq!(queries.lock().unwrap().len(), 1);
        assert!(!request(proxy, "blocked.test", origin).await);
        assert_eq!(queries.lock().unwrap().len(), 2);
        config.shutdown().await.unwrap();
        drop(dir);
        dns_task.abort();
        echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dns_script_preparation_startup_and_config_validation() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let base = |script: &str| {
            json!({
                "inbounds":[],
                "outbounds":[{"tag":"direct","protocol":"freedom"}],
                "dns":{"script":script},
            })
        };

        let invalid = dir.path().join("invalid.lua");
        std::fs::write(&invalid, "function HandleDNSQuery(").unwrap();
        let error = match Runtime::from_config_value(&ConfigValue::Json(base(
            invalid.to_string_lossy().as_ref(),
        ))) {
            Ok(_) => panic!("invalid DNS script compiled"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("failed to prepare DNS script"),
            "{error}"
        );

        let missing = dir.path().join("missing-hook.lua");
        std::fs::write(&missing, "value = 1").unwrap();
        let config = runtime(base(missing.to_string_lossy().as_ref()));
        let error = config.start().await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("failed to initialize DNS script"),
            "{error}"
        );

        let top = dir.path().join("top.lua");
        std::fs::write(&top, "error('setup failed')").unwrap();
        let config = runtime(base(top.to_string_lossy().as_ref()));
        let error = config.start().await.unwrap_err();
        assert!(error.to_string().contains("setup failed"), "{error}");

        let value = json!({
            "inbounds":[],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "dns":{
                "script":top.to_string_lossy(),
                "disableFallback":true,
            }
        });
        let error = match build_config(&ConfigValue::Json(value)) {
            Ok(_) => panic!("DNS script conflict accepted"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("DNS script cannot be used with disableFallback"),
            "{error}"
        );
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_script_selects_outbound_and_exposes_modules() {
    timeout(LIMIT, async {
        let (origin, echo) = echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("route.lua");
        std::fs::write(
            &path,
            r##"
local router = require("xray.router")
local dns = require("xray.dns")
local geodata = require("xray.geodata")
local log = require("xray.log")
assert(router.NetworkUnknown == 0 and router.NetworkTCP == 2)
assert(router.NetworkUDP == 3 and router.NetworkUNIX == 4)
assert(type(router.LocalOS) == "string")
assert(router.BuildIPMatcher == nil)
assert(dns.Servers ~= nil and type(dns.Query) == "function")
assert(type(log.Info) == "function")
local matcher = geodata.BuildIPMatcher("127.0.0.0/8")
local queries = 0

function HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort,
    targetDomain, network, protocol, user, vlessRoute, skipDNSResolve, ...)
    queries = queries + 1
    assert(select("#", ...) == 0)
    assert(inboundTag == "proxy" and network == router.NetworkTCP)
    assert(sourcePort > 0 and localPort > 0 and skipDNSResolve == false)
    assert(ctx.GetNetwork == nil and ctx.Context == nil)
    local attributes = ctx:GetAttributes()
    assert(attributes.key == nil and attributes.missing == nil)
    assert(not pcall(function() attributes.key = "changed" end))
    assert(not pcall(function() return -ctx end))
    assert(not pcall(function() return ctx ^ {} end))
    local source = ctx:GetSourceIPs()
    assert(source ~= nil and #source >= 1 and matcher:Match(source[1]))
    local local_ips = ctx:GetLocalIPs()
    if local_ips ~= nil then assert(#local_ips >= 0) end
    if inboundTag == "proxy" and targetDomain == "allowed.test" then
        assert(targetPort > 0)
        local ips, ttl, err = dns.Query("example.test", true, false, false)
        assert(not err and ttl == 10 and #ips == 1)
        assert(ips[1]:String() == "127.0.0.1" and matcher:AnyMatch(ips))
        return "direct", "allow-rule"
    end
    if inboundTag == "proxy" and targetDomain == "reject.test" then
        return "reject", "reject-rule"
    end
    if inboundTag == "proxy" and targetDomain == "picker.test" then
        local tag, err = router.PickOutbound("pool")
        assert(err == nil and tag ~= nil)
        return tag, "balanced"
    end
    if inboundTag == "proxy" and targetDomain == "fallback.test" then
        return nil
    end
    if inboundTag == "proxy" and targetDomain == "error.test" then
        return nil, nil, "script failure"
    end
    return "direct", "default"
end
"##,
        )
        .unwrap();
        let value = json!({
            "inbounds":[{"tag":"proxy","listen":"127.0.0.1","port":0,"protocol":"http"}],
            "outbounds":[
                {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}},
                {"tag":"reject","protocol":"blackhole"},
            ],
            "dns":{"hosts":{
                "allowed.test":"127.0.0.1",
                "reject.test":"127.0.0.1",
                "picker.test":"127.0.0.1",
                "fallback.test":"127.0.0.1",
                "error.test":"127.0.0.1",
                "example.test":"127.0.0.1",
            }},
            "routing":{
                "script":path.to_string_lossy(),
                "balancers":[{"tag":"pool","selector":["direct"]}],
            }
        });
        let config = runtime(value);
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        assert!(request(proxy, "allowed.test", origin).await);
        assert!(!request(proxy, "reject.test", origin).await);
        assert!(request(proxy, "picker.test", origin).await);
        assert!(request(proxy, "fallback.test", origin).await);
        assert!(request(proxy, "error.test", origin).await);
        config.shutdown().await.unwrap();
        drop(dir);
        echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_script_sees_target_strategy_result_on_loopback_redispatch() {
    timeout(LIMIT, async {
        let (origin, echo) = echo_server().await;
        let (dns_port, queries, dns_task) = mock_dns().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("loopback.lua");
        std::fs::write(
            &path,
            r#"
local router = require("xray.router")
function HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort,
    targetDomain, network, protocol, user, vlessRoute, skipDNSResolve)
    assert(network == router.NetworkTCP and not skipDNSResolve)
    assert(ctx:GetAttributes().missing == nil)
    if inboundTag == "proxy" then
        assert(targetDomain == "before.test")
        return "loop"
    end
    assert(inboundTag == "redispatched" and targetDomain == "")
    local ips = ctx:GetTargetIPs()
    assert(#ips == 1 and ips[1]:String() == "127.0.0.1")
    return "direct"
end
"#,
        )
        .unwrap();
        let config = runtime(json!({
            "inbounds":[{"tag":"proxy","listen":"127.0.0.1","port":0,"protocol":"http"}],
            "outbounds":[
                {"tag":"drop","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom"},
                {"tag":"loop","protocol":"loopback","targetStrategy":"ForceIPv4",
                 "settings":{"inboundTag":"redispatched"}}
            ],
            "dns":{"servers":[format!("udp+local://127.0.0.1:{dns_port}")]},
            "routing":{"script":path}
        }));
        config.start().await.unwrap();
        assert!(request(config.local_addrs()[0].addr, "before.test", origin).await);
        assert_eq!(&*queries.lock().unwrap(), &["before.test."]);
        config.shutdown().await.unwrap();
        dns_task.abort();
        echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_script_preparation_startup_and_validation() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let base = |script: &str| {
            json!({
                "inbounds":[],
                "outbounds":[{"tag":"direct","protocol":"freedom"}],
                "routing":{"script":script},
            })
        };
        let invalid = dir.path().join("invalid-route.lua");
        std::fs::write(&invalid, "function HandleRoute(").unwrap();
        let error = match Runtime::from_config_value(&ConfigValue::Json(base(
            invalid.to_string_lossy().as_ref(),
        ))) {
            Ok(_) => panic!("invalid routing script compiled"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("failed to prepare routing script"),
            "{error}"
        );
        let missing = dir.path().join("missing-route.lua");
        std::fs::write(&missing, "value = 1").unwrap();
        let config = runtime(base(missing.to_string_lossy().as_ref()));
        let error = config.start().await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("failed to initialize routing script"),
            "{error}"
        );
        let conflict = json!({
            "inbounds":[],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{
                "script":missing.to_string_lossy(),
                "rules":[{"inboundTag":["x"],"outboundTag":"direct"}]
            }
        });
        let error = match build_config(&ConfigValue::Json(conflict)) {
            Ok(_) => panic!("routing script conflict accepted"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("routing script cannot be used with domainStrategy or rules"),
            "{error}"
        );
        drop(dir);
    })
    .await
    .unwrap();
}

type ProcessCall = (String, String, u16, String, u16);

struct RecordingFinder {
    calls: Arc<Mutex<Vec<ProcessCall>>>,
}

impl ProcessFinder for RecordingFinder {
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
        99
    }
}

#[tokio::test]
async fn routing_script_find_process_uses_context_endpoints() {
    timeout(LIMIT, async {
        let (origin, echo) = echo_server().await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        set_process_finder(
            Some(Arc::new(RecordingFinder {
                calls: calls.clone(),
            })),
            30,
        );
        struct ResetFinder;
        impl Drop for ResetFinder {
            fn drop(&mut self) {
                set_process_finder(None, 0);
            }
        }
        let _reset = ResetFinder;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("process.lua");
        std::fs::write(
            &path,
            r#"
local router = require("xray.router")
function HandleRoute(ctx, inboundTag)
    if inboundTag == "proxy" then
        local pid, name, path, err = router.FindProcess(ctx)
        assert(err == nil, tostring(err))
        assert(pid == 99 and name == "99" and path == "")
        return "direct", "process"
    end
    return nil
end
"#,
        )
        .unwrap();
        let value = json!({
            "inbounds":[{"tag":"proxy","listen":"127.0.0.1","port":0,"protocol":"http"}],
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{"script":path.to_string_lossy()},
        });
        let config = runtime(value);
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        assert!(request(proxy, "127.0.0.1", origin).await);
        let recorded = calls.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        let (network, source_ip, source_port, target_ip, target_port) = &recorded[0];
        assert_eq!(network, "tcp");
        assert!(source_ip.starts_with("127.0.0.1"));
        assert!(*source_port > 0);
        assert_eq!(target_ip, "127.0.0.1");
        assert_eq!(*target_port as u32, u32::from(origin));
        config.shutdown().await.unwrap();
        drop(dir);
        echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_script_timeout_falls_back_to_default_outbound() {
    timeout(Duration::from_secs(15), async {
        let (origin, echo) = echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spin.lua");
        std::fs::write(&path, "function HandleRoute() while true do end end").unwrap();
        let value = json!({
            "inbounds":[{"tag":"proxy","listen":"127.0.0.1","port":0,"protocol":"http"}],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}}],
            "dns":{"hosts":{"spin.test":"127.0.0.1"}},
            "routing":{"script":path.to_string_lossy()},
        });
        let config = runtime(value);
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        let started = std::time::Instant::now();
        assert!(request(proxy, "spin.test", origin).await);
        assert!(started.elapsed() >= Duration::from_secs(5));
        config.shutdown().await.unwrap();
        drop(dir);
        echo.abort();
    })
    .await
    .unwrap();
}

#[test]
fn nested_hooks_share_a_worker_and_shutdown_interrupts_routed_dns() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let route = dir.path().join("route.lua");
        let query = dir.path().join("query.lua");
        std::fs::write(&route, r#"
            local dns = require("xray.dns")
            function HandleRoute(ctx, inbound, _, _, _, domain, network, _, _, _, skip)
                if skip then
                    assert(network == 3)
                    assert(not pcall(dns.Query, "recursive.test", true, false, false))
                    return "direct"
                end
                local ips, ttl, err = dns.Query(domain, true, false, false)
                assert(not err and #ips == 1 and ttl == 4294967295)
                return "direct", "nested"
            end
        "#).unwrap();
        std::fs::write(&query, r#"
            local server = require("xray.dns").Servers[1]
            function HandleDNSQuery(name, v4, v6, fake)
                local ips, ttl, err = server:Query(name, v4, v6, fake)
                return ips, 4294967295, err
            end
        "#).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (origin, echo) = echo_server().await;
        let config = runtime(json!({
            "inbounds":[{"tag":"proxy","listen":"127.0.0.1","port":0,"protocol":"http"}],
            "outbounds":[{"tag":"deny","protocol":"blackhole"},
                {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4"}}],
            "dns":{"script":query, "servers":[{"address":"127.0.0.1", "port":socket.local_addr().unwrap().port()}]},
            "routing":{"script":route}
        }));
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        let mut buf = [0; 512];
        let limit = Duration::from_secs(2);
        let client = tokio::spawn(request(proxy, "nested.test", origin));
        let (n, peer) = timeout(limit, socket.recv_from(&mut buf)).await.unwrap().unwrap();
        let mut response = Message::parse(&buf[..n]).unwrap();
        assert_eq!(response.questions[0].name.as_str(), "nested.test.");
        response.header.flags |= 0x8000;
        response.answers.push(Record {
            name: response.questions[0].name.clone(), class: RecordClass::IN, ttl: 60,
            data: RecordData::A(Ipv4Addr::LOCALHOST),
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        socket.send_to(&response.to_bytes().unwrap(), peer).await.unwrap();
        assert!(timeout(limit, client).await.unwrap().unwrap());
        let blocked = tokio::spawn(request(proxy, "delayed.test", origin));
        timeout(limit, socket.recv_from(&mut buf)).await.unwrap().unwrap();
        let start = std::time::Instant::now();
        timeout(limit, config.shutdown()).await.unwrap().unwrap();
        assert!(start.elapsed() < limit);
        blocked.abort();
        echo.abort();
    });
}

#[tokio::test]
async fn shutdown_cancels_protected_initialization_after_logger_opens() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("startup.lua");
    let log = dir.path().join("startup.log");
    std::fs::write(
        &script,
        r#"
        require("xray.log").Warning("entering hook initialization")
        while true do pcall(function() while true do end end) end
    "#,
    )
    .unwrap();
    let config = Arc::new(runtime(json!({
        "log":{"error": log, "loglevel":"warning"},
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"script":script}
    })));
    let starting = config.clone();
    let task = tokio::spawn(async move { starting.start().await });
    timeout(Duration::from_secs(2), async {
        while !std::fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("entering hook initialization")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let started = std::time::Instant::now();
    config.shutdown().await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(task.await.unwrap().is_err());
}
