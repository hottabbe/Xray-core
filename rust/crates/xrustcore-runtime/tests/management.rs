use std::{net::SocketAddr, time::Duration};

use prost::Message;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic_reflection::pb::v1::{
    ServerReflectionRequest, server_reflection_client::ServerReflectionClient,
    server_reflection_request::MessageRequest, server_reflection_response::MessageResponse,
};
use xrustcore_api::{
    ApiClient,
    handler::{
        AddInboundRequest, AddOutboundRequest, AddUserOperation, AlterInboundRequest,
        AlterOutboundRequest, GetInboundUserRequest, ListInboundsRequest, ListOutboundsRequest,
        RemoveInboundRequest, RemoveOutboundRequest, RemoveUserOperation,
    },
    logger::RestartLoggerRequest,
    observatory::GetOutboundStatusRequest,
    routing::{
        AddRuleRequest, GetBalancerInfoRequest, ListRuleRequest, OverrideBalancerTargetRequest,
        RemoveRuleRequest, RoutingContext, SubscribeRoutingStatsRequest, TestRouteRequest,
    },
    stats::{
        GetAllOnlineUsersRequest, GetStatsRequest, GetUsersStatsRequest, QueryStatsRequest,
        SysStatsRequest,
    },
    tonic::{Code, transport::Endpoint},
};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_net::Destination;
use xrustcore_proto::{
    TypedMessage,
    xray::{
        app::router::{Config, RoutingRule, routing_rule::TargetTag},
        common::protocol::User,
        proxy::{shadowsocks, shadowsocks_2022, trojan, vless, vmess},
    },
};
use xrustcore_proxy::{
    ProxyError,
    http::{HttpProxyClientConfig, connect_http_proxy},
    shadowsocks::{LegacyMethod, connect_shadowsocks},
    shadowsocks_2022::{CipherMethod, connect_shadowsocks_2022},
    socks::{Socks5ClientConfig, connect_socks5},
    trojan::{TrojanClientConfig, TrojanUser, connect_trojan},
    vless::{VlessClientConfig, connect_vless},
    vmess::{VmessClientConfig, connect_vmess},
};
use xrustcore_runtime::{Runtime, RuntimeError};
use xrustcore_util::Uuid;

const LIMIT: Duration = Duration::from_secs(8);
const COUNTER: &str = "inbound>>>tunnel>>>traffic>>>uplink";

fn runtime(config: Value) -> Result<Runtime, RuntimeError> {
    Runtime::from_config_value(&ConfigValue::Json(config))
}

fn tunnel(tag: &str, port: u16, target: SocketAddr) -> Value {
    json!({
        "tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
        "settings": {"address": target.ip().to_string(), "port": target.port(), "network":"tcp"}
    })
}

async fn client(addr: SocketAddr) -> ApiClient {
    ApiClient::connect(&addr.to_string(), LIMIT).await.unwrap()
}

#[tokio::test]
async fn go_command_error_statuses_and_missing_user_wire_shape() {
    let runtime = runtime(json!({
        "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService","StatsService"]},
        "inbounds":[{"tag":"users","listen":"127.0.0.1","port":0,"protocol":"vless","settings":{
            "decryption":"none","clients":[{"email":"alice","id":"11111111-2222-4333-8444-555555555555"}]
        }}],
        "outbounds":[{"tag":"direct","protocol":"freedom"}]
    })).unwrap();
    runtime.start().await.unwrap();
    let mut api = client(runtime.api_addrs()[0]).await;
    let lookup = |tag: &str, email: &str| GetInboundUserRequest {
        tag: tag.into(),
        email: email.into(),
    };
    let alter = |operation| AlterInboundRequest {
        tag: "users".into(),
        operation: Some(operation),
    };
    for (status, code, message) in [
        (
            api.handler
                .get_inbound_users(lookup("absent", ""))
                .await
                .unwrap_err(),
            Code::Unknown,
            "app/proxyman/command: failed to get handler: absent > app/proxyman/inbound: handler not found: absent",
        ),
        (
            api.handler
                .remove_inbound(RemoveInboundRequest {
                    tag: "absent".into(),
                })
                .await
                .unwrap_err(),
            Code::Unknown,
            "common: not enough information for making a decision",
        ),
        (
            api.handler
                .alter_inbound(alter(TypedMessage::pack(&RemoveUserOperation::default())))
                .await
                .unwrap_err(),
            Code::Unknown,
            "proxy/vless: Email must not be empty.",
        ),
        (
            api.handler
                .alter_inbound(alter(TypedMessage::pack(&RemoveUserOperation {
                    email: "absent".into(),
                })))
                .await
                .unwrap_err(),
            Code::Unknown,
            "proxy/vless: User absent not found.",
        ),
        (
            api.handler
                .alter_inbound(alter(TypedMessage::pack(&AddUserOperation {
                    user: Some(User::default()),
                })))
                .await
                .unwrap_err(),
            Code::Unknown,
            "app/proxyman/command: failed to parse user > common/protocol: Account is missing",
        ),
        (
            api.handler
                .alter_inbound(alter(TypedMessage {
                    r#type: "fake.operation".into(),
                    value: vec![],
                }))
                .await
                .unwrap_err(),
            Code::Unknown,
            "app/proxyman/command: unknown operation > proto: not found",
        ),
        (
            api.stats
                .get_stats(GetStatsRequest {
                    name: "absent".into(),
                    reset: false,
                })
                .await
                .unwrap_err(),
            Code::NotFound,
            "absent not found.",
        ),
    ] {
        assert_eq!(status.code(), code);
        assert_eq!(status.message(), message);
    }

    let all = api
        .handler
        .get_inbound_users(lookup("users", ""))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.users.len(), 1);
    assert_eq!(all.users[0].email, "alice");
    let duplicate = api
        .handler
        .alter_inbound(alter(TypedMessage::pack(&AddUserOperation {
            user: Some(all.users[0].clone()),
        })))
        .await
        .unwrap_err();
    assert_eq!(duplicate.code(), Code::Unknown);
    assert_eq!(
        duplicate.message(),
        "proxy/vless: User alice already exists."
    );
    let missing = api
        .handler
        .get_inbound_users(lookup("users", "absent"))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(missing.users, [User::default()]);
    assert_eq!(missing.encode_to_vec(), [0x0a, 0x00]);
    api.handler
        .alter_inbound(alter(TypedMessage::pack(&RemoveUserOperation {
            email: "alice".into(),
        })))
        .await
        .unwrap();
    let empty = api
        .handler
        .get_inbound_users(lookup("users", ""))
        .await
        .unwrap()
        .into_inner();
    assert!(empty.encode_to_vec().is_empty());
    runtime.shutdown().await.unwrap();
}

async fn traffic(addr: SocketAddr, origin: &TcpListener) {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let (mut remote, _) = origin.accept().await.unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    remote.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"ping");
    remote.write_all(b"pong").await.unwrap();
    client.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"pong");
}

#[tokio::test]
async fn live_services_read_runtime_state_and_rotate_the_access_log() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_url = format!("http://{}/health", probe.local_addr().unwrap());
        let probe = tokio::spawn(async move {
            let (mut stream, _) = probe.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /health HTTP/1.1\r\n"));
            stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
        });
        let directory = tempfile::tempdir().unwrap();
        let access_log = directory.path().join("access.log");
        let rotated = directory.path().join("access.log.1");
        let runtime = runtime(json!({
            "api": {
                "tag": "api", "listen": "127.0.0.1:0",
                "services": ["HandlerService", "StatsService", "LoggerService", "ObservatoryService"]
            },
            "stats": {},
            "policy": {"system": {"statsInboundUplink": true, "statsOutboundDownlink": true}},
            "log": {"access": access_log, "error": "none"},
            "inbounds": [
                tunnel("tunnel", 0, origin.local_addr().unwrap()),
                {"tag":"users","listen":"127.0.0.1","port":0,"protocol":"vless",
                 "settings":{"decryption":"none","clients":[
                    {"id":"11111111-2222-4333-8444-555555555555","email":"alice"},
                    {"id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","email":"bob"}
                ]}}
            ],
            "outbounds": [{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "observatory": {"subjectSelector":["direct"],"probeUrl":probe_url,"probeInterval":"1h"}
        })).unwrap();
        assert!(runtime.api_addrs().is_empty());
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        traffic(proxy, &origin).await;
        let mut api = client(runtime.api_addrs()[0]).await;

        for (reset, value) in [(false, 4), (true, 4), (false, 0)] {
            let stat = api.stats.get_stats(GetStatsRequest { name: COUNTER.into(), reset })
                .await.unwrap().into_inner().stat.unwrap();
            assert_eq!(stat.value, value);
        }
        traffic(proxy, &origin).await;
        for (reset, value) in [(true, 4), (false, 0)] {
            let stats = api.stats.query_stats(QueryStatsRequest { pattern: "inbound>>>tunnel".into(), reset })
                .await.unwrap().into_inner().stat;
            assert_eq!(stats.len(), 1);
            assert_eq!((&*stats[0].name, stats[0].value), (COUNTER, value));
        }
        assert_eq!(runtime.stats().unwrap().get(COUNTER).unwrap().value(), 0);
        let system = api.stats.get_sys_stats(SysStatsRequest {}).await.unwrap().into_inner();
        assert!(system.num_goroutine > 0);
        assert_eq!(system.num_gc, 0);
        assert_eq!(system.pause_total_ns, 0);
        #[cfg(target_os = "linux")]
        {
            assert!(system.alloc > 0);
            assert!(system.sys >= system.alloc);
        }

        let tags = api.handler.list_inbounds(ListInboundsRequest { is_only_tags: true })
            .await.unwrap().into_inner().inbounds;
        assert_eq!(tags.iter().map(|inbound| inbound.tag.as_str()).collect::<Vec<_>>(), ["tunnel", "users"]);
        assert!(tags.iter().all(|inbound| inbound.proxy_settings.is_none()));
        let full = api.handler.list_inbounds(ListInboundsRequest::default())
            .await.unwrap().into_inner().inbounds;
        assert!(full.iter().all(|inbound| inbound.proxy_settings.is_some()));
        let outbounds = api.handler.list_outbounds(ListOutboundsRequest {})
            .await.unwrap().into_inner().outbounds;
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0].tag, "direct");
        let mut user = GetInboundUserRequest { tag: "users".into(), email: "alice".into() };
        let users = api.handler.get_inbound_users(user.clone()).await.unwrap().into_inner().users;
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].email, "alice");
        assert!(users[0].account.is_some());
        assert_eq!(api.handler.get_inbound_users_count(user.clone()).await.unwrap().into_inner().count, 2);
        user.tag = "tunnel".into();
        assert_eq!(api.handler.get_inbound_users(user).await.unwrap_err().code(), Code::Unknown);
        std::fs::rename(&access_log, &rotated).unwrap();
        std::fs::create_dir(&access_log).unwrap();
        assert_eq!(api.logger.restart_logger(RestartLoggerRequest {}).await.unwrap_err().code(), Code::Unknown);
        traffic(proxy, &origin).await;
        let old_contents = std::fs::read_to_string(&rotated).unwrap();
        assert_eq!(old_contents.lines().count(), 3);
        std::fs::remove_dir(&access_log).unwrap();
        api.logger.restart_logger(RestartLoggerRequest {}).await.unwrap();
        traffic(proxy, &origin).await;
        assert_eq!(std::fs::read_to_string(&access_log).unwrap().lines().count(), 1);
        assert_eq!(std::fs::read_to_string(&rotated).unwrap(), old_contents);

        probe.await.unwrap();
        loop {
            let statuses = api.observatory.get_outbound_status(GetOutboundStatusRequest {})
                .await.unwrap().into_inner().status.unwrap().status;
            if let Some(status) = statuses.first() {
                assert_eq!(status.outbound_tag, "direct");
                assert!(status.alive && status.delay >= 0);
                assert!(status.last_try_time >= status.last_seen_time && status.last_seen_time > 0);
                assert!(status.last_error_reason.is_empty());
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(api.routing.list_rule(ListRuleRequest {}).await.unwrap_err().code(), Code::Unimplemented);
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
}

fn add_inbound(config: Value) -> AddInboundRequest {
    let built = build_config_with_env(&ConfigValue::Json(json!({"inbounds": [config]}))).unwrap();
    AddInboundRequest {
        inbound: built.config.inbound.into_iter().next(),
    }
}

#[tokio::test]
async fn live_inbound_bind_rollback_and_removal_preserve_other_listeners() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let runtime = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService"]},
            "inbounds":[tunnel("existing", 0, target)],
            "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing":{"rules":[{"inboundTag":["existing", "new"],"outboundTag":"direct"}]},
            "stats":{}, "policy":{"system":{"statsInboundUplink":true}}
        })).unwrap();
        runtime.start().await.unwrap();
        let existing = runtime.local_addrs()[0].addr;
        let mut api = client(runtime.api_addrs()[0]).await;
        let mut invalid = add_inbound(tunnel("new", 0, target));
        invalid.inbound.as_mut().unwrap().receiver_settings = None;
        assert_eq!(api.handler.add_inbound(invalid).await.unwrap_err().code(), Code::Unknown);

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).await.unwrap();
        drop(tcp);
        let mut both = tunnel("new", addr.port(), target);
        both["settings"]["network"] = json!("tcp,udp");
        assert_eq!(api.handler.add_inbound(add_inbound(both.clone())).await.unwrap_err().code(), Code::Unknown);
        TcpListener::bind(addr).await.unwrap();
        assert_eq!(runtime.local_addrs().len(), 1);
        assert!(runtime.stats().unwrap().get("inbound>>>new>>>traffic>>>uplink").is_none());
        drop(udp);

        let mut other = api.handler.clone();
        let (one, two) = tokio::join!(
            api.handler.add_inbound(add_inbound(both.clone())),
            other.add_inbound(add_inbound(both)),
        );
        assert!(one.is_ok() || two.is_ok());
        assert_eq!(one.err().or_else(|| two.err()).unwrap().code(), Code::Unknown);
        assert_eq!(runtime.local_addrs().len(), 3);
        traffic(addr, &origin).await;
        let mut active = TcpStream::connect(addr).await.unwrap();
        let (mut remote, _) = origin.accept().await.unwrap();
        active.write_all(b"working").await.unwrap();
        remote.read_exact(&mut [0; 7]).await.unwrap();

        let remove = RemoveInboundRequest { tag: "new".into() };
        api.handler.remove_inbound(remove.clone()).await.unwrap();
        assert_eq!(active.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(remote.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(api.handler.remove_inbound(remove).await.unwrap_err().code(), Code::Unknown);
        assert_eq!(runtime.local_addrs().len(), 1);
        let tags = api.handler.list_inbounds(ListInboundsRequest { is_only_tags: true })
            .await.unwrap().into_inner().inbounds;
        assert_eq!(tags.iter().map(|inbound| inbound.tag.as_str()).collect::<Vec<_>>(), ["existing"]);
        assert!(TcpStream::connect(addr).await.is_err());
        TcpListener::bind(addr).await.unwrap();
        UdpSocket::bind(addr).await.unwrap();
        traffic(existing, &origin).await;
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn live_unix_inbound_relays_and_unlinks_its_path() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.sock");
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let runtime = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService"]},
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .unwrap();
        runtime.start().await.unwrap();
        let mut api = client(runtime.api_addrs()[0]).await;
        let mut config = tunnel("unix", 0, origin.local_addr().unwrap());
        config["listen"] = json!(path);
        api.handler
            .add_inbound(add_inbound(config.clone()))
            .await
            .unwrap();
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let (mut server, _) = origin.accept().await.unwrap();
        let mut bytes = [0; 4];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");
        server.write_all(b"pong").await.unwrap();
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"pong");
        api.handler
            .remove_inbound(RemoveInboundRequest { tag: "unix".into() })
            .await
            .unwrap();
        assert!(!path.exists());
        api.handler.add_inbound(add_inbound(config)).await.unwrap();
        runtime.shutdown().await.unwrap();
        assert!(!path.exists());
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires /dev/net/tun and CAP_NET_ADMIN"]
async fn live_tun_inbound_owns_its_native_device() {
    timeout(LIMIT, async {
        let runtime = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService"]},
            "outbounds":[{"protocol":"blackhole"}]
        }))
        .unwrap();
        runtime.start().await.unwrap();
        let name = format!("xrt{}", std::process::id());
        let device = std::path::Path::new("/sys/class/net").join(&name);
        assert!(!device.exists());
        let mut api = client(runtime.api_addrs()[0]).await;
        api.handler
            .add_inbound(add_inbound(json!({
                "tag":"tun", "protocol":"tun", "settings":{"name":name}
            })))
            .await
            .unwrap();
        assert!(device.exists());
        api.handler
            .remove_inbound(RemoveInboundRequest { tag: "tun".into() })
            .await
            .unwrap();
        assert!(!device.exists());
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn scripted_routes_survive_rule_reload_and_publish_once_per_loopback_hop() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let webhook = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("route.lua");
        std::fs::write(
            &path,
            r#"
            local router = require("xray.router")
            function HandleRoute(ctx, inbound, _, _, _, _, network)
                if inbound == "probe" then
                    assert(network == router.NetworkUnknown)
                    assert(ctx:GetSourceIPs()[2]:String() == "192.0.2.2")
                    assert(ctx:GetLocalIPs()[2]:String() == "192.0.2.4")
                    assert(ctx:GetTargetIPs()[2]:String() == "2001:db8::1")
                    local attrs = ctx:GetAttributes()
                    assert(not pcall(function() attrs.tag = "reject" end))
                    return attrs.tag, "shared"
                end
                if inbound == "entry" then return "loop", "shared" end
                if inbound == "again" then return "direct", "shared" end
            end
        "#,
        )
        .unwrap();
        let runtime = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["RoutingService"]},
            "inbounds":[tunnel("entry", 0, origin.local_addr().unwrap())],
            "outbounds":[
                {"tag":"reject","protocol":"blackhole"},
                {"tag":"loop","protocol":"loopback","settings":{"inboundTag":"again"}},
                {"tag":"direct","protocol":"freedom"}
            ],
            "routing":{"script":path},
            "stats":{}
        }))
        .unwrap();
        runtime.start().await.unwrap();
        let mut api = client(runtime.api_addrs()[0]).await;
        api.routing
            .add_rule(AddRuleRequest {
                config: Some(TypedMessage::pack(&Config {
                    script: "ignored.lua".into(),
                    rule: vec![RoutingRule {
                        inbound_tag: vec!["probe".into(), "entry".into(), "again".into()],
                        rule_tag: "shared".into(),
                        target_tag: Some(TargetTag::Tag("reject".into())),
                        webhook: Some(xrustcore_proto::xray::app::router::WebhookConfig {
                            url: format!("http://{}/hook", webhook.local_addr().unwrap()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                })),
                should_append: false,
            })
            .await
            .unwrap();
        assert_eq!(
            api.routing
                .list_rule(ListRuleRequest {})
                .await
                .unwrap()
                .into_inner()
                .rules[0]
                .rule_tag,
            "shared"
        );
        let probe = api
            .routing
            .test_route(TestRouteRequest {
                routing_context: Some(RoutingContext {
                    inbound_tag: "probe".into(),
                    source_i_ps: vec![vec![192, 0, 2, 1], vec![192, 0, 2, 2]],
                    local_i_ps: vec![vec![192, 0, 2, 3], vec![192, 0, 2, 4]],
                    target_i_ps: vec![
                        vec![192, 0, 2, 5],
                        "2001:db8::1"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets()
                            .to_vec(),
                    ],
                    attributes: [("tag".into(), "direct".into())].into(),
                    ..Default::default()
                }),
                publish_result: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(probe.outbound_tag, "direct");
        traffic(runtime.local_addrs()[0].addr, &origin).await;
        tokio::select! {
            _ = webhook.accept() => panic!("a script tag must not trigger a static rule webhook"),
            _ = sleep(Duration::from_millis(200)) => {}
        }
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn live_route_edits_are_atomic_and_affect_dispatch() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let runtime = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["RoutingService"]},
            "inbounds":[tunnel("tunnel", 0, origin.local_addr().unwrap())],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}},{"tag":"reject","protocol":"blackhole"}],
            "routing":{
                "balancers":[{"tag":"pool","selector":["direct"]}],
                "rules":[{"ruleTag":"pool-rule","domain":["full:pool.test"],"balancerTag":"pool"}]
            }
        })).unwrap();
        runtime.start().await.unwrap();
        let proxy = runtime.local_addrs()[0].addr;
        let mut api = client(runtime.api_addrs()[0]).await;
        assert_eq!(api.routing.list_rule(ListRuleRequest {}).await.unwrap().into_inner().rules[0].rule_tag, "pool-rule");
        let info = api.routing.get_balancer_info(GetBalancerInfoRequest { tag:"pool".into() }).await.unwrap().into_inner();
        assert_eq!(info.balancer.unwrap().principle_target.unwrap().tag, ["direct"]);
        let route = TestRouteRequest {
            routing_context: Some(RoutingContext { target_domain:"pool.test".into(), ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(api.routing.test_route(route).await.unwrap().into_inner().outbound_tag, "direct");

        let add = |tag: &str, append| AddRuleRequest {
            config: Some(TypedMessage::pack(&Config {
                rule: vec![RoutingRule {
                    inbound_tag: vec!["tunnel".into()],
                    rule_tag: "block-tunnel".into(),
                    target_tag: Some(TargetTag::Tag(tag.into())),
                    ..Default::default()
                }],
                ..Default::default()
            })),
            should_append: append,
        };
        assert_eq!(api.routing.add_rule(add("missing", false)).await.unwrap_err().code(), Code::Unknown);
        assert_eq!(api.routing.list_rule(ListRuleRequest {}).await.unwrap().into_inner().rules.len(), 1);
        traffic(proxy, &origin).await;

        api.routing.add_rule(add("reject", true)).await.unwrap();
        let duplicate = api.routing.add_rule(add("direct", true)).await.unwrap_err();
        assert_eq!(duplicate.code(), Code::Unknown);
        assert!(duplicate.message().starts_with("app/router: duplicate ruleTag "));
        let mut denied = TcpStream::connect(proxy).await.unwrap();
        assert_eq!(denied.read(&mut [0]).await.unwrap(), 0);
        let route = TestRouteRequest {
            routing_context: Some(RoutingContext { inbound_tag:"tunnel".into(), ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(api.routing.test_route(route.clone()).await.unwrap().into_inner().outbound_tag, "reject");
        api.routing.remove_rule(RemoveRuleRequest { rule_tag:"block-tunnel".into() }).await.unwrap();
        assert_eq!(api.routing.test_route(route).await.unwrap_err().code(), Code::Unknown);
        traffic(proxy, &origin).await;
        api.routing.add_rule(add("direct", false)).await.unwrap();
        assert_eq!(api.routing.list_rule(ListRuleRequest {}).await.unwrap().into_inner().rules.len(), 1);
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn test_route_matches_each_address_group_and_projects_full_lists() {
    timeout(LIMIT, async {
        let runtime = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["RoutingService"]},
            "outbounds":[{"tag":"candidate-a","protocol":"freedom"},{"tag":"candidate-b","protocol":"freedom"}],
            "routing":{
                "balancers":[{"tag":"pool","selector":["candidate"]},{"tag":"empty","selector":["missing"]}],
                "rules":[
                    {"sourceIP":["192.0.2.0/24"],"localIP":["2001:db8:1::/48"],"ip":["2001:db8:2::/48"],
                     "port":"443","sourcePort":"1234","localPort":"8080","userLevel":"7",
                     "attrs":{"k1":"^one$","k2":"^two$"}, "ruleTag":"all","balancerTag":"pool"},
                    {"inboundTag":["empty"],"balancerTag":"empty"}
                ]
            }
        })).unwrap();
        runtime.start().await.unwrap();
        let mut api = client(runtime.api_addrs()[0]).await.routing;
        api.override_balancer_target(OverrideBalancerTargetRequest {
            balancer_tag: "pool".into(), target: "candidate-b".into(),
        }).await.unwrap();
        let info = api.get_balancer_info(GetBalancerInfoRequest { tag: "pool".into() })
            .await.unwrap().into_inner().balancer.unwrap();
        assert_eq!(info.r#override.unwrap().target, "candidate-b");
        assert_eq!(info.principle_target.unwrap().tag, ["candidate-a", "candidate-b"]);
        let v6 = |ip: &str| ip.parse::<std::net::Ipv6Addr>().unwrap().octets().to_vec();
        let probe = RoutingContext {
            source_i_ps: vec![v6("2001:db8:9::1"), vec![1, 2, 3], vec![192, 0, 2, 8]],
            local_i_ps: vec![vec![10, 0, 0, 1], v6("2001:db8:1::1")],
            target_i_ps: vec![vec![10, 0, 0, 2], v6("2001:db8:2::1")],
            source_port: 65536 + 1234,
            local_port: 8080,
            target_port: 443,
            user_level: 65536 + 7,
            vless_route: 17,
            attributes: [("K1".into(), "one".into()), ("k2".into(), "two".into())].into(),
            outbound_tag: "forged".into(),
            outbound_group_tags: vec!["forged-group".into()],
            ..Default::default()
        };
        let request = |context, publish_result| TestRouteRequest {
            routing_context: Some(context),
            publish_result,
            field_selectors: vec!["ip_".into(), "outbound".into(), "vless_route".into()],
        };
        let route = api.test_route(request(probe.clone(), true)).await.unwrap().into_inner();
        assert_eq!(route, RoutingContext {
            source_i_ps: probe.source_i_ps.clone(),
            local_i_ps: probe.local_i_ps.clone(),
            target_i_ps: probe.target_i_ps.clone(),
            outbound_tag: "candidate-b".into(),
            ..Default::default()
        });
        let numbers = api.test_route(TestRouteRequest {
            routing_context: Some(probe.clone()),
            field_selectors: vec!["port".into(), "user".into(), "outbound".into()],
            ..Default::default()
        }).await.unwrap().into_inner();
        assert_eq!(numbers, RoutingContext {
            source_port: 1234, local_port: 8080, target_port: 443, user_level: 7,
            outbound_tag: "candidate-b".into(), ..Default::default()
        });
        for field in 0..5 {
            let mut probe = probe.clone();
            match field {
                0 => { probe.source_i_ps.pop(); }
                1 => { probe.local_i_ps.pop(); }
                2 => { probe.target_i_ps.clear(); }
                3 => { probe.attributes.remove("k2"); }
                _ => { probe.attributes.insert("K1".into(), "no match".into()); }
            }
            let error = api.test_route(request(probe, true)).await.unwrap_err();
            assert_eq!(error.code(), Code::Unknown);
            assert_eq!(error.message(), "common: not enough information for making a decision");
        }
        let empty = api.test_route(request(RoutingContext { inbound_tag: "empty".into(), ..Default::default() }, true))
            .await.unwrap_err();
        assert_eq!(empty.message(), "app/router: balancing strategy returns empty tag");
        api.test_route(request(probe, false)).await.unwrap();
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn test_route_dns_strategies_replace_or_preserve_explicit_target_ips() {
    timeout(LIMIT, async {
        for (strategy, outbound, projected_ip) in [
            ("IPOnDemand", "resolved", vec![192, 0, 2, 8]),
            ("IPIfNonMatch", "explicit", vec![198, 51, 100, 8]),
        ] {
            let runtime = runtime(json!({
                "api":{"tag":"api","listen":"127.0.0.1:0","services":["RoutingService"]},
                "dns":{"hosts":{"resolve.test":"192.0.2.8"}},
                "outbounds":[{"tag":"explicit","protocol":"freedom"},{"tag":"resolved","protocol":"freedom"}],
                "routing":{"domainStrategy": strategy, "rules":[
                    {"ip":["198.51.100.0/24"],"outboundTag":"explicit"},
                    {"ip":["192.0.2.0/24"],"outboundTag":"resolved"}
                ]}
            })).unwrap();
            runtime.start().await.unwrap();
            let mut routing = client(runtime.api_addrs()[0]).await.routing;
            let result = routing.test_route(TestRouteRequest {
                routing_context: Some(RoutingContext {
                    target_domain: "resolve.test".into(),
                    target_i_ps: vec![vec![198, 51, 100, 8]],
                    ..Default::default()
                }),
                field_selectors: vec!["outbound".into(), "ip_target".into()],
                ..Default::default()
            }).await.unwrap().into_inner();
            assert_eq!(result.outbound_tag, outbound, "{strategy}");
            assert_eq!(result.target_i_ps, [projected_ip], "{strategy}");
            runtime.shutdown().await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn live_outbounds_overrides_and_routing_stream_share_a_snapshot() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService","RoutingService","StatsService"]},
            "inbounds":[tunnel("tunnel", 0, origin.local_addr().unwrap())],
            "outbounds":[{"tag":"candidate","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "stats":{},
            "policy":{"system":{"statsOutboundUplink":true}},
            "routing":{"balancers":[{"tag":"pool","selector":["candidate"]}],
                "rules":[{"inboundTag":["tunnel"],"ruleTag":"bal","balancerTag":"pool"}]}
        })).unwrap();
        config.start().await.unwrap();
        let proxy = config.local_addrs()[0].addr;
        let mut api = client(config.api_addrs()[0]).await;
        let override_target = |target: &str| OverrideBalancerTargetRequest {
            balancer_tag: "pool".into(), target: target.into(),
        };
        traffic(proxy, &origin).await;

        let add = |protocol: &str| {
            let built = build_config_with_env(&ConfigValue::Json(json!({
                "outbounds":[{"protocol":protocol,"tag":"candidate-new"}]
            }))).unwrap();
            AddOutboundRequest { outbound: built.config.outbound.into_iter().next() }
        };
        let mut invalid = add("freedom");
        invalid.outbound.as_mut().unwrap().proxy_settings = None;
        let error = api.handler.add_outbound(invalid).await.unwrap_err();
        assert_eq!(error.code(), Code::Unknown);
        assert_eq!(error.message(), "core: missing outbound proxy configuration");
        assert!(config.stats().unwrap().get("outbound>>>candidate-new>>>traffic>>>uplink").is_none());
        let mut other = api.handler.clone();
        let (one, two) = tokio::join!(api.handler.add_outbound(add("blackhole")), other.add_outbound(add("blackhole")));
        assert!(one.is_ok() || two.is_ok());
        let error = one.err().or_else(|| two.err()).unwrap();
        assert_eq!(error.code(), Code::Unknown);
        assert_eq!(error.message(), "multierr: app/proxyman/outbound: existing tag found: candidate-new | ");
        let info = |tag: &str| GetBalancerInfoRequest { tag: tag.into() };
        let targets = api.routing.get_balancer_info(info("pool")).await.unwrap().into_inner()
            .balancer.unwrap().principle_target.unwrap().tag;
        assert_eq!(targets, ["candidate","candidate-new"]);
        api.routing.override_balancer_target(override_target("candidate-new")).await.unwrap();
        let report = api.routing.get_balancer_info(info("pool")).await.unwrap().into_inner().balancer.unwrap();
        assert_eq!(report.r#override.unwrap().target, "candidate-new");
        for operation in [None, Some(TypedMessage::pack(&RemoveUserOperation {
            email: "someone".into(),
        }))] {
            let request = AlterOutboundRequest { tag: "candidate-new".into(), operation };
            assert_eq!(api.handler.alter_outbound(request).await.unwrap_err().code(), Code::Unknown);
        }
        assert_eq!(TcpStream::connect(proxy).await.unwrap().read(&mut [0]).await.unwrap(), 0);

        let remove = RemoveOutboundRequest { tag: "candidate-new".into() };
        api.handler.remove_outbound(remove.clone()).await.unwrap();
        api.handler.remove_outbound(remove).await.unwrap();
        assert_eq!(TcpStream::connect(proxy).await.unwrap().read(&mut [0]).await.unwrap(), 0);
        assert_eq!(api.handler.list_outbounds(ListOutboundsRequest {}).await.unwrap().into_inner().outbounds.len(), 1);
        api.routing.override_balancer_target(override_target("")).await.unwrap();
        traffic(proxy, &origin).await;
        config.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn production_routing_service_has_no_stats_channel() {
    timeout(LIMIT, async {
        let config = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["RoutingService"]},
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing":{"rules":[{"inboundTag":["test"],"outboundTag":"direct"}]}
        }))
        .unwrap();
        config.start().await.unwrap();
        let mut api = client(config.api_addrs()[0]).await.routing;
        let error = api
            .subscribe_routing_stats(SubscribeRoutingStatsRequest::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unknown);
        assert_eq!(error.message(), "app/router/command: Routing statistics not enabled.");
        let request = TestRouteRequest {
            routing_context: Some(RoutingContext {
                inbound_tag: "test".into(),
                ..Default::default()
            }),
            publish_result: true,
            field_selectors: vec!["outbound".into()],
        };
        let result = api.test_route(request).await.unwrap().into_inner();
        assert_eq!(result.outbound_tag, "direct");
        config.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

const TEST_ID: &str = "11111111-2222-4333-8444-555555555555";
const BASE_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const MASTER: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const ADDED_KEY: &str = "YWJjZGVmMDEyMzQ1Njc4OQ==";
const BASE_KEY: &str = "OTg3NjU0MzIxMGZlZGNiYQ==";
const ADDED_PASSWORD: &str = "dynamic-pass";
const USER: &str = "dynamic@example.invalid";

fn test_user(protocol: &str) -> User {
    let account = match protocol {
        "vless" => TypedMessage::pack(&vless::Account {
            id: TEST_ID.into(),
            ..Default::default()
        }),
        "vmess" => TypedMessage::pack(&vmess::Account {
            id: TEST_ID.into(),
            ..Default::default()
        }),
        "trojan" => TypedMessage::pack(&trojan::Account {
            password: ADDED_PASSWORD.into(),
        }),
        "shadowsocks" => TypedMessage::pack(&shadowsocks::Account {
            password: ADDED_PASSWORD.into(),
            cipher_type: shadowsocks::CipherType::Aes128Gcm as i32,
            ..Default::default()
        }),
        "shadowsocks-2022" => TypedMessage::pack(&shadowsocks_2022::Account {
            key: ADDED_KEY.into(),
        }),
        _ => panic!("missing test account"),
    };
    User {
        email: USER.into(),
        level: 7,
        account: Some(account),
    }
}

fn alter<T: prost::Message + xrustcore_proto::Name>(operation: &T) -> AlterInboundRequest {
    AlterInboundRequest {
        tag: "users".into(),
        operation: Some(TypedMessage::pack(operation)),
    }
}

trait TestIo: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> TestIo for T {}

async fn authenticated_tcp(
    protocol: &str,
    proxy: SocketAddr,
    target: Destination,
) -> Result<Box<dyn TestIo>, ProxyError> {
    authenticated_tcp_as(protocol, proxy, target, false).await
}

async fn authenticated_tcp_as(
    protocol: &str,
    proxy: SocketAddr,
    target: Destination,
    base: bool,
) -> Result<Box<dyn TestIo>, ProxyError> {
    let socket = TcpSocket::new_v4()?;
    // Go excludes only the canonical localhost address, not every 127/8 IP.
    socket.bind("127.0.0.2:0".parse().unwrap())?;
    let stream = socket.connect(proxy).await?;
    let id = Uuid::parse_xray(if base { BASE_ID } else { TEST_ID }).unwrap();
    let password = if base { "initial" } else { ADDED_PASSWORD };
    let key = if base { BASE_KEY } else { ADDED_KEY };
    Ok(match protocol {
        "vless" => {
            Box::new(connect_vless(stream, &VlessClientConfig::new(id.into()), target).await?)
        }
        "vmess" => {
            Box::new(connect_vmess(stream, &VmessClientConfig::new(*id.as_bytes()), target).await?)
        }
        "trojan" => Box::new(
            connect_trojan(
                stream,
                &TrojanClientConfig::new(TrojanUser::new(password)),
                target,
            )
            .await?,
        ),
        "shadowsocks" => {
            Box::new(connect_shadowsocks(stream, LegacyMethod::Aes128Gcm, password, target).await?)
        }
        "shadowsocks-2022" => Box::new(
            connect_shadowsocks_2022(
                stream,
                CipherMethod::parse("2022-blake3-aes-128-gcm").unwrap(),
                &format!("{MASTER}:{key}"),
                target,
            )
            .await?,
        ),
        "socks" => Box::new(
            connect_socks5(
                stream,
                &Socks5ClientConfig::new().with_credentials(USER, ADDED_PASSWORD),
                target,
            )
            .await?,
        ),
        "http" => Box::new(
            connect_http_proxy(
                stream,
                &HttpProxyClientConfig::new().with_credentials(USER, ADDED_PASSWORD),
                target,
            )
            .await?,
        ),
        _ => panic!("missing test client"),
    })
}

async fn echo_roundtrip(stream: &mut dyn TestIo) -> std::io::Result<()> {
    stream.write_all(b"ping").await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"ping");
    Ok(())
}

#[tokio::test]
async fn authenticated_socks_and_http_logins_are_used_as_user_stats_labels() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap().to_string().parse::<Destination>().unwrap();
        let proxy = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService","StatsService","RoutingService"]},
            "stats":{}, "policy":{"levels":{"7":{"statsUserOnline":true,"statsUserUplink":true}}},
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        })).unwrap();
        proxy.start().await.unwrap();
        let echo = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = origin.accept().await.unwrap();
                let (mut reader, mut writer) = stream.split();
                tokio::io::copy(&mut reader, &mut writer).await.unwrap();
            }
        });
        let mut api = client(proxy.api_addrs()[0]).await;
        for protocol in ["socks", "http"] {
            api.handler.add_inbound(add_inbound(json!({
                "tag":protocol,"listen":"127.0.0.1","port":0,"protocol":protocol,
                "settings":{"auth":"password","accounts":[{"user":USER,"pass":ADDED_PASSWORD}],"userLevel":7}
            }))).await.unwrap();
        }
        for info in proxy.local_addrs() {
            let mut active = authenticated_tcp(&info.tag, info.addr, target.clone()).await.unwrap();
            echo_roundtrip(active.as_mut()).await.unwrap();
            let request = GetStatsRequest { name:format!("user>>>{USER}>>>online"), reset:false };
            assert_eq!(api.stats.get_stats_online(request).await.unwrap().into_inner().stat.unwrap().value, 1);
        }
        let name = format!("user>>>{USER}>>>traffic>>>uplink");
        assert_eq!(api.stats.get_stats(GetStatsRequest { name, reset:false }).await.unwrap().into_inner().stat.unwrap().value, 8);
        echo.await.unwrap();
        proxy.shutdown().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn live_user_mutations_and_online_stats_use_authenticated_sessions() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let echo = tokio::spawn(async move {
            loop {
                let (mut stream, _) = origin.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        for (protocol, settings) in [
            ("vless", json!({"decryption":"none","clients":[{"id":BASE_ID,"email":"base"}]})),
            ("vmess", json!({"clients":[{"id":BASE_ID,"email":"base"}]})),
            ("trojan", json!({"clients":[{"password":"initial","email":"base"}]})),
            ("shadowsocks", json!({"clients":[{"method":"aes-128-gcm","password":"initial","email":"base"}]})),
            ("shadowsocks-2022", json!({"method":"2022-blake3-aes-128-gcm","password":MASTER,
                "users":[{"password":BASE_KEY,"email":"base"}]})),
        ] {
            let config = runtime(json!({
                "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService","StatsService"]},
                "stats":{}, "policy":{"levels":{"7":{"statsUserOnline":true,"statsUserUplink":true,"statsUserDownlink":true}}},
                "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
            })).unwrap();
            config.start().await.unwrap();
            let mut api = client(config.api_addrs()[0]).await;
            api.handler.add_inbound(add_inbound(json!({
                "tag":"users","listen":"127.0.0.1","port":0,"protocol":protocol,"settings":settings
            }))).await.unwrap();
            let proxy = config.local_addrs()[0].addr;
            let online_name = format!("user>>>{USER}>>>online");
            let request = GetStatsRequest { name: online_name.clone(), reset: true };
            assert_eq!(api.stats.get_stats_online(request.clone()).await.unwrap_err().code(), Code::NotFound);
            api.handler.alter_inbound(alter(&AddUserOperation { user: Some(test_user(protocol)) })).await.unwrap();
            let count = GetInboundUserRequest { tag: "users".into(), email: String::new() };
            assert_eq!(api.handler.get_inbound_users_count(count.clone()).await.unwrap().into_inner().count, 2);
            let mut active = authenticated_tcp(protocol, proxy, target.clone()).await.unwrap();
            echo_roundtrip(active.as_mut()).await.unwrap();
            let mut second = authenticated_tcp(protocol, proxy, target.clone()).await.unwrap();
            echo_roundtrip(second.as_mut()).await.unwrap();
            let mut base = authenticated_tcp_as(protocol, proxy, target.clone(), true).await.unwrap();
            echo_roundtrip(base.as_mut()).await.unwrap();
            let online = api.stats.get_stats_online(request.clone()).await.unwrap().into_inner().stat.unwrap();
            assert_eq!(online.value, 1);
            let ips = api.stats.get_stats_online_ip_list(request.clone()).await.unwrap().into_inner().ips;
            assert!(ips["127.0.0.2"] > 0);
            let users = api.stats.get_all_online_users(GetAllOnlineUsersRequest {}).await.unwrap().into_inner().users;
            assert_eq!(users, [online_name]);
            let stats = api.stats.get_users_stats(GetUsersStatsRequest { include_traffic: true, reset: true })
                .await.unwrap().into_inner().users.pop().unwrap();
            assert_eq!(stats.email, USER);
            assert_eq!(stats.ips[0].last_seen, ips["127.0.0.2"]);
            let traffic = stats.traffic.unwrap();
            assert_eq!((traffic.uplink, traffic.downlink), (8, 8), "{protocol}");
            let operation = alter(&RemoveUserOperation { email: USER.to_uppercase() });
            api.handler.alter_inbound(operation.clone()).await.unwrap();
            assert_eq!(api.handler.alter_inbound(operation).await.unwrap_err().code(), Code::Unknown);
            assert_eq!(api.handler.get_inbound_users_count(count).await.unwrap().into_inner().count, 1);
            for connection in [&mut active, &mut second] {
                let result = timeout(Duration::from_secs(1), connection.read(&mut [0])).await;
                assert!(matches!(result, Ok(Ok(0) | Err(_))), "{protocol}: {result:?}");
            }
            echo_roundtrip(base.as_mut()).await.unwrap();
            // Go's raw-TCP VMess drainer keeps an unknown-user connection
            // open while waiting for its deterministic remainder; treat that
            // pending rejection like an immediate protocol rejection.
            if let Ok(Ok(mut rejected)) = timeout(
                Duration::from_millis(150),
                authenticated_tcp(protocol, proxy, target.clone()),
            )
            .await
            {
                assert!(echo_roundtrip(rejected.as_mut()).await.is_err(), "{protocol}");
            }
            loop {
                let online = api.stats.get_stats_online(request.clone()).await.unwrap().into_inner().stat.unwrap();
                if online.value == 0 { break; }
                sleep(Duration::from_millis(5)).await;
            }
            let name = format!("user>>>{USER}>>>traffic>>>uplink");
            assert_eq!(api.stats.get_stats(GetStatsRequest { name, reset: false })
                .await.unwrap().into_inner().stat.unwrap().value, 0);
            assert!(api.stats.get_users_stats(GetUsersStatsRequest { include_traffic: true, reset: false })
                .await.unwrap().into_inner().users.is_empty());
            api.handler.alter_inbound(alter(&AddUserOperation { user: Some(test_user(protocol)) })).await.unwrap();
            let mut readded = authenticated_tcp(protocol, proxy, target.clone()).await.unwrap();
            echo_roundtrip(readded.as_mut()).await.unwrap();
            echo_roundtrip(base.as_mut()).await.unwrap();
            config.shutdown().await.unwrap();
        }
        echo.abort();
    }).await.unwrap();
}

#[tokio::test]
async fn vless_removes_the_processed_uuid_mapping_but_only_revokes_the_named_account() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target: Destination = origin.local_addr().unwrap().to_string().parse().unwrap();
        let config = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService"]},
            "inbounds":[{"tag":"users","listen":"127.0.0.1","port":0,"protocol":"vless",
                "settings":{"decryption":"none","clients":[{"id":TEST_ID,"email":USER}]}}],
            "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
        }))
        .unwrap();
        config.start().await.unwrap();
        let mut api = client(config.api_addrs()[0]).await;
        let proxy = config.local_addrs()[0].addr;
        let mut first = authenticated_tcp("vless", proxy, target.clone())
            .await
            .unwrap();
        let (mut first_upstream, _) = origin.accept().await.unwrap();

        let mut alias = test_user("vless");
        alias.email = "alias".into();
        alias.account = Some(TypedMessage::pack(&vless::Account {
            id: "11111111-2222-1234-8444-555555555555".into(),
            ..Default::default()
        }));
        api.handler
            .alter_inbound(alter(&AddUserOperation { user: Some(alias) }))
            .await
            .unwrap();
        let mut second = authenticated_tcp("vless", proxy, target.clone())
            .await
            .unwrap();
        let (mut second_upstream, _) = origin.accept().await.unwrap();
        api.handler
            .alter_inbound(alter(&RemoveUserOperation { email: USER.into() }))
            .await
            .unwrap();
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(first_upstream.read(&mut [0]).await.unwrap(), 0);
        second.write_all(b"active alias").await.unwrap();
        let mut bytes = [0; 12];
        second_upstream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"active alias");
        assert!(authenticated_tcp("vless", proxy, target).await.is_err());
        config.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reflection_lists_only_enabled_services_and_drains_an_open_stream() {
    timeout(LIMIT, async {
        let runtime = runtime(json!({"api":{
            "tag":"api","listen":"127.0.0.1:0","services":["StatsService","ReflectionService"]
        }})).unwrap();
        runtime.start().await.unwrap();
        let addr = runtime.api_addrs()[0];
        let mut api = client(addr).await;
        api.stats.get_sys_stats(SysStatsRequest {}).await.unwrap();
        let channel = Endpoint::from_shared(format!("http://{addr}")).unwrap().connect().await.unwrap();
        let mut reflection = ServerReflectionClient::new(channel);
        let (send, receive) = mpsc::channel(2);
        let name = "xray.app.stats.command.StatsService";
        for message_request in [
            MessageRequest::ListServices(String::new()),
            MessageRequest::FileContainingSymbol(name.into()),
        ] {
            send.send(ServerReflectionRequest { message_request: Some(message_request), ..Default::default() }).await.unwrap();
        }
        let mut incoming = reflection.server_reflection_info(ReceiverStream::new(receive)).await.unwrap().into_inner();
        let Some(MessageResponse::ListServicesResponse(list)) = incoming.message().await.unwrap().unwrap().message_response else {
            panic!("expected service list");
        };
        assert_eq!(list.service.len(), 4);
        assert!(list.service.iter().any(|entry| entry.name == name));
        assert!(matches!(incoming.message().await.unwrap().unwrap().message_response,
            Some(MessageResponse::FileDescriptorResponse(files)) if !files.file_descriptor_proto.is_empty()));
        runtime.shutdown().await.unwrap();
        assert!(incoming.message().await.unwrap().is_none());
        drop(send);
        assert!(runtime.api_addrs().is_empty());
        assert!(TcpStream::connect(addr).await.is_err());
        TcpListener::bind(addr).await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn tagged_commander_accepts_routed_http2_without_a_separate_socket() {
    timeout(LIMIT, async {
        let unused = "127.0.0.1:1".parse().unwrap();
        let runtime = runtime(json!({
            "api":{"tag":"admin-out","services":["StatsService","HandlerService"]},
            "inbounds":[tunnel("admin-in", 0, unused)],
            "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}],
            "routing":{"rules":[{"inboundTag":["admin-in"],"outboundTag":"admin-out"}]}
        }))
        .unwrap();
        runtime.start().await.unwrap();
        assert!(runtime.api_addrs().is_empty());
        let mut api = client(runtime.local_addrs()[0].addr).await;
        api.stats.get_sys_stats(SysStatsRequest {}).await.unwrap();
        let outbounds = api
            .handler
            .list_outbounds(ListOutboundsRequest {})
            .await
            .unwrap()
            .into_inner()
            .outbounds;
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0].tag, "direct");
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_commander_preserves_existing_paths_and_unlinks_its_socket() {
    timeout(LIMIT, async {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.sock");
        let config = json!({"api":{
            "tag":"api","listen":path,"services":["StatsService"]
        }});
        std::fs::write(&path, "occupied").unwrap();
        assert!(runtime(config.clone()).unwrap().start().await.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "occupied");
        std::fs::remove_file(&path).unwrap();
        let runtime = runtime(config).unwrap();
        runtime.start().await.unwrap();
        assert!(runtime.api_addrs().is_empty());
        let mut api = ApiClient::connect(&format!("unix:{}", path.display()), LIMIT)
            .await
            .unwrap();
        api.stats.get_sys_stats(SysStatsRequest {}).await.unwrap();
        runtime.shutdown().await.unwrap();
        assert!(!path.exists());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bind_failures_roll_back_api_and_proxy_ports() {
    timeout(LIMIT, async {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = occupied.local_addr().unwrap();
        let available = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let free = available.local_addr().unwrap();
        drop(available);
        for (api, proxy, diagnostic) in [(address, free, "API listen"), (free, address, "inbound")]
        {
            let runtime = runtime(json!({
                "api":{"tag":"api","listen":api.to_string()},
                "inbounds":[tunnel("tunnel",proxy.port(),address)],
                "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
            }))
            .unwrap();
            let error = runtime.start().await.unwrap_err();
            assert!(matches!(error, RuntimeError::Lifecycle(_)));
            assert!(error.to_string().contains(diagnostic), "{error}");
            assert!(runtime.api_addrs().is_empty());
            assert!(runtime.local_addrs().is_empty());
            TcpListener::bind(free).await.unwrap();
            runtime.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn routing_test_route_fires_winning_rule_webhook() {
    timeout(LIMIT, async {
        let webhook = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let webhook_addr = webhook.local_addr().unwrap();
        let runtime = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["RoutingService"]},
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{"rules":[{
                "inboundTag":["in"],"outboundTag":"direct",
                "webhook":{"url":format!("http://{webhook_addr}/test")}
            }]}
        }))
        .unwrap();
        runtime.start().await.unwrap();
        let mut api = client(runtime.api_addrs()[0]).await;
        let route = api
            .routing
            .test_route(TestRouteRequest {
                routing_context: Some(RoutingContext {
                    inbound_tag: "in".into(),
                    network: xrustcore_proto::xray::common::net::Network::Tcp as i32,
                    source_i_ps: vec![vec![127, 0, 0, 1]],
                    local_i_ps: vec![vec![127, 0, 0, 1]],
                    source_port: 1234,
                    local_port: 1080,
                    target_domain: "example.com".into(),
                    target_port: 443,
                    user: "alice".into(),
                    protocol: "http".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(route.outbound_tag, "direct");
        let (mut stream, _) = timeout(LIMIT, webhook.accept()).await.unwrap().unwrap();
        let mut data = Vec::new();
        let mut buffer = [0u8; 1024];
        let header_end = loop {
            let read = stream.read(&mut buffer).await.unwrap();
            assert!(read > 0);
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
        while data.len() < header_end + 4 + content_length {
            let read = stream.read(&mut buffer).await.unwrap();
            assert!(read > 0);
            data.extend_from_slice(&buffer[..read]);
        }
        let body = &data[header_end + 4..header_end + 4 + content_length];
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(head.starts_with("POST /test HTTP/1.1\r\n"), "{head}");
        let event: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(event["email"], "alice");
        assert!(event["level"].is_null());
        assert_eq!(event["protocol"], "http");
        assert_eq!(event["network"], "tcp");
        assert_eq!(event["source"], "127.0.0.1:1234");
        assert_eq!(event["destination"], "example.com:443");
        assert!(event["originalTarget"].is_null());
        assert!(event["routeTarget"].is_null());
        assert_eq!(event["inboundTag"], "in");
        assert!(event["inboundName"].is_null());
        assert_eq!(event["inboundLocal"], "127.0.0.1:1080");
        assert_eq!(event["outboundTag"], "direct");
        assert!(event["ts"].as_i64().unwrap() > 0);
        runtime.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn commander_configuration_validates_addresses_tags_and_service_dependencies() {
    for (api, message) in [
        (json!({"listen":"127.0.0.1:0"}), "tag can't be empty"),
        (
            json!({"tag":"api","listen":"127.0.0.1"}),
            "expected host:port",
        ),
        (
            json!({"tag":"api","listen":"::1:8080"}),
            "expected host:port",
        ),
        (
            json!({"tag":"api","listen":"[::1]:65536"}),
            "expected host:port",
        ),
        (
            json!({"tag":"api","services":["ObservatoryService"]}),
            "requires an observatory",
        ),
        (
            json!({"tag":"api","services":["StatsService","statsservice"]}),
            "duplicate command service",
        ),
    ] {
        let Err(error) = runtime(json!({"api":api})) else {
            panic!("accepted {api}");
        };
        assert!(error.to_string().contains(message), "{error}");
    }
    assert!(runtime(json!({"api":{"tag":"api","listen":"[::1]:0"}})).is_ok());
    assert!(runtime(json!({"api":{"tag":"api","listen":"localhost:0"}})).is_ok());
}
