use std::{net::SocketAddr, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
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
        GetInboundUserRequest, ListInboundsRequest, ListOutboundsRequest, RemoveInboundRequest,
    },
    logger::RestartLoggerRequest,
    observatory::GetOutboundStatusRequest,
    routing::{
        AddRuleRequest, GetBalancerInfoRequest, ListRuleRequest, RemoveRuleRequest, RoutingContext,
        SubscribeRoutingStatsRequest, TestRouteRequest,
    },
    stats::{GetStatsRequest, QueryStatsRequest, SysStatsRequest},
    tonic::{Code, transport::Endpoint},
};
use xrustcore_config::ConfigValue;
use xrustcore_proto::{
    TypedMessage,
    xray::app::router::{Config, RoutingRule, routing_rule::TargetTag},
};
use xrustcore_runtime::{Runtime, RuntimeError};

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
            "outbounds": [{"tag":"direct","protocol":"freedom"}],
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
        assert_eq!(api.handler.get_inbound_users(user).await.unwrap_err().code(), Code::FailedPrecondition);
        let error = api.handler.remove_inbound(RemoveInboundRequest { tag:"tunnel".into() }).await.unwrap_err();
        assert_eq!(error.code(), Code::Unimplemented);

        std::fs::rename(&access_log, &rotated).unwrap();
        std::fs::create_dir(&access_log).unwrap();
        assert_eq!(api.logger.restart_logger(RestartLoggerRequest {}).await.unwrap_err().code(), Code::Internal);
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

#[tokio::test]
async fn live_route_edits_are_atomic_and_affect_dispatch() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let runtime = runtime(json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["RoutingService"]},
            "inbounds":[tunnel("tunnel", 0, origin.local_addr().unwrap())],
            "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"reject","protocol":"blackhole"}],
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
        assert_eq!(api.routing.add_rule(add("missing", false)).await.unwrap_err().code(), Code::InvalidArgument);
        assert_eq!(api.routing.list_rule(ListRuleRequest {}).await.unwrap().into_inner().rules.len(), 1);
        traffic(proxy, &origin).await;

        api.routing.add_rule(add("reject", true)).await.unwrap();
        assert_eq!(api.routing.add_rule(add("direct", true)).await.unwrap_err().code(), Code::InvalidArgument);
        let mut denied = TcpStream::connect(proxy).await.unwrap();
        assert_eq!(denied.read(&mut [0]).await.unwrap(), 0);
        let route = TestRouteRequest {
            routing_context: Some(RoutingContext { inbound_tag:"tunnel".into(), ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(api.routing.test_route(route.clone()).await.unwrap().into_inner().outbound_tag, "reject");
        api.routing.remove_rule(RemoveRuleRequest { rule_tag:"block-tunnel".into() }).await.unwrap();
        assert_eq!(api.routing.test_route(route).await.unwrap_err().code(), Code::NotFound);
        traffic(proxy, &origin).await;
        api.routing.add_rule(add("direct", false)).await.unwrap();
        assert_eq!(api.routing.list_rule(ListRuleRequest {}).await.unwrap().into_inner().rules.len(), 1);
        assert_eq!(api.routing.subscribe_routing_stats(SubscribeRoutingStatsRequest::default()).await.unwrap_err().code(), Code::Unimplemented);
        runtime.shutdown().await.unwrap();
    }).await.unwrap();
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
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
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
                "outbounds":[{"protocol":"freedom"}]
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
