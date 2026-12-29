use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{net::TcpListener, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;
use tonic::{Code, Status, transport::Endpoint};
use tonic_reflection::pb::{v1, v1alpha};
use xrustcore_apps::stats::{Direction, StatsRegistry, user_online, user_traffic};
use xrustcore_proto::{
    Message,
    prost_reflect::prost_types::FileDescriptorProto,
    xray::core::app::observatory::{ObservationResult, OutboundStatus},
};

use crate::{
    ApiClient, ApiServer, ServerError, logger::RestartLoggerRequest,
    observatory::GetOutboundStatusRequest, stats::*, testing::MemoryBackend,
};

mod handlers;
mod routing;

const LIMIT: Duration = Duration::from_secs(5);

struct Running {
    api: ApiClient,
    addr: SocketAddr,
    stop: CancellationToken,
    task: JoinHandle<Result<(), ServerError>>,
}

impl Running {
    async fn start(server: ApiServer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let task =
            tokio::spawn(server.serve_with_shutdown(listener, stop.clone().cancelled_owned()));
        let api = ApiClient::connect(&addr.to_string(), LIMIT).await.unwrap();
        Self {
            api,
            addr,
            stop,
            task,
        }
    }

    async fn shutdown(self) {
        self.stop.cancel();
        timeout(LIMIT, self.task).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test]
async fn reflection_advertises_the_mounted_services_and_describes_all_26_methods() {
    use v1::{
        server_reflection_request::MessageRequest::*,
        server_reflection_response::MessageResponse::*,
    };
    let server = ApiServer {
        logger: Some(Arc::new(|| async { Ok(()) })),
        observatory: Some(Arc::new(|| async { Ok(ObservationResult::default()) })),
        ..Arc::new(MemoryBackend::default()).server()
    };
    let running = Running::start(server).await;
    let channel = Endpoint::from_shared(format!("http://{}", running.addr))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = v1::server_reflection_client::ServerReflectionClient::new(channel.clone());
    let services = [
        ("xray.app.proxyman.command.HandlerService", 10),
        ("xray.app.stats.command.StatsService", 7),
        ("xray.app.router.command.RoutingService", 7),
        ("xray.app.log.command.LoggerService", 1),
        ("xray.core.app.observatory.command.ObservatoryService", 1),
    ];
    let requests = std::iter::once(ListServices(String::new()))
        .chain(
            services
                .into_iter()
                .map(|(name, _)| FileContainingSymbol(name.into())),
        )
        .chain([FileByFilename("common/serial/typed_message.proto".into())])
        .map(|r| v1::ServerReflectionRequest {
            host: String::new(),
            message_request: Some(r),
        });
    let mut stream = client
        .server_reflection_info(tokio_stream::iter(requests))
        .await
        .unwrap()
        .into_inner();
    let Some(ListServicesResponse(list)) =
        stream.message().await.unwrap().unwrap().message_response
    else {
        panic!("no service list")
    };
    assert_eq!(list.service.len(), 11); // 5 + 4 compatibility aliases + 2 reflection
    for service in [
        "proxyman.command.HandlerService",
        "stats.command.StatsService",
        "router.command.RoutingService",
        "log.command.LoggerService",
    ] {
        let alias = format!("v2ray.core.app.{service}");
        assert!(list.service.iter().any(|s| s.name == alias));
    }
    for (name, count) in services {
        assert!(list.service.iter().any(|s| s.name == name));
        let Some(FileDescriptorResponse(response)) =
            stream.message().await.unwrap().unwrap().message_response
        else {
            panic!("missing descriptor")
        };
        let file =
            FileDescriptorProto::decode(response.file_descriptor_proto[0].as_slice()).unwrap();
        let service = &file.service[0];
        assert_eq!(format!("{}.{}", file.package(), service.name()), name);
        assert_eq!(service.method.len(), count);
        for rpc in &service.method {
            assert!(!rpc.client_streaming());
            assert_eq!(
                rpc.server_streaming(),
                rpc.name() == "SubscribeRoutingStats"
            );
        }
    }
    assert!(matches!(
        stream.message().await.unwrap().unwrap().message_response,
        Some(FileDescriptorResponse(_))
    ));
    assert!(stream.message().await.unwrap().is_none());
    let mut alpha = v1alpha::server_reflection_client::ServerReflectionClient::new(channel);
    let request = v1alpha::ServerReflectionRequest {
        host: String::new(),
        message_request: Some(
            v1alpha::server_reflection_request::MessageRequest::ListServices(String::new()),
        ),
    };
    // Keep the request side open, as interactive reflection clients do.
    let requests =
        futures_util::StreamExt::chain(tokio_stream::iter([request]), tokio_stream::pending());
    let mut stream = alpha
        .server_reflection_info(requests)
        .await
        .unwrap()
        .into_inner();
    let answer = stream.message().await.unwrap().unwrap();
    assert!(
        matches!(answer.message_response, Some(v1alpha::server_reflection_response::MessageResponse::ListServicesResponse(list)) if list.service.len() == 11)
    );
    running.shutdown().await;
    assert!(
        timeout(LIMIT, stream.message())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn legacy_paths_use_the_same_backend_even_with_reflection_disabled() {
    let registry = Arc::new(StatsRegistry::new());
    registry.add("old", 81);
    let running = Running::start(ApiServer {
        stats: Some(registry.clone()),
        reflection: false,
        ..Default::default()
    })
    .await;
    let channel = Endpoint::from_shared(format!("http://{}", running.addr))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut grpc = tonic::client::Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let response: tonic::Response<GetStatsResponse> = grpc
        .unary(
            tonic::Request::new(GetStatsRequest {
                name: "old".into(),
                reset: true,
            }),
            "/v2ray.core.app.stats.command.StatsService/GetStats"
                .parse()
                .unwrap(),
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap();
    assert_eq!(response.into_inner().stat.unwrap().value, 81);
    assert_eq!(registry.get("old").unwrap().value(), 0);
    let mut client = v1::server_reflection_client::ServerReflectionClient::new(channel);
    let result = client
        .server_reflection_info(tokio_stream::iter([v1::ServerReflectionRequest::default()]))
        .await;
    assert_eq!(result.unwrap_err().code(), Code::Unimplemented);
    running.shutdown().await;
}

#[tokio::test]
async fn counter_resets_are_atomic_and_query_is_a_literal_substring() {
    let registry = Arc::new(StatsRegistry::new());
    let counter = registry.get_or_register("one.*");
    counter.add(-123);
    registry.add("two", 200);
    let mut running = Running::start(ApiServer {
        stats: Some(registry.clone()),
        ..Default::default()
    })
    .await;
    let stats = &mut running.api.stats;
    let missing = stats
        .get_stats(GetStatsRequest {
            name: "none".into(),
            reset: false,
        })
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::NotFound);
    assert_eq!(missing.message(), "none not found.");
    let result = stats
        .query_stats(QueryStatsRequest {
            pattern: ".*".into(),
            reset: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        result.stat,
        [Stat {
            name: "one.*".into(),
            value: -123
        }]
    );
    assert_eq!(counter.value(), 0);
    assert_eq!(registry.get("two").unwrap().value(), 200);
    let request = GetStatsRequest {
        name: "two".into(),
        reset: true,
    };
    let mut other = stats.clone();
    let (a, b) = tokio::join!(stats.get_stats(request.clone()), other.get_stats(request));
    let a = a.unwrap().into_inner().stat.unwrap().value;
    let b = b.unwrap().into_inner().stat.unwrap().value;
    assert_eq!(a + b, 200);
    assert_eq!(registry.get("two").unwrap().value(), 0);
    assert_eq!(
        stats
            .query_stats(QueryStatsRequest::default())
            .await
            .unwrap()
            .into_inner()
            .stat
            .len(),
        2
    );
    assert_eq!(
        stats
            .get_stats_online(GetStatsRequest {
                name: user_online("a"),
                reset: false
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    let system = stats
        .get_sys_stats(SysStatsRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(system.num_goroutine > 0);
    running.shutdown().await;
}

#[tokio::test]
async fn online_snapshots_only_reset_traffic_for_online_users_when_requested() {
    let state = Arc::new(MemoryBackend::default());
    let email = "a@x";
    state.online.lock().await.insert(
        email.into(),
        [("192.0.2.1".into(), 42), ("[::2]".into(), 43)].into(),
    );
    state
        .online
        .lock()
        .await
        .insert("b@x".into(), Default::default());
    let up = state
        .counters
        .get_or_register(&user_traffic(email, Direction::Uplink));
    let offline = state
        .counters
        .get_or_register(&user_traffic("b@x", Direction::Downlink));
    up.add(9);
    offline.add(7);
    let mut running = Running::start(state.server()).await;
    let stats = &mut running.api.stats;
    let request = GetStatsRequest {
        name: user_online(email),
        reset: true,
    };
    let online = stats
        .get_stats_online(request.clone())
        .await
        .unwrap()
        .into_inner()
        .stat
        .unwrap();
    assert_eq!(online.value, 2);
    let list = stats
        .get_stats_online_ip_list(request)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.ips["192.0.2.1"], 42);
    assert_eq!(
        stats
            .get_stats_online_ip_list(GetStatsRequest {
                name: user_online("unknown"),
                reset: false
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    let all = stats
        .get_all_online_users(GetAllOnlineUsersRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.users, [user_online(email)]);
    for include_traffic in [false, true] {
        let result = stats
            .get_users_stats(GetUsersStatsRequest {
                include_traffic,
                reset: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(result.users.len(), 1);
        let user = &result.users[0];
        assert_eq!(user.email, email);
        assert_eq!(user.ips.len(), 2);
        assert_eq!(
            user.traffic,
            include_traffic.then_some(TrafficUserStat {
                uplink: 9,
                downlink: 0
            })
        );
        assert_eq!(up.value(), if include_traffic { 0 } else { 9 });
        assert_eq!(offline.value(), 7);
    }
    running.shutdown().await;
}

#[tokio::test]
async fn callbacks_return_observations_and_propagate_backend_failures() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let mut running = Running::start(ApiServer {
        logger: Some(Arc::new(move || {
            let count = count.clone();
            async move {
                if count.fetch_add(1, Ordering::SeqCst) != 0 {
                    return Err(Status::failed_precondition("logger stopped"));
                }
                Ok(())
            }
        })),
        observatory: Some(Arc::new(|| async {
            Ok(ObservationResult {
                status: vec![OutboundStatus {
                    alive: true,
                    delay: 34,
                    outbound_tag: "remote".into(),
                    ..Default::default()
                }],
            })
        })),
        ..Default::default()
    })
    .await;
    running
        .api
        .logger
        .restart_logger(RestartLoggerRequest {})
        .await
        .unwrap();
    let error = running
        .api
        .logger
        .restart_logger(RestartLoggerRequest {})
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let observation = running
        .api
        .observatory
        .get_outbound_status(GetOutboundStatusRequest {})
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap();
    assert_eq!(observation.status[0].delay, 34);
    assert!(observation.status[0].alive);
    let error = running
        .api
        .stats
        .get_sys_stats(SysStatsRequest {})
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Unimplemented);
    running.shutdown().await;
}

#[tokio::test]
async fn deadline_drops_pending_callback_and_metadata_is_attached_to_requests() {
    let dropped = CancellationToken::new();
    let token = dropped.clone();
    let mut running = Running::start(ApiServer {
        logger: Some(Arc::new(move || {
            let guard = token.clone().drop_guard();
            async move {
                let _guard = guard;
                std::future::pending().await
            }
        })),
        ..Default::default()
    })
    .await;
    running.api.metadata.insert("x-id", "demo".parse().unwrap());
    let mut req = running.api.request(RestartLoggerRequest {});
    assert_eq!(req.metadata().get("x-id").unwrap(), "demo");
    assert!(req.metadata().contains_key("grpc-timeout"));
    req.set_timeout(Duration::from_millis(100));
    let err = timeout(LIMIT, running.api.logger.restart_logger(req))
        .await
        .unwrap()
        .unwrap_err();
    // tonic's GrpcTimeout maps TimeoutExpired to Cancelled.
    assert!(matches!(
        err.code(),
        Code::Cancelled | Code::DeadlineExceeded
    ));
    timeout(LIMIT, dropped.cancelled()).await.unwrap();
    running.shutdown().await;
}

#[tokio::test]
async fn invalid_endpoints_and_unrepresentable_timeouts_fail_before_dial() {
    for (endpoint, duration, code) in [
        ("https://localhost:443", LIMIT, Code::InvalidArgument),
        ("not an address", LIMIT, Code::InvalidArgument),
        ("localhost:0", Duration::MAX, Code::InvalidArgument),
        ("localhost:0", Duration::ZERO, Code::DeadlineExceeded),
    ] {
        let result = ApiClient::connect(endpoint, duration).await;
        assert!(matches!(result, Err(status) if status.code() == code));
    }
}
