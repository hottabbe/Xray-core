use std::{sync::Arc, time::Duration};

use tokio::time::timeout;
use tonic::Code;
use xrustcore_proto::{
    Name, TypedMessage,
    xray::app::router::{self, BalancingRule, RoutingRule, routing_rule::TargetTag},
};

use super::{LIMIT, Running};
use crate::{
    ApiServer, RoutingStatsChannel, RoutingStatsConfig, routing::*, testing::MemoryBackend,
};

fn rule(tag: &str, append: bool) -> AddRuleRequest {
    let config = router::Config {
        rule: vec![RoutingRule {
            rule_tag: tag.into(),
            inbound_tag: vec!["in".into()],
            target_tag: Some(TargetTag::BalancingTag("pool".into())),
            ..Default::default()
        }],
        balancing_rule: vec![BalancingRule {
            tag: "pool".into(),
            outbound_selector: vec!["a".into(), "b".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    AddRuleRequest {
        config: Some(TypedMessage::pack(&config)),
        should_append: append,
    }
}

#[tokio::test]
async fn typed_rules_replace_append_remove_and_override_balancers() {
    let mut running = Running::start(Arc::new(MemoryBackend::default()).server()).await;
    let client = &mut running.api.routing;
    client.add_rule(rule("first", false)).await.unwrap();
    client.add_rule(rule("second", true)).await.unwrap();
    let list = client
        .list_rule(ListRuleRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.rules.len(), 2);
    assert_eq!(list.rules[1].rule_tag, "second");
    client
        .remove_rule(RemoveRuleRequest {
            rule_tag: "first".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        client
            .list_rule(ListRuleRequest {})
            .await
            .unwrap()
            .into_inner()
            .rules
            .len(),
        1
    );
    client.add_rule(rule("replacement", false)).await.unwrap();
    let list = client
        .list_rule(ListRuleRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        list.rules,
        [ListRuleItem {
            tag: String::new(),
            rule_tag: "replacement".into()
        }]
    );
    for target in ["b", ""] {
        client
            .override_balancer_target(OverrideBalancerTargetRequest {
                balancer_tag: "pool".into(),
                target: target.into(),
            })
            .await
            .unwrap();
        let info = client
            .get_balancer_info(GetBalancerInfoRequest { tag: "pool".into() })
            .await
            .unwrap()
            .into_inner()
            .balancer
            .unwrap();
        assert_eq!(info.r#override.unwrap().target, target);
        assert_eq!(info.principle_target.unwrap().tag, ["a", "b"]);
    }
    let missing = client
        .get_balancer_info(GetBalancerInfoRequest {
            tag: "missing".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::Unknown);
    assert_eq!(missing.message(), "app/router: cannot find tag");
    running.shutdown().await;
}

#[tokio::test]
async fn routing_projections_are_independent_and_shutdown_drains_a_live_stream() {
    let events = Arc::new(RoutingStatsChannel::new(RoutingStatsConfig {
        subscriber_limit: 2,
        blocking: true,
        ..Default::default()
    }));
    let mut running = Running::start(ApiServer {
        routing_stats: Some(events.clone()),
        ..Arc::new(MemoryBackend::default()).server()
    })
    .await;
    let client = &mut running.api.routing;
    client.add_rule(rule("one", false)).await.unwrap();
    client
        .override_balancer_target(OverrideBalancerTargetRequest {
            balancer_tag: "pool".into(),
            target: "b".into(),
        })
        .await
        .unwrap();
    let mut stream = client
        .subscribe_routing_stats(SubscribeRoutingStatsRequest {
            field_selectors: vec!["ip".into(), "user".into(), "outbound".into()],
        })
        .await
        .unwrap()
        .into_inner();
    let mut full = client
        .subscribe_routing_stats(SubscribeRoutingStatsRequest::default())
        .await
        .unwrap()
        .into_inner();
    let limited = client
        .subscribe_routing_stats(SubscribeRoutingStatsRequest::default())
        .await
        .unwrap_err();
    assert_eq!(limited.code(), Code::Unknown);
    assert_eq!(
        limited.message(),
        "app/stats: Number of subscribers has reached limit"
    );
    let context = RoutingContext {
        inbound_tag: "in".into(),
        outbound_tag: "forged".into(),
        outbound_group_tags: vec!["ignored".into()],
        local_i_ps: vec![vec![127, 0, 0, 1]],
        target_i_ps: vec![vec![0; 16]],
        user: "a@x".into(),
        user_level: 5,
        target_port: 443,
        vless_route: 6,
        ..Default::default()
    };
    let request = TestRouteRequest {
        routing_context: Some(context.clone()),
        field_selectors: vec!["port".into()],
        publish_result: true,
    };
    let result = client.test_route(request).await.unwrap().into_inner();
    assert_eq!(
        result,
        RoutingContext {
            target_port: 443,
            ..Default::default()
        }
    );
    let mut expected = RoutingContext {
        outbound_tag: "b".into(),
        outbound_group_tags: vec!["pool".into()],
        vless_route: 0,
        ..context
    };
    assert_eq!(
        timeout(LIMIT, full.message()).await.unwrap().unwrap(),
        Some(expected.clone())
    );
    expected.inbound_tag.clear();
    expected.target_port = 0;
    assert_eq!(
        timeout(LIMIT, stream.message()).await.unwrap().unwrap(),
        Some(expected)
    );
    drop(stream);
    timeout(LIMIT, async {
        while events.subscriber_count() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    running.shutdown().await;
    assert!(
        timeout(LIMIT, full.message())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(events.subscriber_count(), 0);
}

#[tokio::test]
async fn idle_subscriptions_expire_after_response_headers_and_release_the_receiver() {
    let events = Arc::new(RoutingStatsChannel::new(RoutingStatsConfig::default()));
    let mut running = Running::start(ApiServer {
        routing_stats: Some(events.clone()),
        ..Arc::new(MemoryBackend::default()).server()
    })
    .await;
    let mut req = running.api.request(SubscribeRoutingStatsRequest::default());
    req.set_timeout(Duration::from_millis(250));
    let mut stream = running
        .api
        .routing
        .subscribe_routing_stats(req)
        .await
        .unwrap()
        .into_inner();
    let err = timeout(LIMIT, stream.message()).await.unwrap().unwrap_err();
    assert_eq!(err.code(), Code::DeadlineExceeded);
    assert_eq!(events.subscriber_count(), 0);
    running.shutdown().await;
}

#[tokio::test]
async fn disabled_stream_missing_probe_and_typed_rule_errors() {
    let mut running = Running::start(Arc::new(MemoryBackend::default()).server()).await;
    let client = &mut running.api.routing;
    let error = client
        .subscribe_routing_stats(SubscribeRoutingStatsRequest::default())
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Unknown);
    assert_eq!(
        error.message(),
        "app/router/command: Routing statistics not enabled."
    );
    let error = client
        .test_route(TestRouteRequest::default())
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Unknown);
    assert_eq!(
        error.message(),
        "app/router/command: Invalid routing request."
    );
    for (config, message) in [
        (None, "proto: not found"),
        (
            Some(TypedMessage::pack(&RoutingContext::default())),
            "app/router: AddRule: config type error",
        ),
        (
            Some(TypedMessage {
                r#type: router::Config::full_name(),
                value: vec![0xff],
            }),
            "proto: cannot parse invalid wire-format data",
        ),
    ] {
        let error = client
            .add_rule(AddRuleRequest {
                config,
                should_append: false,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unknown);
        assert_eq!(error.message(), message);
    }
    assert_eq!(
        client
            .remove_rule(RemoveRuleRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::Unknown
    );
    assert_eq!(
        client
            .override_balancer_target(OverrideBalancerTargetRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::Unknown
    );
    running.shutdown().await;
}
