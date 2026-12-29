use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use xrustcore_router::{
    BalancerConfig, Conditions, HealthSnapshot, LeastLoadConfig, OutboundHealth, RouteContext,
    Router, RouterConfig, RouterError, RuleConfig, Strategy, StrategyCost,
};

fn config(strategy: Strategy, selector: &[&str], fallback: Option<&str>) -> RouterConfig {
    let conditions = Conditions {
        network: vec!["tcp".into()],
        ..Conditions::default()
    };
    RouterConfig {
        outbounds: ["default", "b", "a", "backup"].map(String::from).to_vec(),
        balancers: vec![BalancerConfig {
            tag: "pool".into(),
            selector: selector.iter().map(|tag| (*tag).into()).collect(),
            fallback_tag: fallback.map(String::from),
            strategy,
            ..BalancerConfig::default()
        }],
        rules: vec![
            RuleConfig {
                conditions: conditions.clone(),
                balancer_tag: Some("pool".into()),
                ..RuleConfig::default()
            },
            RuleConfig {
                conditions,
                outbound_tag: Some("backup".into()),
                ..RuleConfig::default()
            },
        ],
        ..RouterConfig::default()
    }
}

fn health(rtt_ms: u64, deviation_ms: u64, failures: u64) -> OutboundHealth {
    OutboundHealth {
        alive: true,
        rtt: Some(Duration::from_millis(rtt_ms)),
        deviation: Some(Duration::from_millis(deviation_ms)),
        failures,
        samples: 0,
    }
}

#[test]
fn random_is_unweighted_and_uses_eligible_candidates() {
    let router = Router::new(
        config(Strategy::Random, &["a", "b", "a"], Some("backup")),
        None,
    )
    .unwrap();
    let balancer = router.balancer("pool").unwrap();
    assert_eq!(balancer.candidates(), ["a", "b"]);
    fastrand::seed(123);
    let count_a = (0..4096)
        .filter(|_| balancer.pick(None) == Some("a"))
        .count();
    assert!((1900..2200).contains(&count_a), "{count_a}");

    let mut snapshot = HealthSnapshot::from([("a".into(), OutboundHealth::default())]);
    assert_eq!(balancer.pick(Some(&snapshot)), Some("b"));
    snapshot.insert("b".into(), OutboundHealth::default());
    assert_eq!(balancer.pick(Some(&snapshot)), Some("backup"));
}

#[test]
fn round_robin_cycles_and_skips_dead_candidates_when_fallback_is_configured() {
    let router = Router::new(
        config(Strategy::RoundRobin, &["b", "a"], Some("backup")),
        None,
    )
    .unwrap();
    let dest = "tcp:example.test:443".parse().unwrap();
    let context = RouteContext::default().with_target(&dest);
    for tag in ["b", "a", "b", "a"] {
        let result = router.match_route(&context);
        assert_eq!(result.outbound_tag, tag);
        assert_eq!(result.balancer_tag, Some("pool"));
        assert_eq!(result.rule_index, Some(0));
        assert!(!result.used_default);
    }
    let snapshot = HealthSnapshot::from([("b".into(), OutboundHealth::default())]);
    assert_eq!(
        router
            .match_route_with_health(&context, Some(&snapshot))
            .outbound_tag,
        "a"
    );

    let unfiltered = Router::new(config(Strategy::RoundRobin, &["b", "a"], None), None).unwrap();
    assert_eq!(
        unfiltered
            .match_route_with_health(&context, Some(&snapshot))
            .outbound_tag,
        "b"
    );
}

#[test]
fn least_ping_requires_live_measured_candidates_and_uses_minimum_rtt() {
    let router = Router::new(
        config(Strategy::LeastPing, &["b", "a"], Some("backup")),
        None,
    )
    .unwrap();
    let balancer = router.balancer("pool").unwrap();
    let mut snapshot = HealthSnapshot::from([
        ("a".into(), health(10, 4, 0)),
        ("b".into(), health(20, 1, 0)),
        ("default".into(), health(1, 1, 0)),
    ]);
    assert_eq!(balancer.pick(Some(&snapshot)), Some("a"));
    snapshot.insert("b".into(), health(10, 1, 0));
    assert_eq!(balancer.pick(Some(&snapshot)), Some("b"));
    snapshot.get_mut("a").unwrap().alive = false;
    snapshot.get_mut("b").unwrap().rtt = None;
    assert_eq!(balancer.pick(Some(&snapshot)), Some("backup"));
    assert_eq!(balancer.pick(None), Some("backup"));
}

#[test]
fn least_load_ranks_deviation_then_rtt_then_failures() {
    let router = Router::new(
        config(Strategy::LeastLoad, &["b", "a"], Some("backup")),
        None,
    )
    .unwrap();
    let balancer = router.balancer("pool").unwrap();
    let mut snapshot = HealthSnapshot::from([
        ("a".into(), health(20, 1, 4)),
        ("b".into(), health(10, 3, 0)),
    ]);
    assert_eq!(balancer.pick(Some(&snapshot)), Some("a"));
    snapshot.get_mut("b").unwrap().deviation = Some(Duration::from_millis(1));
    assert_eq!(balancer.pick(Some(&snapshot)), Some("b"));
    snapshot.insert("b".into(), health(20, 1, 6));
    assert_eq!(balancer.pick(Some(&snapshot)), Some("a"));
    snapshot.get_mut("a").unwrap().alive = false;
    snapshot.get_mut("b").unwrap().deviation = None;
    assert_eq!(balancer.pick(Some(&snapshot)), Some("b"));
    snapshot.clear();
    assert_eq!(balancer.pick(Some(&snapshot)), Some("backup"));
}

#[test]
fn least_load_applies_cost_baselines_tolerance_and_expected_count() {
    let ms = Duration::from_millis;
    let mut config = config(Strategy::LeastLoad, &["a", "b"], Some("backup"));
    config.balancers[0].least_load = LeastLoadConfig {
        costs: vec![StrategyCost {
            pattern: "^a$".into(),
            regexp: true,
            value: 9.0,
        }],
        baselines: vec![ms(4)],
        max_rtt: Some(ms(50)),
        tolerance: 0.3,
        ..LeastLoadConfig::default()
    };
    let mut snapshot = HealthSnapshot::from([
        ("a".into(), health(10, 2, 0)),
        ("b".into(), health(20, 3, 0)),
    ]);
    let router = Router::new(config.clone(), None).unwrap();
    let balancer = router.balancer("pool").unwrap();
    assert_eq!(balancer.pick(Some(&snapshot)), Some("b"));
    let b = snapshot.get_mut("b").unwrap();
    b.failures = 1;
    b.samples = 2;
    assert_eq!(balancer.pick(Some(&snapshot)), Some("backup"));

    config.balancers[0].least_load.expected = 1;
    let router = Router::new(config, None).unwrap();
    let balancer = router.balancer("pool").unwrap();
    assert_eq!(balancer.pick(Some(&snapshot)), Some("a"));
    snapshot.get_mut("a").unwrap().rtt = Some(ms(50));
    assert_eq!(balancer.pick(Some(&snapshot)), Some("backup"));
}

#[test]
fn empty_groups_use_fallback_or_router_default_without_resuming_rules() {
    let dest = "tcp:example.test:443".parse().unwrap();
    let context = RouteContext::default().with_target(&dest);
    for strategy in [
        Strategy::Random,
        Strategy::RoundRobin,
        Strategy::LeastPing,
        Strategy::LeastLoad,
    ] {
        for fallback in [None, Some("backup")] {
            let router = Router::new(config(strategy, &[], fallback), None).unwrap();
            let result = router.match_route(&context);
            assert_eq!(result.outbound_tag, fallback.unwrap_or("default"));
            assert_eq!(result.used_default, fallback.is_none());
            assert_eq!(result.balancer_tag, Some("pool"));
            assert_eq!(result.rule_index, Some(0));
        }
    }
}

#[test]
fn router_rejects_unknown_duplicate_or_nested_tags() {
    let base = config(Strategy::Random, &["a"], None);
    for malformed in [
        config(Strategy::Random, &["unknown"], None),
        config(Strategy::Random, &["pool"], None),
        config(Strategy::Random, &["a"], Some("unknown")),
        RouterConfig {
            default_outbound: Some("unknown".into()),
            ..base.clone()
        },
    ] {
        assert!(matches!(
            Router::new(malformed, None),
            Err(RouterError::UnknownOutbound { .. })
        ));
    }
    let mut malformed = base.clone();
    malformed.rules[1].outbound_tag = Some("unknown".into());
    assert!(matches!(
        Router::new(malformed, None),
        Err(RouterError::UnknownOutbound { .. })
    ));
    let mut malformed = base.clone();
    malformed.rules[0].balancer_tag = Some("unknown".into());
    assert!(matches!(
        Router::new(malformed, None),
        Err(RouterError::UnknownBalancer { .. })
    ));
    let mut malformed = base.clone();
    malformed.balancers.push(malformed.balancers[0].clone());
    assert!(matches!(
        Router::new(malformed, None),
        Err(RouterError::DuplicateTag {
            kind: "balancer",
            ..
        })
    ));
    let mut malformed = base;
    malformed.outbounds.push("a".into());
    assert!(matches!(
        Router::new(malformed, None),
        Err(RouterError::DuplicateTag {
            kind: "outbound",
            ..
        })
    ));
    assert!(matches!(
        Router::new(RouterConfig::default(), None),
        Err(RouterError::NoOutbounds)
    ));

    assert_eq!(Strategy::from_str("").unwrap(), Strategy::Random);
    assert_eq!(
        Strategy::from_str("roundRobin").unwrap(),
        Strategy::RoundRobin
    );
    assert_eq!(
        Strategy::from_str("leastPing").unwrap(),
        Strategy::LeastPing
    );
    assert_eq!(
        Strategy::from_str("leastLoad").unwrap(),
        Strategy::LeastLoad
    );
    assert!(matches!(
        Strategy::from_str("unknown"),
        Err(RouterError::UnknownStrategy(_))
    ));
}

#[test]
fn shared_router_keeps_one_round_robin_cursor() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Router>();
    let router =
        Arc::new(Router::new(config(Strategy::RoundRobin, &["a", "b"], None), None).unwrap());
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let router = Arc::clone(&router);
            std::thread::spawn(move || {
                let dest = "tcp:example.test:443".parse().unwrap();
                let context = RouteContext::default().with_target(&dest);
                (0..101)
                    .filter(|_| router.match_route(&context).outbound_tag == "a")
                    .count()
            })
        })
        .collect();
    assert_eq!(
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum::<usize>(),
        404
    );
}
