use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use xrustcore_geodata::{
    Cidr, Domain, GeoData, GeoIp, GeoIpDb, GeoIpList, GeoSite, GeoSiteDb, GeoSiteList, domain,
};
use xrustcore_net::{Address, Destination, Port, ProcessFinder, set_process_finder};
use xrustcore_router::{
    ConditionError, Conditions, RouteContext, Router, RouterConfig, RouterError, RuleConfig,
};
use xrustcore_session::{Content, Inbound, Outbound, SessionCtx, SessionMetadata};

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn rule(conditions: Conditions, tag: &str) -> RuleConfig {
    RuleConfig {
        conditions,
        outbound_tag: Some(tag.into()),
        ..RuleConfig::default()
    }
}

fn config(rules: Vec<RuleConfig>) -> RouterConfig {
    RouterConfig {
        outbounds: strings(&["default", "chosen", "other"]),
        rules,
        ..RouterConfig::default()
    }
}

fn router(conditions: Conditions) -> Router {
    Router::new(config(vec![rule(conditions, "chosen")]), None).unwrap()
}

fn check_target(router: &Router, destination: &str, expected: bool) {
    let target: Destination = destination.parse().unwrap();
    assert_eq!(
        router
            .match_route(&RouteContext::default().with_target(&target))
            .outbound_tag,
        if expected { "chosen" } else { "default" },
        "{destination}",
    );
}

#[test]
fn domains_use_label_boundaries_and_fold_the_input() {
    let router = router(Conditions {
        domain: strings(&[
            "full:EXACT.test",
            "domain:Suffix.test",
            "keyword:Piece",
            "Plain",
            r"regexp:^rx[0-9]+\.test$",
            r"regex:^another\.test$",
            "dotless:local",
        ]),
        ..Conditions::default()
    });
    for (name, expected) in [
        ("ExAcT.test", true),
        ("www.exact.test", false),
        ("exact.test.", false),
        ("suffix.test", true),
        ("www.SUFFIX.test", true),
        ("notsuffix.test", false),
        ("suffix.test.evil", false),
        ("aPIECEb.test", true),
        ("aPlainb.test", true),
        ("RX42.TEST", true),
        ("rx.test", false),
        ("ANOTHER.test", true),
        ("mylocalhost", true),
        ("localhost.test", false),
        ("192.0.2.1", false),
    ] {
        check_target(&router, &format!("tcp:{name}:443"), expected);
    }
}

#[test]
fn target_ips_support_exact_ips_cidrs_and_mapped_ipv4() {
    let router = router(Conditions {
        ip: strings(&[
            "192.0.2.11/24",
            "2001:db8:1::6/64",
            "203.0.113.8",
            "::ffff:198.51.100.0/120",
        ]),
        ..Conditions::default()
    });
    for (target, expected) in [
        ("tcp:192.0.2.255:1", true),
        ("tcp:192.0.3.0:1", false),
        ("tcp:[::ffff:192.0.2.66]:1", true),
        ("tcp:198.51.100.9:1", true),
        ("tcp:[2001:db8:1::abcd]:1", true),
        ("tcp:[2001:db8:2::1]:1", false),
        ("tcp:203.0.113.8:1", true),
        ("tcp:203.0.113.9:1", false),
        ("tcp:example.test:1", false),
    ] {
        check_target(&router, target, expected);
    }
    let target = "tcp:example.test:1".parse().unwrap();
    let resolved = [
        "198.18.0.1".parse().unwrap(),
        "2001:db8:1::1".parse().unwrap(),
    ];
    let context = RouteContext::default()
        .with_target(&target)
        .with_resolved_target_ips(&resolved);
    assert_eq!(router.match_route(&context).outbound_tag, "chosen");
}

#[test]
fn address_lists_match_any_per_field_and_all_fields_together() {
    let router = router(Conditions {
        source: strings(&["192.0.2.0/24", "203.0.113.0/24"]),
        local_ip: strings(&["2001:db8:1::/48"]),
        ip: strings(&["2001:db8:2::/48"]),
        ..Default::default()
    });
    let session_source = Inbound {
        source: Some("tcp:192.0.2.12:2".parse().unwrap()),
        local: Some("tcp:[2001:db8:1::1]:3".parse().unwrap()),
        ..Default::default()
    };
    let target: Destination = "tcp:[2001:db8:2::1]:4".parse().unwrap();
    let session = RouteContext {
        inbound: Some(&session_source),
        target: Some(&target),
        ..Default::default()
    };
    assert_eq!(router.match_route(&session).outbound_tag, "chosen");

    let parse = |ip: &str| ip.parse().unwrap();
    let source = [parse("2001:db8:9::1"), parse("::ffff:203.0.113.4")];
    let local = [parse("192.0.2.1"), parse("2001:db8:1::9")];
    let target = [parse("10.0.0.1"), parse("2001:db8:2::9")];
    let probe = RouteContext {
        source_ips: Some(&source),
        local_ips: Some(&local),
        resolved_target_ips: Some(&target),
        ..session
    };
    assert_eq!(router.match_route(&probe).outbound_tag, "chosen");
    for probe in [
        RouteContext {
            source_ips: Some(&source[..1]),
            ..probe
        },
        RouteContext {
            local_ips: Some(&local[..1]),
            ..probe
        },
        RouteContext {
            resolved_target_ips: Some(&[]),
            ..probe
        },
    ] {
        assert!(router.match_route(&probe).used_default);
    }
}

fn geodata() -> Arc<GeoData> {
    let cidr = Cidr {
        ip: vec![192, 0, 2, 0],
        prefix: 24,
    };
    Arc::new(GeoData::new(
        GeoIpDb::from_list(GeoIpList {
            entry: vec![
                GeoIp {
                    code: "EXAMPLE".into(),
                    cidr: vec![cidr.clone()],
                    reverse_match: false,
                },
                GeoIp {
                    code: "REVERSE".into(),
                    cidr: vec![cidr],
                    reverse_match: true,
                },
            ],
        })
        .unwrap(),
        GeoSiteDb::from_list(GeoSiteList {
            entry: vec![GeoSite {
                code: "EXAMPLE".into(),
                domain: vec![Domain {
                    r#type: domain::Type::Domain as i32,
                    value: "site.test".into(),
                    attribute: vec![],
                }],
            }],
        })
        .unwrap(),
    ))
}

#[test]
fn geoip_inversion_is_per_family_and_xors_the_database_flag() {
    for (value, member) in [
        ("geoip:example", true),
        ("geoip:!Example", false),
        ("!geoip:example", false),
        ("!geoip:!example", true),
        ("geoip:reverse", false),
        ("geoip:!reverse", true),
        ("!192.0.2.0/24", false),
    ] {
        let router = Router::new(
            config(vec![rule(
                Conditions {
                    ip: strings(&[value]),
                    ..Conditions::default()
                },
                "chosen",
            )]),
            Some(geodata()),
        )
        .unwrap();
        check_target(&router, "tcp:192.0.2.4:1", member);
        check_target(&router, "tcp:198.51.100.8:1", !member);
        check_target(&router, "tcp:[2001:db8::1]:1", false);
        check_target(&router, "tcp:site.test:1", false);
    }
}

#[test]
fn indexed_domain_runs_choose_first_rule_and_respect_boundaries() {
    use std::task::{Context, Poll, Waker};
    let rules = [
        "keyword:before",
        "full:X.test",
        "domain:sub.x.test",
        "domain:x.test",
        "full:x.test",
        "keyword:middle",
        "domain:other.test",
        "full:other.test",
        "full:last.test.",
        "domain:end.test",
        "keyword:after",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, pattern)| {
        rule(
            Conditions {
                domain: strings(&[pattern]),
                ..Default::default()
            },
            if i % 2 == 0 { "chosen" } else { "other" },
        )
    })
    .collect();
    let router = Router::new(config(rules), None).unwrap();
    let long = format!("{}.{}.sub.x.test", "a".repeat(60), "b".repeat(60));
    for (name, index) in [
        ("before.x.test", Some(0)),
        ("X.test", Some(1)),
        ("a.SUB.x.test", Some(2)),
        (long.as_str(), Some(2)),
        ("www.x.test", Some(3)),
        ("middle.other.test", Some(5)),
        ("other.test", Some(6)),
        ("last.test.", Some(8)),
        ("last.test", None),
        ("x.end.test", Some(9)),
        ("after.test", Some(10)),
        ("x.test.", None),
    ] {
        let target = format!("tcp:{name}:443").parse().unwrap();
        let context = RouteContext::default().with_target(&target);
        let route = router.match_route(&context);
        assert_eq!(route.rule_index, index, "{name}");
        assert_eq!(
            route.outbound_tag,
            match index {
                Some(i) if i % 2 == 0 => "chosen",
                Some(_) => "other",
                None => "default",
            }
        );
        let mut lookup = std::pin::pin!(
            router.match_route_on_demand(context, || async { panic!("unexpected DNS") })
        );
        let Poll::Ready(result) = lookup
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("literal rule lookup cannot block");
        };
        assert_eq!(result.rule_index, index);
    }
}

#[test]
fn ordered_domain_rules_keep_route_only_name_across_ip_resolution() {
    use std::task::{Context, Poll, Waker};

    let router = Router::new(
        config(vec![
            rule(
                Conditions {
                    domain: strings(&["geosite:!example"]),
                    ..Default::default()
                },
                "other",
            ),
            rule(
                Conditions {
                    ip: strings(&["geoip:example"]),
                    domain: strings(&["full:sub.site.test"]),
                    ..Default::default()
                },
                "chosen",
            ),
            rule(
                Conditions {
                    domain: strings(&["geosite:example"]),
                    ..Default::default()
                },
                "other",
            ),
        ]),
        Some(geodata()),
    )
    .unwrap();
    let outbound = Outbound {
        target: Some("tcp:dial.test:443".parse().unwrap()),
        route_target: Some("tcp:Sub.Site.TEST:443".parse().unwrap()),
        ..Default::default()
    };
    let context = RouteContext {
        outbound: Some(&outbound),
        ..Default::default()
    };
    assert_eq!(router.match_route(&context).rule_index, Some(2));
    let mut lookup = std::pin::pin!(router.match_route_on_demand(context, || async {
        Some(vec!["192.0.2.1".parse().unwrap()])
    }));
    let Poll::Ready(route) = lookup
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("resolver is immediately ready");
    };
    assert_eq!(route.rule_index, Some(1));
    assert_eq!(route.outbound_tag, "chosen");
}

#[test]
fn geosite_and_custom_domains_share_a_condition() {
    for (value, member) in [
        ("geosite:Example", true),
        ("geosite:!example", false),
        ("!geosite:example", false),
    ] {
        let router = Router::new(
            config(vec![rule(
                Conditions {
                    domain: strings(&[value, "full:other.test"]),
                    ..Conditions::default()
                },
                "chosen",
            )]),
            Some(geodata()),
        )
        .unwrap();
        check_target(&router, "tcp:Sub.Site.Test:1", member);
        check_target(&router, "tcp:foo.test:1", !member);
        check_target(&router, "tcp:other.test:1", true);
        check_target(&router, "tcp:192.0.2.1:1", false);
        let invalid = Destination {
            address: Address::Domain("invalid name".into()),
            .."tcp:valid.test:1".parse().unwrap()
        };
        assert!(
            router
                .match_route(&RouteContext::default().with_target(&invalid))
                .used_default
        );
    }
}

#[test]
fn missing_geo_codes_are_errors_even_when_inverted() {
    for conditions in [
        Conditions {
            ip: strings(&["geoip:!absent"]),
            ..Conditions::default()
        },
        Conditions {
            domain: strings(&["geosite:!absent"]),
            ..Conditions::default()
        },
    ] {
        for geo in [None, Some(geodata())] {
            assert!(matches!(
                Router::new(config(vec![rule(conditions.clone(), "chosen")]), geo),
                Err(RouterError::RuleCondition {
                    source: ConditionError::UnknownGeoCode { .. },
                    ..
                })
            ));
        }
    }
}

#[test]
fn port_lists_and_networks_match_inclusively() {
    let both_networks = router(Conditions {
        port: strings(&["53, 80-82", "65535"]),
        network: strings(&["TCP,udp"]),
        ..Conditions::default()
    });
    for (target, expected) in [
        ("udp:host:53", true),
        ("tcp:host:80", true),
        ("udp:host:82", true),
        ("tcp:host:83", false),
        ("tcp:host:65535", true),
        ("tcp:host:0", false),
    ] {
        check_target(&both_networks, target, expected);
    }
    let tcp = router(Conditions {
        port: strings(&["any"]),
        network: strings(&["tcp"]),
        ..Conditions::default()
    });
    check_target(&tcp, "tcp:host:0", true);
    check_target(&tcp, "tcp:host:65535", true);
    check_target(&tcp, "udp:host:53", false);
}

#[test]
fn session_metadata_conditions_are_anded_and_route_only_keeps_the_dial_ip() {
    let router = router(Conditions {
        inbound_tag: strings(&["admin", "proxy"]),
        domain: strings(&["domain:sniffed.test"]),
        ip: strings(&["203.0.113.0/24"]),
        network: strings(&["tcp"]),
        port: strings(&["443"]),
        source: strings(&["192.0.2.0/24"]),
        source_port: strings(&["1000-2000"]),
        user: strings(&["alice@example", r"regexp:^bob@"]),
        protocol: strings(&["http", "tls"]),
        attrs: BTreeMap::from([
            (":PATH".into(), strings(&["^/api", "^/v2"])),
            ("method".into(), strings(&["^GET$"])),
        ]),
        vless_route: strings(&["2-4"]),
        local_ip: strings(&["2001:db8::/32"]),
        local_port: strings(&["1080"]),
        ..Conditions::default()
    });
    let mut content = Content {
        protocol: "socks".into(),
        sniffed_protocol: Some("http/1.1".into()),
        ..Content::default()
    };
    content
        .attributes
        .insert(":Path", String::from("/v2/status"));
    content.attributes.insert("Method", String::from("GET"));
    let metadata = SessionMetadata {
        inbound: Some(Inbound {
            tag: "proxy".into(),
            source: Some("tcp:192.0.2.18:1000".parse().unwrap()),
            local: Some("tcp:[2001:db8::40]:1080".parse().unwrap()),
            vless_route: Some(Port::new(3)),
            ..Inbound::default()
        }),
        outbounds: vec![
            Outbound::default(),
            Outbound {
                original_target: Some("tcp:original.test:25".parse().unwrap()),
                target: Some("tcp:203.0.113.2:443".parse().unwrap()),
                route_target: Some("udp:sub.Sniffed.test:80".parse().unwrap()),
                ..Outbound::default()
            },
        ],
        content,
    };
    let session = SessionCtx::with_metadata(Default::default(), metadata);
    let matches = |user| {
        let metadata = session.metadata();
        !router
            .match_route(&RouteContext::from_metadata(&metadata).with_user(user))
            .used_default
    };
    assert!(matches("bob@example"));
    assert!(matches("alice@example"));
    assert!(!matches("Alice@example"));
    session
        .metadata_mut()
        .content
        .attributes
        .insert("Method", 123u32);
    assert!(!matches("bob@example"));
    session
        .metadata_mut()
        .content
        .attributes
        .insert("Method", String::from("GET"));
    session.metadata_mut().content.sniffed_protocol = None;
    assert!(!matches("bob@example"));
    session.metadata_mut().content.sniffed_protocol = Some("tls".into());
    assert!(matches("bob@example"));
    session.metadata_mut().inbound.as_mut().unwrap().vless_route = None;
    assert!(!matches("bob@example"));
}

#[test]
fn empty_string_lists_do_not_match_missing_metadata() {
    for conditions in [
        Conditions {
            inbound_tag: strings(&[""]),
            ..Conditions::default()
        },
        Conditions {
            protocol: strings(&[""]),
            ..Conditions::default()
        },
        Conditions {
            user: strings(&[""]),
            ..Conditions::default()
        },
        Conditions {
            attrs: BTreeMap::from([("key".into(), vec![])]),
            ..Conditions::default()
        },
    ] {
        let mut content = Content {
            protocol: "http".into(),
            ..Content::default()
        };
        content.attributes.insert("key", String::from("v"));
        let context = RouteContext {
            content: Some(&content),
            ..RouteContext::default()
        };
        let router = router(conditions);
        assert!(router.match_route(&context).used_default);
        assert!(router.match_route(&RouteContext::default()).used_default);
    }
}

#[test]
fn source_and_local_conditions_use_their_own_endpoints() {
    let router = router(Conditions {
        inbound_tag: strings(&["proxy"]),
        source: strings(&["192.0.2.0/24"]),
        source_port: strings(&["1000"]),
        local_ip: strings(&["198.51.100.0/24"]),
        local_port: strings(&["1080"]),
        ..Conditions::default()
    });
    for (tag, source, local, expected) in [
        ("proxy", "192.0.2.18:1000", "198.51.100.40:1080", true),
        ("other", "192.0.2.18:1000", "198.51.100.40:1080", false),
        ("proxy", "192.0.3.18:1000", "198.51.100.40:1080", false),
        ("proxy", "192.0.2.18:1001", "198.51.100.40:1080", false),
        ("proxy", "192.0.2.18:1000", "198.51.101.40:1080", false),
        ("proxy", "192.0.2.18:1000", "198.51.100.40:1081", false),
    ] {
        let inbound = Inbound {
            tag: tag.into(),
            source: Some(format!("tcp:{source}").parse().unwrap()),
            local: Some(format!("tcp:{local}").parse().unwrap()),
            ..Inbound::default()
        };
        let context = RouteContext {
            inbound: Some(&inbound),
            ..RouteContext::default()
        };
        assert_eq!(
            !router.match_route(&context).used_default,
            expected,
            "{inbound:?}"
        );
    }
}

#[test]
fn first_matching_rule_wins_and_default_can_be_explicit() {
    let conditions = Conditions {
        network: strings(&["tcp"]),
        ..Conditions::default()
    };
    let router = Router::new(
        RouterConfig {
            default_outbound: Some("other".into()),
            ..config(vec![
                rule(conditions.clone(), "chosen"),
                rule(conditions, "other"),
            ])
        },
        None,
    )
    .unwrap();
    let target = "tcp:example.test:1".parse().unwrap();
    let result = router.match_route(&RouteContext::default().with_target(&target));
    assert_eq!(result.outbound_tag, "chosen");
    assert_eq!(result.rule_index, Some(0));
    assert_eq!(result.balancer_tag, None);
    let result = router.match_route(&RouteContext::default());
    assert_eq!(result.outbound_tag, "other");
    assert_eq!(result.rule_index, None);
    assert!(result.used_default);
}

#[test]
fn malformed_rules_fail_at_compile_time() {
    let valid = Conditions {
        network: strings(&["tcp"]),
        ..Conditions::default()
    };
    for (outbound_tag, balancer_tag) in [
        (Some("chosen".into()), Some("other".into())),
        (None, None),
        (Some("".into()), None),
    ] {
        let rule = RuleConfig {
            conditions: valid.clone(),
            outbound_tag,
            balancer_tag,
        };
        assert!(matches!(
            Router::new(config(vec![rule]), None),
            Err(RouterError::RuleTarget { index: 0 })
        ));
    }
    assert!(matches!(
        Router::new(config(vec![rule(Conditions::default(), "chosen")]), None),
        Err(RouterError::RuleCondition {
            source: ConditionError::Empty,
            ..
        })
    ));

    for conditions in [
        Conditions {
            ip: strings(&["192.0.2.0/33"]),
            ..Conditions::default()
        },
        Conditions {
            ip: strings(&["no-ip/24"]),
            ..Conditions::default()
        },
        Conditions {
            source: strings(&["::/129"]),
            ..Conditions::default()
        },
        Conditions {
            local_ip: strings(&["192.0.2.0/"]),
            ..Conditions::default()
        },
        Conditions {
            domain: strings(&["regex:("]),
            ..Conditions::default()
        },
        Conditions {
            domain: strings(&["full:"]),
            ..Conditions::default()
        },
        Conditions {
            port: strings(&["65536"]),
            ..Conditions::default()
        },
        Conditions {
            vless_route: strings(&["9-2"]),
            ..Conditions::default()
        },
        Conditions {
            source_port: strings(&["any,wrong"]),
            ..Conditions::default()
        },
        Conditions {
            local_port: strings(&["10-"]),
            ..Conditions::default()
        },
        Conditions {
            network: strings(&["tcp,,udp"]),
            ..Conditions::default()
        },
        Conditions {
            user: strings(&["regexp:("]),
            ..Conditions::default()
        },
        Conditions {
            attrs: BTreeMap::from([("header".into(), strings(&["("]))]),
            ..Conditions::default()
        },
    ] {
        assert!(
            matches!(
                Router::new(config(vec![rule(conditions.clone(), "chosen")]), None),
                Err(RouterError::RuleCondition { index: 0, .. })
            ),
            "{conditions:?}"
        );
    }
}

type ProcessCall = (String, String, u16, String, u16);

static PROCESS_FINDER_LOCK: Mutex<()> = Mutex::new(());

struct RecordingUidFinder {
    uid: i64,
    calls: Mutex<Vec<ProcessCall>>,
}

impl ProcessFinder for RecordingUidFinder {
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
        self.uid
    }
}

struct ResetProcessFinder;

impl Drop for ResetProcessFinder {
    fn drop(&mut self) {
        set_process_finder(None, 0);
    }
}

#[test]
fn process_rule_matches_finder_result_with_effective_endpoints() {
    let _serial = PROCESS_FINDER_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let _reset = ResetProcessFinder;
    let finder = Arc::new(RecordingUidFinder {
        uid: 12345,
        calls: Mutex::new(Vec::new()),
    });
    set_process_finder(Some(finder.clone()), 0);

    let process_router = router(Conditions {
        process: strings(&["12345"]),
        ..Conditions::default()
    });
    let inbound = Inbound {
        source: Some("tcp:198.51.100.7:5555".parse().unwrap()),
        ..Inbound::default()
    };
    let target: Destination = "tcp:192.0.2.10:443".parse().unwrap();
    let outbound = Outbound {
        original_target: Some(target.clone()),
        target: Some("tcp:192.0.2.99:8443".parse().unwrap()),
        ..Outbound::default()
    };
    let context = RouteContext {
        inbound: Some(&inbound),
        outbound: Some(&outbound),
        ..RouteContext::default()
    }
    .with_target(&target);
    assert_eq!(process_router.match_route(&context).outbound_tag, "chosen");
    {
        let calls = finder.calls.lock().unwrap();
        assert_eq!(
            calls.as_slice(),
            [(
                "tcp".to_owned(),
                "198.51.100.7".to_owned(),
                5555,
                "192.0.2.10".to_owned(),
                443,
            )]
        );
    }

    // A source IP is mandatory; without it no process lookup is attempted.
    let missing_source = process_router.match_route(&RouteContext::default().with_target(&target));
    assert!(missing_source.used_default);
    assert_eq!(finder.calls.lock().unwrap().len(), 1);

    // Non-IP original targets cannot provide the concrete destination required
    // by the installed process finder.
    let domain_target: Destination = "tcp:example.test:80".parse().unwrap();
    let outbound = Outbound {
        original_target: Some(domain_target.clone()),
        ..Outbound::default()
    };
    let context = RouteContext {
        inbound: Some(&inbound),
        outbound: Some(&outbound),
        ..RouteContext::default()
    };
    assert!(process_router.match_route(&context).used_default);
    assert_eq!(finder.calls.lock().unwrap().len(), 1);

    // UDP targets reach the finder with the "udp" network name.
    let udp_target: Destination = "udp:192.0.2.10:53".parse().unwrap();
    let outbound = Outbound {
        original_target: Some(udp_target.clone()),
        ..Outbound::default()
    };
    let context = RouteContext {
        inbound: Some(&inbound),
        outbound: Some(&outbound),
        ..RouteContext::default()
    };
    assert_eq!(process_router.match_route(&context).outbound_tag, "chosen");
    assert_eq!(finder.calls.lock().unwrap().last().unwrap().0, "udp");

    // A different configured process name does not match this UID.
    let other_router = router(Conditions {
        process: strings(&["not-this"]),
        ..Conditions::default()
    });
    assert!(other_router.match_route(&context).used_default);
}

#[test]
fn user_level_and_local_os_conditions_match_go_semantics() {
    let target: Destination = "tcp:example.test:443".parse().unwrap();
    let context = |level| {
        RouteContext::default()
            .with_target(&target)
            .with_user_level(level)
    };

    let ranged = router(Conditions {
        user_level: Some(strings(&["1-3"])),
        ..Conditions::default()
    });
    for (level, expected) in [(0, false), (1, true), (3, true), (4, false)] {
        assert_eq!(
            ranged.match_route(&context(level)).outbound_tag,
            if expected { "chosen" } else { "default" },
            "level {level}"
        );
    }

    // Go UserLevelMatcher treats an explicit zero (or an empty list) as match-all.
    let zero = router(Conditions {
        user_level: Some(strings(&["0", "5"])),
        ..Conditions::default()
    });
    assert_eq!(zero.match_route(&context(9)).outbound_tag, "chosen");
    let empty = router(Conditions {
        user_level: Some(Vec::new()),
        ..Conditions::default()
    });
    assert_eq!(empty.match_route(&context(9)).outbound_tag, "chosen");

    let current = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    };
    let local = router(Conditions {
        local_os: strings(&["not-this-os", &current.to_uppercase()]),
        ..Conditions::default()
    });
    assert_eq!(local.match_route(&context(0)).outbound_tag, "chosen");
    let wrong = router(Conditions {
        local_os: strings(&["not-this-os"]),
        ..Conditions::default()
    });
    assert_eq!(wrong.match_route(&context(0)).outbound_tag, "default");
}

#[test]
fn process_rule_needs_non_empty_condition_or_other_fields() {
    assert!(matches!(
        Router::new(
            config(vec![rule(
                Conditions {
                    process: vec![],
                    ..Conditions::default()
                },
                "chosen"
            )]),
            None
        ),
        Err(RouterError::RuleCondition {
            source: ConditionError::Empty,
            ..
        })
    ));
}
