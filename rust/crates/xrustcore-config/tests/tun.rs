use serde_json::{Value, json};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_proto::xray::proxy::tun;

fn build(settings: Value) -> Result<xrustcore_proto::xray::core::Config, String> {
    build_config(&ConfigValue::Json(json!({
        "inbounds": [{"tag": "tun", "protocol": "tun", "settings": settings}],
        "outbounds": [{"protocol": "freedom"}]
    })))
    .map_err(|error| error.to_string())
}

fn tun_config(settings: Value) -> tun::Config {
    let config = build(settings).unwrap();
    config.inbound[0]
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack::<tun::Config>()
        .unwrap()
}

#[test]
fn schema_builds_defaults_and_all_go_fields() {
    let minimal = tun_config(json!({}));
    assert!(minimal.name.starts_with("utun"));
    assert!(minimal.name.len() <= 15);
    assert_eq!(minimal.desc, "Wintun");
    assert_eq!(minimal.mtu, 1500);
    assert_eq!(minimal.auto_outbounds_interface, "");
    assert!(minimal.gateway.is_empty());
    assert!(minimal.dns.is_empty());
    assert_eq!(minimal.user_level, 0);

    let full = tun_config(json!({
        "name": "tun0",
        "desc": "Test adapter",
        "guid": "B0CB4AE7-20BB-4EF9-87C1-CAFD33327AF9",
        "mtu": 1400,
        "gateway": ["192.0.2.1/24", "2001:db8::1/64"],
        "dns": ["192.0.2.53", "2001:db8::53"],
        "userLevel": 7,
        "autoSystemRoutingTable": ["198.51.100.0/24", "2001:db8:1::/48"],
        "autoOutboundsInterface": "eth0",
        "autoSystemDnsToGateway": true,
        "autoSystemWfpBlockLeak": ["DNS", "UDP/853"],
    }));
    assert_eq!(full.name, "tun0");
    assert_eq!(full.desc, "Test adapter");
    assert_eq!(full.guid, "b0cb4ae7-20bb-4ef9-87c1-cafd33327af9");
    assert_eq!(full.mtu, 1400);
    assert_eq!(full.gateway, ["192.0.2.1/24", "2001:db8::1/64"]);
    assert_eq!(full.dns, ["192.0.2.53", "2001:db8::53"]);
    assert_eq!(full.user_level, 7);
    assert_eq!(
        full.auto_system_routing_table,
        ["198.51.100.0/24", "2001:db8:1::/48"]
    );
    assert_eq!(full.auto_outbounds_interface, "eth0");
    assert!(full.auto_system_dns_to_gateway);
    assert_eq!(
        full.auto_system_wfp_block_leak,
        ["53", "853", "windnsclient", "udp/853"]
    );

    // autoSystemRoutingTable defaults autoOutboundsInterface to "auto".
    let routed = tun_config(json!({
        "name": "tun1",
        "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"]
    }));
    assert_eq!(routed.auto_outbounds_interface, "auto");
    assert_eq!(routed.auto_system_routing_table, ["0.0.0.0/0", "::/0"]);

    // Explicit null/absent port and listen are accepted for TUN.
    let with_port = build(json!({"name": "tun2"})).unwrap();
    let receiver: xrustcore_proto::xray::app::proxyman::ReceiverConfig = with_port.inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    assert!(receiver.port_list.is_none());
    assert!(receiver.listen.is_none());
}

#[test]
fn schema_rejects_invalid_tun_settings_before_start() {
    for (label, settings) in [
        ("mtu below IPv4 minimum", json!({"mtu": 67})),
        ("mtu above maximum", json!({"mtu": 65536})),
        ("gateway without prefix", json!({"gateway": ["10.0.0.1"]})),
        (
            "gateway prefix too long",
            json!({"gateway": ["10.0.0.1/33"]}),
        ),
        (
            "gateway invalid address",
            json!({"gateway": ["not-an-ip/24"]}),
        ),
        (
            "gateway IPv6 prefix too long",
            json!({"gateway": ["2001:db8::1/129"]}),
        ),
        ("gateway loopback", json!({"gateway": ["127.0.0.1/8"]})),
        ("gateway unspecified", json!({"gateway": ["0.0.0.0/24"]})),
        ("gateway zero prefix", json!({"gateway": ["10.0.0.1/0"]})),
        ("gateway multicast", json!({"gateway": ["224.0.0.1/24"]})),
        (
            "duplicate gateway address",
            json!({"gateway": ["10.0.0.1/24", "10.0.0.1/25"]}),
        ),
        ("dns domain", json!({"dns": ["dns.example"]})),
        ("dns CIDR", json!({"dns": ["1.1.1.1/32"]})),
        ("empty DNS entry", json!({"dns": [""]})),
        (
            "auto route invalid",
            json!({"autoSystemRoutingTable": ["10.0.0.0"]}),
        ),
        (
            "auto route prefix too long",
            json!({"autoSystemRoutingTable": ["10.0.0.0/33"]}),
        ),
        #[cfg(not(windows))]
        ("name with whitespace", json!({"name": "tun 0"})),
        #[cfg(not(windows))]
        ("name too long", json!({"name": "tun0123456789abcd"})),
        #[cfg(not(windows))]
        (
            "auto outbound interface with whitespace",
            json!({"autoOutboundsInterface": "eth 0"}),
        ),
        ("guid invalid", json!({"guid": "not-a-guid"})),
        (
            "invalid wfp leak port",
            json!({"autoSystemWfpBlockLeak": ["tcp/0"]}),
        ),
        ("settings not object", json!("tun")),
        ("mtu wrong type", json!({"mtu": "1500"})),
        ("gateway not list", json!({"gateway": "10.0.0.1/24"})),
        ("dns not list", json!({"dns": "1.1.1.1"})),
        ("userLevel negative", json!({"userLevel": -1})),
    ] {
        assert!(
            build(settings.clone()).is_err(),
            "{label}: settings {settings} were accepted"
        );
    }
}

#[test]
fn leak_expansion_masks_prefixes_preserves_order_and_rejects_bad_rules() {
    let settings = |values: Value| {
        json!({
            "autoSystemRoutingTable":["0.0.0.0/0"],
            "dns":["192.0.2.1"],
            "autoSystemWfpBlockLeak":values
        })
    };
    let config = tun_config(settings(json!([
        "10.1.2.3/8:AllExceptLAN",
        "10.0.0.0/8:DNS",
        "10.1.1.1/8:0053",
        "[2001:DB8::1/32]:UDP/0001-20",
        "TCP/1-65535",
        "1-65535",
        "icmp",
        "MiSConfigTUN"
    ])));
    assert_eq!(
        config.auto_system_wfp_block_leak,
        [
            "10.0.0.0/8:allexceptlan",
            "10.0.0.0/8:53",
            "10.0.0.0/8:853",
            "10.0.0.0/8:windnsclient",
            "[2001:db8::/32]:udp/1-20",
            "tcp",
            "1-65535",
            "icmp",
            "misconfigtun"
        ]
    );
    for bad in [
        "+53",
        "tcp/+53",
        "udp/20-10",
        "udp/0",
        "65536",
        "tcp/53/1",
        "icmp/8",
        " dns",
        "1.1.1.1:53",
        "[::ffff:1.1.1.1/120]:all",
        "[1.1.1.0/24]:53",
        "::/0:all",
        "[::/129]:udp",
        "[::/0]:20-10",
    ] {
        assert!(build(settings(json!([bad]))).is_err(), "{bad}");
    }
}

#[cfg(windows)]
#[test]
fn windows_requires_routes_and_explicit_dns_for_dns_blocks() {
    assert!(build(json!({"autoSystemWfpBlockLeak":["icmp"]})).is_err());
    for leak in [
        "dns",
        "windnsclient",
        "tcp/50-60",
        "all",
        "allexceptlan",
        "[::/0]:udp",
    ] {
        assert!(
            build(json!({"autoSystemRoutingTable":["::/0"],"autoSystemWfpBlockLeak":[leak]}))
                .is_err()
        );
    }
    assert!(
        build(
            json!({"autoOutboundsInterface":"Ethernet 2","autoSystemRoutingTable":["::/0"],
        "autoSystemDnsToGateway":true,"autoSystemWfpBlockLeak":["misconfigtun","udp/54-60"]})
        )
        .is_ok()
    );
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn auto_system_dns_to_gateway_requires_gateway() {
    assert!(build(json!({"name": "tun0", "autoSystemDnsToGateway": true})).is_err());
    assert!(
        build(json!({
            "name": "tun0",
            "gateway": ["192.0.2.1/24"],
            "autoSystemDnsToGateway": true
        }))
        .is_ok()
    );
}
