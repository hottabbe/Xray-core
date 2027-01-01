use std::path::Path;

use serde_json::{Value, json};
use xrustcore_config::{
    ConfigError, ConfigValue, FormatArg, LoadOptions, RawProtobuf, build_config,
    build_config_with_env, dump_config, load_file,
};
use xrustcore_proto::{
    Message, Name, TypedMessage,
    xray::{
        app::{
            commander, dns, log, policy,
            proxyman::{ReceiverConfig, SenderConfig},
            router,
        },
        common::{
            log::Severity,
            net::{Network, ip_or_domain::Address},
        },
        core::Config,
        proxy::{freedom, shadowsocks, shadowsocks_2022, socks, tun, vless},
        transport::internet::{
            DomainStrategy, chimera,
            finalmask::{fragment, mkcp, noise, proxyprotocol},
            headers::http,
            httpupgrade, kcp, raw, reality, splithttp, tls, websocket,
        },
    },
};

fn fixture(name: &str) -> ConfigValue {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/configs")
        .join(name);
    load_file(path, FormatArg::Auto, &LoadOptions::default()).unwrap()
}

fn build(raw: Value) -> Config {
    build_config(&ConfigValue::Json(raw)).unwrap()
}

fn unpack<T: Name + Default>(message: &Option<TypedMessage>) -> T {
    message.as_ref().unwrap().unpack().unwrap()
}

fn sender(config: &Config, i: usize) -> SenderConfig {
    unpack(&config.outbound[i].sender_settings)
}

#[test]
fn quic_debug_is_an_instance_side_effect_not_a_wire_field() {
    let make = |debug| {
        ConfigValue::Json(json!({
            "outbounds":[
                {"protocol":"freedom","streamSettings":{"network":"xhttp","xhttpSettings":{
                    "downloadSettings":{"network":"xhttp","address":"localhost","port":443,
                        "finalmask":{"quicParams":{"debug":debug}}}
                }}},
                {"protocol":"freedom","streamSettings":{"finalmask":{"quicParams":{"debug":false}}}}
            ]
        }))
    };
    let enabled = build_config_with_env(&make(true)).unwrap();
    let disabled = build_config_with_env(&make(false)).unwrap();
    assert_eq!(enabled.config, disabled.config);
    for key in ["HYSTERIA_BBR_DEBUG", "HYSTERIA_BRUTAL_DEBUG"] {
        assert_eq!(enabled.platform_env().get(key), Some("true"));
        assert!(!disabled.env.contains_key(key));
    }
}

#[test]
fn unrelated_proxy_fields_survive_dump_but_do_not_change_built_handlers() {
    for protocol in ["http", "socks"] {
        let mut raw = json!({"outbounds":[{"protocol":protocol,
            "settings":{"address":"localhost","port":1080}}]});
        let expected = build(raw.clone());
        raw["outbounds"][0]["settings"] = json!({
            "address":"localhost","port":1080,"server":{},"pass":"ignored",
            "reverse":true,"clients":[{"reverse":{}}],"extension":{"value":true}
        });
        assert_eq!(build(raw.clone()), expected);
        assert_eq!(
            dump_config(&ConfigValue::Json(raw.clone())).unwrap()["outbounds"][0]["settings"],
            raw["outbounds"][0]["settings"]
        );
    }
}

#[test]
fn minimal_config_has_go_startup_order_and_default_logging() {
    let config = build(json!({"futureOption": 1}));
    assert_eq!(
        config
            .app
            .iter()
            .map(|m| m.r#type.as_str())
            .collect::<Vec<_>>(),
        [
            "xray.app.log.Config",
            "xray.app.dispatcher.Config",
            "xray.app.proxyman.OutboundConfig",
            "xray.app.proxyman.InboundConfig",
        ]
    );
    assert!(config.inbound.is_empty() && config.outbound.is_empty());
    let log = config.app[0].unpack::<log::Config>().unwrap();
    assert_eq!(log.access_log_type(), log::LogType::None);
    assert_eq!(log.error_log_type(), log::LogType::Console);
    assert_eq!(log.error_log_level(), Severity::Warning);
    let explicit = build(json!({"log":{}})).app[0]
        .unpack::<log::Config>()
        .unwrap();
    assert_eq!(explicit.access_log_type(), log::LogType::Console);
}

#[test]
fn fake_dns_precedes_logger_and_inbound_manager_is_last() {
    let mut raw = fixture("apps.jsonc");
    let obj = raw.as_json_mut().unwrap();
    obj["version"] = json!({"min":"1.0.0"});
    obj["burstObservatory"] = json!({"pingConfig":{"interval":"1m30s"}});
    let config = build_config(&raw).unwrap();
    let apps = config.app;
    assert_eq!(
        apps.iter().map(|m| m.r#type.as_str()).collect::<Vec<_>>(),
        [
            "xray.app.dns.fakedns.FakeDnsPoolMulti",
            "xray.app.log.Config",
            "xray.app.dispatcher.Config",
            "xray.app.proxyman.OutboundConfig",
            "xray.app.commander.Config",
            "xray.app.metrics.Config",
            "xray.app.stats.Config",
            "xray.app.router.Config",
            "xray.app.dns.Config",
            "xray.app.policy.Config",
            "xray.core.app.observatory.Config",
            "xray.core.app.observatory.burst.Config",
            "xray.app.version.Config",
            "xray.app.geodata.Config",
            "xray.app.proxyman.InboundConfig",
        ]
    );
    let fake = apps[0].unpack::<dns::fakedns::FakeDnsPoolMulti>().unwrap();
    assert_eq!(fake.pools[0].lru_size, 256);
    let api = apps[4].unpack::<commander::Config>().unwrap();
    assert_eq!(api.service[1].r#type, "xray.app.stats.command.Config");
    let router = apps[7].unpack::<router::Config>().unwrap();
    assert_eq!(
        (router.rule[0].domain.len(), router.rule[0].ip.len()),
        (1, 1)
    );
    let dns = apps[8].unpack::<dns::Config>().unwrap();
    assert_eq!(dns.name_server[1].policy_id, dns.name_server[0].policy_id);
    let policy = apps[9].unpack::<policy::Config>().unwrap();
    assert_eq!(
        policy.level[&0]
            .timeout
            .as_ref()
            .unwrap()
            .connection_idle
            .unwrap()
            .value,
        120
    );
}

#[test]
fn fake_dns_single_pool_and_dns_defaults_match_go() {
    let config = build(json!({
        "fakeDns": {"ipPool": "240.0.0.0/12", "poolSize": 64}
    }));
    let fake = config.app[0]
        .unpack::<dns::fakedns::FakeDnsPoolMulti>()
        .unwrap();
    assert_eq!(fake.pools.len(), 1);
    assert_eq!(fake.pools[0].ip_pool, "240.0.0.0/12");
    assert_eq!(fake.pools[0].lru_size, 64);

    let default_dual = build(json!({"dns": {"servers": ["fakedns"]}}));
    let fake = default_dual
        .app
        .iter()
        .find(|m| m.r#type == "xray.app.dns.fakedns.FakeDnsPoolMulti")
        .unwrap()
        .unpack::<dns::fakedns::FakeDnsPoolMulti>()
        .unwrap();
    assert_eq!(
        fake.pools
            .iter()
            .map(|p| (p.ip_pool.as_str(), p.lru_size))
            .collect::<Vec<_>>(),
        [("198.18.0.0/15", 32768), ("2001:2::/48", 32768),]
    );

    for (strategy, pool, lru) in [
        ("UseIPv4", "198.18.0.0/15", 65535),
        ("UseIP6", "2001:2::/48", 65535),
    ] {
        let config = build(json!({
            "dns": {"servers": ["fakedns"], "queryStrategy": strategy}
        }));
        let fake = config
            .app
            .iter()
            .find(|m| m.r#type == "xray.app.dns.fakedns.FakeDnsPoolMulti")
            .unwrap()
            .unpack::<dns::fakedns::FakeDnsPoolMulti>()
            .unwrap();
        assert_eq!(fake.pools.len(), 1);
        assert_eq!(fake.pools[0].ip_pool, pool);
        assert_eq!(fake.pools[0].lru_size, lru);
    }
}

#[test]
fn environment_is_instance_local_and_available_when_decoding_settings() {
    let before = std::env::var_os("XRUSTCORE_TEST_HOST");
    let raw = ConfigValue::Json(json!({
        "env":{"XRUSTCORE_TEST_HOST":"192.0.2.1","xray.hray.dial.fast":"true","XRAY_HRAY_WARM_REFILL":"false"},
        "outbounds":[{"protocol":"socks","settings":{"address":"env:XRUSTCORE_TEST_HOST","port":1080}}]
    }));
    let built = build_config_with_env(&raw).unwrap();
    assert_eq!(built.env["XRUSTCORE_TEST_HOST"], "192.0.2.1");
    assert_eq!(
        built.platform_env().get("xray.hray.dial.fast"),
        Some("true")
    );
    assert_eq!(
        built.platform_env().get("XRAY_HRAY_WARM_REFILL"),
        Some("false")
    );
    let socks: socks::ClientConfig = unpack(&built.config.outbound[0].proxy_settings);
    assert_eq!(
        socks.server.unwrap().address.unwrap().address,
        Some(Address::Ip(vec![192, 0, 2, 1]))
    );
    assert_eq!(std::env::var_os("XRUSTCORE_TEST_HOST"), before);
    for (name, value) in [("", "x"), ("a=b", "x"), ("key", "bad\0value")] {
        let bad = ConfigValue::Json(json!({"env":{(name):value}}));
        assert!(
            build_config(&bad)
                .unwrap_err()
                .to_string()
                .contains("environment")
        );
    }
}

#[test]
fn hray_resume_only_keeps_yandex_and_native_multiplex() {
    let raw = fixture("hray-route12.json");
    let config = build_config(&raw).unwrap();
    let stream = sender(&config, 0).stream_settings.unwrap();
    assert_eq!(stream.protocol_name, "chimera");
    assert_eq!(stream.security_type, tls::Config::full_name());
    let tls = stream.security_settings[0].unpack::<tls::Config>().unwrap();
    assert_eq!(tls.fingerprint, "yandex");
    assert!(tls.enable_session_resumption);
    let chimera: chimera::Config = unpack(&stream.transport_settings[0].settings);
    let route = chimera.route12.unwrap();
    assert_eq!(
        (
            route.bootstrap_port,
            route.ticket_max_uses,
            route.ticket_max_age_seconds
        ),
        (8443, 4, 300)
    );
    assert!(route.require_same_name);
    let proxy: vless::outbound::Config = unpack(&config.outbound[0].proxy_settings);
    let mux = proxy.multiplex.unwrap();
    assert!(mux.hray_no_udp_mux);
    assert_eq!(
        (
            mux.max_inner_conns,
            mux.max_reuse_times,
            mux.xudp_max_reuse_times
        ),
        (4, 1024, 1024)
    );
    assert_eq!(mux.xudp_proxy_udp443, "reject");
    for (key, value, reason) in [
        ("enableSessionResumption", json!(false), "resume-only"),
        ("fingerprint", json!("chrome"), "yandex"),
        ("alpn", json!(["h2", "http/1.1"]), "ALPN"),
        (
            "verifyPeerCertByName",
            json!("entry.test"),
            "standard verification",
        ),
    ] {
        let mut bad = raw.clone();
        bad.as_json_mut().unwrap()["outbounds"][0]["streamSettings"]["tlsSettings"][key] = value;
        assert!(build_config(&bad).unwrap_err().to_string().contains(reason));
    }
}

#[test]
fn chimera_tls13_and_header_policy() {
    let mut raw = json!({"outbounds":[{"protocol":"freedom","streamSettings":{
        "network":"chimera","security":"tls","tlsSettings":{"minVersion":"1.3","maxVersion":"1.3"},
        "chimeraSettings":{"tls13Tunnel":true,"token":"test","host":"a.test","trafficProfile":"max-feed"}
    }}]});
    let stream = sender(&build(raw.clone()), 0).stream_settings.unwrap();
    let cfg: chimera::Config = unpack(&stream.transport_settings[0].settings);
    assert!(cfg.tls13_tunnel);
    assert_eq!(cfg.traffic_profile, "max-feed");
    let settings = &mut raw["outbounds"][0]["streamSettings"];
    settings["tlsSettings"]["alpn"] = json!(["h2"]);
    assert!(build_config(&ConfigValue::Json(raw.clone())).is_err());
    raw["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] = json!([]);
    for headers in [
        json!({"Host":"x"}),
        json!({"A":"a","a":"b"}),
        json!({"Authorization":"Basic X"}),
        json!({"x":"abc\r\n"}),
    ] {
        raw["outbounds"][0]["streamSettings"]["chimeraSettings"]["headers"] = headers;
        assert!(build_config(&ConfigValue::Json(raw.clone())).is_err());
    }
}

#[test]
fn route12_tls13_full_requires_matching_names_and_forbids_session_tickets() {
    let raw = json!({"outbounds":[{"protocol":"freedom","streamSettings":{
        "network":"chimera","security":"tls",
        "tlsSettings":{"serverName":"entry.test","minVersion":"1.3","maxVersion":"1.3"},
        "chimeraSettings":{"host":"entry.test","token":"fixture","trafficProfile":"max-chat",
            "route12":{"version":1,"sni":"entry.test","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","direct":"tls13-full"}}
    }}]});
    let stream = sender(&build(raw.clone()), 0).stream_settings.unwrap();
    let tls = stream.security_settings[0].unpack::<tls::Config>().unwrap();
    assert!(
        tls.fingerprint.is_empty()
            && tls.next_protocol.is_empty()
            && !tls.enable_session_resumption
    );
    for (field, key, value) in [
        ("tlsSettings", "enableSessionResumption", json!(true)),
        ("tlsSettings", "serverName", json!("other.test")),
        ("chimeraSettings", "host", json!("other.test")),
        ("chimeraSettings", "token", json!("")),
        ("chimeraSettings", "tls13Tunnel", json!(true)),
    ] {
        let mut bad = raw.clone();
        bad["outbounds"][0]["streamSettings"][field][key] = value;
        assert!(build_config(&ConfigValue::Json(bad)).is_err(), "{key}");
    }
}

#[test]
fn raw_http_header_keeps_custom_order_and_response_defaults() {
    let config = build(json!({"outbounds":[{"protocol":"freedom","streamSettings":{
        "network":"tcp","tcpSettings":{"header":{"type":"http","request":{
            "path":["/a","/b"],"headers":{"x-test":"1,2","Host":["a.test","b.test"]}
        },"response":{"status":"401"}}}
    }}]}));
    let stream = sender(&config, 0).stream_settings.unwrap();
    assert_eq!(stream.protocol_name, "raw");
    let raw: raw::Config = unpack(&stream.transport_settings[0].settings);
    let header: http::Config = unpack(&raw.header_settings);
    let request = header.request.unwrap();
    assert_eq!(request.uri, ["/a", "/b"]);
    assert_eq!(request.header[0].name, "Host");
    assert_eq!(request.header[1].value, ["1", "2"]);
    let response = header.response.unwrap();
    assert_eq!(response.status.unwrap().reason, "OK");
    assert_eq!(response.header[0].name, "Content-Type");
}

#[test]
fn transport_defaults_and_early_data_are_in_nested_typed_messages() {
    let config = build_config(&fixture("stream-proxies.json")).unwrap();
    let receiver: ReceiverConfig = unpack(&config.inbound[0].receiver_settings);
    let ws: websocket::Config =
        unpack(&receiver.stream_settings.unwrap().transport_settings[0].settings);
    assert_eq!(ws.ed, 1024);
    assert_eq!(ws.path, "/socket");
    let stream = sender(&config, 2).stream_settings.unwrap();
    let kcp: kcp::Config = unpack(&stream.transport_settings[0].settings);
    assert_eq!(
        (
            kcp.tti,
            kcp.uplink_capacity,
            kcp.downlink_capacity,
            kcp.max_sending_window
        ),
        (30, 5, 20, 2097152)
    );
    let config = build_config(&fixture("hray-xhttp-tls12.json")).unwrap();
    let stream = sender(&config, 0).stream_settings.unwrap();
    assert_eq!(
        stream.security_settings[0]
            .unpack::<tls::Config>()
            .unwrap()
            .fingerprint,
        "unsafe"
    );
    let http: splithttp::Config = unpack(&stream.transport_settings[0].settings);
    assert_eq!(http.xmux.unwrap().max_connections.unwrap().from, 3);
    assert_eq!(http.uplink_http_method, "POST");
}

#[test]
fn shadowsocks_dispatch_and_binary_config_round_trip() {
    let config = build_config(&fixture("shadowsocks.json")).unwrap();
    let legacy: shadowsocks::ServerConfig = unpack(&config.inbound[0].proxy_settings);
    let modern: shadowsocks_2022::ServerConfig = unpack(&config.inbound[1].proxy_settings);
    assert_eq!(legacy.network, [Network::Tcp as i32, Network::Udp as i32]);
    assert_eq!(modern.key, "AAECAwQFBgcICQoLDA0ODw==");
    let raw = ConfigValue::Protobuf(RawProtobuf::new(config.encode_to_vec()));
    assert_eq!(build_config(&raw).unwrap(), config);
    assert!(dump_config(&raw).is_err());
    let invalid = ConfigValue::Protobuf(RawProtobuf::new(vec![0xff]));
    assert!(matches!(
        build_config(&invalid),
        Err(ConfigError::ProtobufDecode { .. })
    ));
}

#[test]
fn freedom_migration_and_blackhole_follow_sender_semantics() {
    let config = build(json!({"outbounds":[
        {"protocol":"freedom","targetStrategy":"UseIPv6","sendThrough":"192.0.2.1/24",
         "streamSettings":{"sockopt":{"tcpFastOpen":true,"domainStrategy":"UseIP"}},
         "settings":{"domainStrategy":"UseIPv4","proxyProtocol":2}},
        {"protocol":"blackhole","streamSettings":{"network":"tcp"},
         "settings":{"response":{"type":"custom","customResponseData":"Zml4dHVyZQ=="}}}
    ]}));
    let first = sender(&config, 0);
    assert_eq!(first.via_cidr, "24");
    assert_eq!(first.target_strategy(), DomainStrategy::AsIs);
    let stream = first.stream_settings.unwrap();
    let sock = stream.socket_settings.unwrap();
    assert_eq!(sock.domain_strategy(), DomainStrategy::UseIp6);
    assert_eq!(sock.tfo, 256);
    assert_eq!(sock.happy_eyeballs.unwrap().max_concurrent_try, 4);
    assert_eq!(
        stream.tcpmasks[0]
            .unpack::<proxyprotocol::Config>()
            .unwrap()
            .version,
        2
    );
    assert!(sender(&config, 1).stream_settings.is_none());
    let block: freedom::Config = unpack(&config.outbound[1].proxy_settings);
    assert_eq!(block.firewall[0].action(), freedom::RuleAction::Block);
    let reply = block.firewall[0].reply.as_ref().unwrap();
    assert_eq!(reply.r#type, "custom");
    assert_eq!(reply.custom_response_data, b"fixture");
}

#[test]
fn outbound_sender_accepts_go_strategy_and_source_spellings() {
    let pairs = [
        ("", DomainStrategy::AsIs),
        ("asIS", DomainStrategy::AsIs),
        ("UseIp", DomainStrategy::UseIp),
        ("useipv4", DomainStrategy::UseIp4),
        ("USEIPV6", DomainStrategy::UseIp6),
        ("useIPv4v6", DomainStrategy::UseIp46),
        ("useIPv6v4", DomainStrategy::UseIp64),
        ("ForceIP", DomainStrategy::ForceIp),
        ("ForceIPv4", DomainStrategy::ForceIp4),
        ("ForceIPv6", DomainStrategy::ForceIp6),
        ("ForceIPv4v6", DomainStrategy::ForceIp46),
        ("ForceIPv6v4", DomainStrategy::ForceIp64),
    ];
    let config = build(json!({"outbounds": pairs.iter().map(|(value, _)| json!({
        "protocol":"loopback","settings":{"inboundTag":"local"},"targetStrategy":value
    })).collect::<Vec<_>>()}));
    for (index, (_, strategy)) in pairs.into_iter().enumerate() {
        assert_eq!(sender(&config, index).target_strategy(), strategy);
    }
    let config = build(json!({"outbounds":[
        {"protocol":"blackhole","targetStrategy":"ForceIP","sendThrough":"[2001:db8::1]/64/ignored"},
        {"protocol":"freedom","sendThrough":" [srcip] /"},
        {"protocol":"freedom","sendThrough":"[::1]"},
        {"protocol":"freedom","sendThrough":" origin "},
        {"protocol":"freedom","sendThrough":"[ srcip ]"},
        {"protocol":"blackhole","targetStrategy":null,"sendThrough":null}
    ]}));
    let v6 = sender(&config, 0);
    assert_eq!(v6.target_strategy(), DomainStrategy::ForceIp);
    assert_eq!(v6.via_cidr, "64");
    assert_eq!(
        v6.via.unwrap().address,
        Some(Address::Ip(
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec()
        ))
    );
    assert_eq!(
        sender(&config, 1).via.unwrap().address,
        Some(Address::Domain("[srcip]".into()))
    );
    assert_eq!(
        sender(&config, 2).via.unwrap().address,
        Some(Address::Ip(std::net::Ipv6Addr::LOCALHOST.octets().to_vec()))
    );
    assert_eq!(
        sender(&config, 3).via.unwrap().address,
        Some(Address::Domain("origin".into()))
    );
    assert_eq!(
        sender(&config, 4).via.unwrap().address,
        Some(Address::Domain("srcip".into()))
    );
    assert_eq!(sender(&config, 5), SenderConfig::default());
    for (value, error) in [
        (
            json!({"protocol":"freedom","sendThrough":"[local.test]"}),
            "unable to send through: local.test",
        ),
        (
            json!({"protocol":"freedom","sendThrough":"SRCIP"}),
            "unable to send through: SRCIP",
        ),
        (
            json!({"protocol":"blackhole","targetStrategy":"UseIPv46"}),
            "unsupported target domain strategy: UseIPv46",
        ),
    ] {
        let result = build_config(&ConfigValue::Json(json!({"outbounds":[value]})));
        assert!(result.unwrap_err().to_string().contains(error));
    }
}

#[test]
fn httpupgrade_can_be_selected_as_the_active_stream() {
    let mut raw = fixture("httpupgrade-early-data.json");
    raw.as_json_mut().unwrap()["outbounds"][0]["streamSettings"]["network"] = json!("httpupgrade");
    let config = build_config(&raw).unwrap();
    let stream = sender(&config, 0).stream_settings.unwrap();
    assert_eq!(stream.protocol_name, "httpupgrade");
    let transport: httpupgrade::Config = unpack(&stream.transport_settings[0].settings);
    assert_eq!(transport.ed, 256);
    assert_eq!(transport.path, "/upgrade");
    assert_eq!(transport.host, "corpus.test");
    assert_eq!(transport.header["X-Corpus"], "fixture");
}

#[test]
fn removed_and_invalid_settings_fail_build_after_dump() {
    for (value, reason) in [
        (json!({"reverse":{}}), "legacy reverse"),
        (json!({"geodata":{"cron":"* 32 * * *"}}), "cron"),
        (
            json!({"geodata":{"assets":[{"url":"http://example.test/geoip.dat"}]}}),
            "url",
        ),
        (json!({"transport":{"tcpSettings":{}}}), "Global transport"),
        (json!({"inbounds":[{"protocol":"socks"}]}), "no Port"),
        (
            json!({"outbounds":[{"protocol":"http","settings":{"servers":[]}}]}),
            "flat",
        ),
        (
            json!({"outbounds":[{"protocol":"socks","settings":{"servers":null}}]}),
            "flat",
        ),
        (
            json!({"inbounds":[{"protocol":"dokodemo-door","port":80,"settings":{"portMap":{"80":"::1:80"}}}]}),
            "portMap",
        ),
        (
            json!({"outbounds":[{"protocol":"vmess","settings":{"vnext":[]}}]}),
            "flat",
        ),
        (
            json!({"outbounds":[{"protocol":"freedom","proxySettings":{}}]}),
            "dialerProxy",
        ),
        (
            json!({"outbounds":[{"protocol":"freedom","streamSettings":{"network":"quic"}}]}),
            "XHTTP",
        ),
        (
            json!({"outbounds":[{"protocol":"vless","settings":{"address":"example.com","id":"a","encryption":"none"}}]}),
            "private",
        ),
        (
            json!({"outbounds":[{"protocol":"trojan","settings":{"address":"127.0.0.1","port":443}}]}),
            "password",
        ),
        (
            json!({"outbounds":[{"protocol":"freedom","streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}]}),
            "allowInsecure",
        ),
    ] {
        let raw = ConfigValue::Json(value);
        assert!(dump_config(&raw).is_ok(), "{raw:?}");
        let err = build_config(&raw).unwrap_err().to_string();
        assert!(err.contains(reason), "{raw:?}: {err}");
    }
}

#[test]
fn tls_preferences_and_peer_verification_survive_stream_build() {
    let suites = "unknown: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
    for curves in [json!("X25519,CurveP256"), json!(["X25519", "CurveP256"])] {
        let mut raw = json!({"outbounds":[{"protocol":"freedom","streamSettings":{
            "security":"tls","tlsSettings":{
                "serverName":"fromMitm","alpn":["fromMitm"],"enableSessionResumption":true,
                "cipherSuites":suites,"curvePreferences":curves,"useSystemCA":true,
                "verifyPeerCertByName":" first.test, ,fromMitm, last.test ",
                "pinnedPeerCertSha256":format!(" {},, {} ", "ab:".repeat(32), "CD".repeat(32))
            }
        }}]});
        let stream = sender(&build(raw.clone()), 0).stream_settings.unwrap();
        let tls = stream.security_settings[0].unpack::<tls::Config>().unwrap();
        assert_eq!(tls.server_name, "fromMitm");
        assert_eq!(tls.next_protocol, ["fromMitm"]);
        assert!(tls.enable_session_resumption && tls.use_system_ca);
        assert_eq!(tls.cipher_suites, suites);
        assert_eq!(tls.curve_preferences, ["X25519", "CurveP256"]);
        assert_eq!(
            tls.verify_peer_cert_by_name,
            ["first.test", "fromMitm", "last.test"]
        );
        assert_eq!(
            tls.pinned_peer_cert_sha256,
            [vec![0xab; 32], vec![0xcd; 32]]
        );
        raw["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] =
            json!("01:02");
        assert!(
            build_config(&ConfigValue::Json(raw))
                .unwrap_err()
                .to_string()
                .contains("incorrect pinnedPeerCertSha256 length")
        );
    }
}

#[test]
fn xhttp_download_is_a_complete_typed_stream_even_inside_extra() {
    let download = json!({
        "method": "splithttp", "network": "tcp", "address": "down.test", "port": 8443,
        "security": "tls", "tlsSettings": {"serverName": "sni.test", "alpn": ["h3"]},
        "splithttpSettings": {"path": "/receive", "mode": "stream-one",
            "sessionIDPlacement": "cookie", "xmux": {"maxConnections": 1}},
        "sockopt": {"domainStrategy":"ForceIPv4"},
        "finalmask": {"quicParams":{"congestion":"reno"}}
    });
    let config = build(json!({"outbounds":[{"protocol":"freedom","streamSettings":{
        "network":"xhttp","xhttpSettings":{
            "host":"up.test", "mode":"stream-up", "path":"/send",
            "extra":{"downloadSettings":download,"scMaxEachPostBytes":0}
        }
    }}]}));
    let config = Config::decode(config.encode_to_vec().as_slice()).unwrap();
    let stream = sender(&config, 0).stream_settings.unwrap();
    let up: splithttp::Config = unpack(&stream.transport_settings[0].settings);
    assert_eq!(up.host, "up.test");
    assert_eq!(up.path, "/send");
    assert_eq!(up.mode, "stream-up");
    assert_eq!(up.sc_max_each_post_bytes.unwrap().to, 0);
    assert_eq!(up.xmux.unwrap().max_connections.unwrap().from, 3);
    let down = up.download_settings.unwrap();
    assert_eq!(down.protocol_name, "xhttp");
    assert_eq!(
        down.address.unwrap().address,
        Some(Address::Domain("down.test".into()))
    );
    assert_eq!(down.port, 8443);
    assert_eq!(
        down.socket_settings.unwrap().domain_strategy(),
        DomainStrategy::ForceIp4
    );
    assert_eq!(down.quic_params.unwrap().congestion, "reno");
    let secure = down.security_settings[0].unpack::<tls::Config>().unwrap();
    assert_eq!(secure.server_name, "sni.test");
    assert_eq!(secure.next_protocol, ["h3"]);
    let http: splithttp::Config = unpack(&down.transport_settings[0].settings);
    assert_eq!(http.mode, "stream-one");
    assert_eq!(http.path, "/receive");
    assert!(http.host.is_empty());
    assert_eq!(http.session_id_key, "x_session");
    assert_eq!(http.xmux.unwrap().max_connections.unwrap().to, 1);
}

#[test]
fn xhttp_download_build_checks_modes_types_and_ranges() {
    for (mode, nested, expected) in [
        ("stream-one", json!({}), "stream-one"),
        ("auto", json!({"port":65536}), "downloadSettings"),
        (
            "stream-up",
            json!({"xhttpSettings":{"mode":"stream-down"}}),
            "unsupported mode",
        ),
        (
            "packet-up",
            json!({"xhttpSettings":{"scMaxEachPostBytes":"0-1"}}),
            "scMaxEachPostBytes",
        ),
        (
            "auto",
            json!({"network":"xhttp","security":"tls","tlsSettings":{
                "minVersion":"1.2","maxVersion":"1.2","alpn":["h3"]
            }}),
            "TLS 1.3",
        ),
    ] {
        let value = ConfigValue::Json(json!({"outbounds":[{"protocol":"freedom",
            "streamSettings":{"network":"xhttp","xhttpSettings":{
                "mode":mode, "downloadSettings":nested
            }}
        }]}));
        let error = build_config(&value).unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn nested_download_streams_have_their_own_defaults_and_depth_limit() {
    let download = json!({"network":"ws","wsSettings":{"path":"/download"}});
    let mut stream = json!({"network":"splithttp","xhttpSettings":{
        "downloadSettings":download,"sessionIDTable":"hex","sessionIDLength":"10-12"
    }});
    let outbound = |settings: &Value| {
        ConfigValue::Json(json!({
            "outbounds":[{"protocol":"freedom","streamSettings":settings}]
        }))
    };
    let raw = outbound(&stream);
    let dump = dump_config(&raw).unwrap();
    assert_eq!(
        dump["outbounds"][0]["streamSettings"]["xhttpSettings"]["downloadSettings"]["wsSettings"]["heartbeatPeriod"],
        0
    );
    let sender = sender(&build_config(&raw).unwrap(), 0);
    let http: splithttp::Config =
        unpack(&sender.stream_settings.unwrap().transport_settings[0].settings);
    assert_eq!(http.download_settings.unwrap().protocol_name, "websocket");
    assert_eq!(http.session_id_table, "0123456789abcdef");
    for _ in 0..8 {
        stream = json!({"xhttpSettings":{"downloadSettings":stream}});
    }
    let deep = outbound(&stream);
    assert!(
        dump_config(&deep)
            .unwrap_err()
            .to_string()
            .contains("too many nested")
    );
    assert!(
        build_config(&deep)
            .unwrap_err()
            .to_string()
            .contains("too many nested")
    );
}

#[test]
fn reality_client_and_tun_settings_are_normalized() {
    let config = build(json!({
        "inbounds":[{"protocol":"tun","settings":{"name":"utun10","gateway":["10.0.0.1/24"],
            "autoSystemRoutingTable":["0.0.0.0/0"],"dns":["10.0.0.1"],
            "autoSystemWfpBlockLeak":["DNS","53","192.0.2.1/24:TCP/1-65535"]}}],
        "outbounds":[{"protocol":"freedom","streamSettings":{"security":"reality","realitySettings":{
            "password":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo","shortId":"ab12",
            "spiderX":"/test?p=2-5&foo=abc&c=3"
        }}}]
    }));
    let tun: tun::Config = unpack(&config.inbound[0].proxy_settings);
    assert_eq!(tun.mtu, 1500);
    assert_eq!(tun.auto_outbounds_interface, "auto");
    assert_eq!(
        tun.auto_system_wfp_block_leak,
        ["53", "853", "windnsclient", "192.0.2.0/24:tcp"]
    );
    let stream = sender(&config, 0).stream_settings.unwrap();
    let reality = stream.security_settings[0]
        .unpack::<reality::Config>()
        .unwrap();
    assert_eq!(reality.short_id, [0xab, 0x12, 0, 0, 0, 0, 0, 0]);
    assert_eq!(reality.spider_x, "/test?foo=abc");
    assert_eq!(reality.spider_y, [2, 5, 3, 3, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn reality_build_selects_one_security_and_packs_go_fields() {
    let mut raw = fixture("vless-reality.json");
    let root = raw.as_json_mut().unwrap();
    let stream = &mut root["inbounds"][0]["streamSettings"];
    stream["tlsSettings"] = json!({"certificates":[{"keyFile":"unused.pem"}]});
    let server = &mut stream["realitySettings"];
    server["show"] = json!(true);
    server["masterKeyLog"] = json!("none");
    server["dest"] = json!("ignored.test:443");
    server["target"] = json!(8443);
    server["xver"] = json!(2);
    server["minClientVer"] = json!("26.1");
    server["maxClientVer"] = json!("26.12.22");
    server["mldsa65Seed"] = json!("A".repeat(43));
    let client = &mut root["outbounds"][0]["streamSettings"]["realitySettings"];
    client["fingerprint"] = json!("YANDEX");
    client["publicKey"] = json!("ignored in favor of password");
    client["spiderY"] = json!([99]);
    client["futureOption"] = json!(true);
    let cfg = build_config(&raw).unwrap();
    let receiver: ReceiverConfig = unpack(&cfg.inbound[0].receiver_settings);
    let stream = receiver.stream_settings.unwrap();
    assert_eq!(stream.security_type, reality::Config::full_name());
    assert_eq!(stream.security_settings.len(), 1);
    let server: reality::Config = stream.security_settings[0].unpack().unwrap();
    assert_eq!(server.dest, "localhost:8443");
    assert_eq!(server.r#type, "tcp");
    assert!(server.show);
    assert_eq!(server.master_key_log, "none");
    assert_eq!(server.xver, 2);
    assert_eq!(server.min_client_ver, [26, 1, 0]);
    assert_eq!(server.max_client_ver, [26, 12, 22]);
    assert_eq!(server.max_time_diff, 5000);
    assert_eq!(server.short_ids, [[0; 8], [0xaa, 0xbb, 0, 0, 0, 0, 0, 0]]);
    assert_eq!(server.mldsa65_seed, [0; 32]);
    assert_eq!(server.limit_fallback_download.unwrap().bytes_per_sec, 65536);
    let stream = sender(&cfg, 0).stream_settings.unwrap();
    let client: reality::Config = stream.security_settings[0].unpack().unwrap();
    assert_eq!(client.fingerprint, "yandex");
    assert_eq!(client.public_key.len(), 32);
    assert_eq!(client.spider_y, [1, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn reality_build_rejects_bad_keys_ids_versions_and_carriers() {
    let fixture = fixture("vless-reality.json");
    for (side, field, value) in [
        ("inbounds", "xver", json!(3)),
        ("inbounds", "target", json!("no-port")),
        ("inbounds", "privateKey", json!("bad=")),
        ("inbounds", "serverNames", json!([])),
        ("inbounds", "shortIds", json!([])),
        ("inbounds", "shortIds", json!(["ab", "+1"])),
        ("inbounds", "shortIds", json!(["0123456789abcdef00"])),
        ("inbounds", "minClientVer", json!("26.+1")),
        ("inbounds", "maxClientVer", json!("26.0.256")),
        ("inbounds", "mldsa65Seed", json!("A".repeat(42))),
        ("outbounds", "shortId", json!("123")),
        ("outbounds", "shortId", json!("zz")),
        ("outbounds", "password", json!("A".repeat(44))),
        ("outbounds", "fingerprint", json!("unsafe")),
        ("outbounds", "fingerprint", json!("unknown")),
        ("outbounds", "spiderX", json!("relative")),
        ("outbounds", "mldsa65Verify", json!("A".repeat(43))),
    ] {
        let mut bad = fixture.clone();
        bad.as_json_mut().unwrap()[side][0]["streamSettings"]["realitySettings"][field] = value;
        assert!(build_config(&bad).is_err(), "{side}.{field}");
    }
    for network in ["mkcp", "hysteria", "xdrive", "masque", "chimera"] {
        let mut bad = fixture.clone();
        bad.as_json_mut().unwrap()["inbounds"][0]["streamSettings"]["network"] = json!(network);
        assert!(build_config(&bad).is_err(), "{network}");
    }
}

#[test]
fn warp_address_preserves_nil_vs_empty_before_build_validation() {
    let mut raw = fixture("invalid/masque-warp-user.json");
    for (value, expected) in [
        (Value::Null, json!({})),
        (json!([]), json!({"address": []})),
    ] {
        raw.as_json_mut().unwrap()["outbounds"][0]["streamSettings"]["masqueSettings"]["warp"]["address"] =
            value;
        let dump = dump_config(&raw).unwrap();
        assert_eq!(
            dump["outbounds"][0]["streamSettings"]["masqueSettings"]["warp"],
            expected
        );
        assert!(build_config(&raw).is_err());
    }
}

#[test]
fn reality_reports_the_first_invalid_client_field() {
    let mut raw = fixture("invalid/reality-client-names.json");
    let settings =
        &mut raw.as_json_mut().unwrap()["outbounds"][0]["streamSettings"]["realitySettings"];
    settings["shortIds"] = json!(["ab"]);
    settings["publicKey"] = json!("");
    for (key, value, reason) in [
        (
            "serverNames",
            json!(["entry.test"]),
            r#"please use "serverName" instead"#,
        ),
        ("serverNames", json!([]), r#"empty "password""#),
        (
            "publicKey",
            json!("A".repeat(43)),
            r#"please use "shortId" instead"#,
        ),
    ] {
        raw.as_json_mut().unwrap()["outbounds"][0]["streamSettings"]["realitySettings"][key] =
            value;
        let error = build_config(&raw).unwrap_err().to_string();
        assert!(error.ends_with(reason), "{error}");
    }
}

#[test]
fn brutal_bandwidth_limits_are_in_bytes_per_second() {
    let mut raw = fixture("invalid/hysteria-down-limit.json");
    let quic = &mut raw.as_json_mut().unwrap()["outbounds"][0]["streamSettings"]["finalmask"]["quicParams"];
    quic["brutalDown"] = json!("524288 bps");
    quic["brutalUp"] = json!("524280 bps");
    let error = build_config(&raw).unwrap_err().to_string();
    assert!(
        error.ends_with("BrutalUp must be at least 65536 bytes per second"),
        "{error}"
    );
    raw.as_json_mut().unwrap()["outbounds"][0]["streamSettings"]["finalmask"]["quicParams"]["brutalUp"] =
        json!("524288 bps");
    let cfg = build_config(&raw).unwrap();
    let quic = sender(&cfg, 0)
        .stream_settings
        .unwrap()
        .quic_params
        .unwrap();
    assert_eq!((quic.brutal_up, quic.brutal_down), (65536, 65536));
}

#[test]
fn xdrive_requires_encrypted_vless_and_auto_enables_multiplex() {
    let mut raw = fixture("xdrive.json");
    raw.as_json_mut().unwrap()["outbounds"][0]["settings"]["multiplex"] = Value::Null;
    let config = build_config(&raw).unwrap();
    let proxy: vless::outbound::Config = unpack(&config.outbound[0].proxy_settings);
    assert_eq!(proxy.multiplex.unwrap().max_inner_conns, 128);
    let account: vless::Account = unpack(&proxy.vnext.unwrap().user.unwrap().account);
    assert_eq!(
        account.encryption,
        "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"
    );
    raw.as_json_mut().unwrap()["outbounds"][0]["settings"]["reverse"] = json!({"tag":"bridge"});
    let config = build_config(&raw).unwrap();
    let proxy: vless::outbound::Config = unpack(&config.outbound[0].proxy_settings);
    assert!(proxy.multiplex.is_none());
    raw.as_json_mut().unwrap()["outbounds"][0]["settings"]["encryption"] = json!("none");
    let error = build_config(&raw).unwrap_err().to_string();
    assert!(error.contains("needs VLESS"), "{error}");
    assert!(
        !error.contains("failed to build outbound handler"),
        "{error}"
    );
}

#[test]
fn mask_ranges_are_sorted_and_invalid_packets_rejected_only_at_build() {
    let mut raw = ConfigValue::Json(json!({"outbounds":[{"protocol":"freedom","streamSettings":{
        "finalmask":{
            "tcp":[{"type":"fragment","settings":{"lengths":[2,"15-5"],"delay":"2-3","packets":"tlshello"}}],
            "udp":[{"type":"noise","settings":{"noise":[{"type":"hex","packet":"abcd"},{"rand":"10-12"}]}},
                   {"type":"mkcp-legacy","settings":{"header":"dns"}}]
        }
    }}]}));
    let stream = sender(&build_config(&raw).unwrap(), 0)
        .stream_settings
        .unwrap();
    let fragment = stream.tcpmasks[0].unpack::<fragment::Config>().unwrap();
    assert_eq!((fragment.packets_from, fragment.packets_to), (0, 1));
    assert_eq!(fragment.lengths_min, [2, 5]);
    assert_eq!(fragment.lengths_max, [2, 15]);
    let noise = stream.udpmasks[0].unpack::<noise::Config>().unwrap();
    assert_eq!(noise.items[0].packet, [0xab, 0xcd]);
    assert_eq!(
        (noise.items[1].rand_max, noise.items[1].rand_range_max),
        (12, 255)
    );
    assert_eq!(
        stream.udpmasks[1]
            .unpack::<mkcp::header::Config>()
            .unwrap()
            .domain,
        "www.baidu.com"
    );
    raw.as_json_mut().unwrap()["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["settings"]
        ["noise"][0]["rand"] = json!(1);
    assert!(dump_config(&raw).is_ok());
    assert!(
        build_config(&raw)
            .unwrap_err()
            .to_string()
            .contains("item.Rand")
    );
}

#[test]
fn finalmask_filter_parses_custom_and_geoip_rules_with_field_context() {
    use xrustcore_proto::xray::common::geodata::{GeoIpList, ip_rule};

    let dir = std::env::temp_dir().join(format!(
        "xrustcore-config-filter-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let entry = |code: &str| xrustcore_proto::xray::common::geodata::GeoIp {
        code: code.into(),
        cidr: vec![],
        reverse_match: false,
    };
    let list = GeoIpList {
        entry: vec![entry("CN"), entry("OFFICE")],
    };
    use xrustcore_proto::Message as _;
    std::fs::write(dir.join("geoip.dat"), list.encode_to_vec()).unwrap();
    std::fs::write(dir.join("office.dat"), list.encode_to_vec()).unwrap();

    let config = build_config_with_env(&ConfigValue::Json(json!({
        "env": {"xray.location.asset": dir},
        "outbounds": [{
            "protocol": "freedom",
            "streamSettings": {
                "finalmask": {
                    "tcp": [{"type": "filter", "settings": {
                        "blockedSourceIPs": [
                            "192.0.2.0/24",
                            "!2001:db8::/32",
                            "198.51.100.1",
                            "geoip:cn",
                            "!geoip:!cn",
                            "ext:office.dat:office",
                            "ext-ip:office.dat:!office"
                        ],
                        "allowedSourceIPs": ["!!geoip:office"]
                    }}]
                }
            }
        }]
    })))
    .unwrap();
    assert_eq!(
        config.env.get("xray.location.asset").map(String::as_str),
        Some(dir.to_str().unwrap())
    );
    let stream = sender(&config.config, 0).stream_settings.unwrap();
    let filter = stream.tcpmasks[0]
        .unpack::<xrustcore_proto::xray::transport::internet::finalmask::filter::Config>()
        .unwrap();
    let blocked = &filter.blocked_source_ips;
    assert_eq!(blocked.len(), 7);
    assert!(matches!(blocked[0].value, Some(ip_rule::Value::Custom(_))));
    let Some(ip_rule::Value::Custom(custom)) = &blocked[1].value else {
        panic!("expected custom rule");
    };
    assert!(custom.reverse_match && custom.cidr.as_ref().unwrap().prefix == 32);
    assert!(matches!(blocked[2].value, Some(ip_rule::Value::Custom(_))));
    for (index, file, code, reverse) in [
        (3, "geoip.dat", "CN", false),
        (4, "geoip.dat", "CN", false),
        (5, "office.dat", "OFFICE", false),
        (6, "office.dat", "OFFICE", true),
    ] {
        let Some(ip_rule::Value::Geoip(rule)) = &blocked[index].value else {
            panic!("expected GeoIP rule at {index}");
        };
        assert_eq!(
            (rule.file.as_str(), rule.code.as_str(), rule.reverse_match),
            (file, code, reverse)
        );
    }
    let Some(ip_rule::Value::Geoip(rule)) = &filter.allowed_source_ips[0].value else {
        panic!("expected GeoIP allow rule");
    };
    assert_eq!(
        (rule.file.as_str(), rule.code.as_str(), rule.reverse_match),
        ("geoip.dat", "OFFICE", false)
    );

    for (field, rule, expected) in [
        (
            "blockedSourceIPs",
            "192.0.2.0/33",
            "CIDR prefix length 33 exceeds max 32",
        ),
        (
            "allowedSourceIPs",
            "192.0.2.0/33",
            "CIDR prefix length 33 exceeds max 32",
        ),
        (
            "blockedSourceIPs",
            "geoip:missing",
            "illegal ip rule: geoip:missing",
        ),
        (
            "allowedSourceIPs",
            "ext:missing.dat:cn",
            "failed to open missing.dat",
        ),
        (
            "blockedSourceIPs",
            "ext:../geoip.dat:cn",
            "asset path must stay in asset directory",
        ),
        ("blockedSourceIPs", "ext:geoip.dat", "syntax error"),
        ("allowedSourceIPs", "ext::CN", "empty file"),
        ("blockedSourceIPs", "ext:geoip.dat:", "empty code"),
        ("allowedSourceIPs", "geoip:", "empty code"),
        ("blockedSourceIPs", "geoip:!", "empty code"),
    ] {
        let mut settings = serde_json::Map::new();
        settings.insert(field.into(), json!([rule]));
        let raw = ConfigValue::Json(json!({
            "env": {"xray.location.asset": dir},
            "outbounds": [{
                "protocol": "freedom",
                "streamSettings": {"finalmask": {"tcp": [{
                    "type": "filter", "settings": settings
                }]}}
            }]
        }));
        let error = build_config(&raw).unwrap_err().to_string();
        assert!(
            error.contains(expected) && error.contains(field),
            "{field} {rule:?}: {error}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn empty_pointer_fields_and_port_list_keep_go_dump_semantics() {
    let input = ConfigValue::Json(json!({
        "api":{"listen":""},"routing":{"domainStrategy":""},
        "inbounds":[{"port":0,"listen":"","tag":""},{"port":99000}],
        "outbounds":[{"sendThrough":"","streamSettings":{"method":"","network":"","address":""}}]
    }));
    assert_eq!(
        dump_config(&input).unwrap(),
        json!({
            "api":{},"routing":{"domainStrategy":""},
            "inbounds":[{"port":"","listen":""},{"port":99000}],
            "outbounds":[{"sendThrough":"","streamSettings":{"method":"","network":"","address":"","port":0}}]
        })
    );
}

#[test]
fn explicit_receive_original_destination_does_not_enable_dokodemo_override() {
    let config = build(json!({
        "inbounds": [{
            "protocol":"dokodemo-door","port":1234,
            "streamSettings":{"sockopt":{"receiveOriginalDestAddress":true}},
            "settings":{"network":"udp","portMap":{"1234":":5678"}}
        }],
        "outbounds":[{"protocol":"freedom"}]
    }));
    let receiver: ReceiverConfig = unpack(&config.inbound[0].receiver_settings);
    assert!(!receiver.receive_original_destination);
    let stream = receiver.stream_settings.unwrap();
    let socket = stream.socket_settings.unwrap();
    assert!(socket.receive_original_dest_address);
}

#[test]
fn sockopt_and_dokodemo_redirect_fields_survive_build() {
    let config = build(json!({
        "inbounds": [{
            "protocol": "dokodemo-door",
            "listen": "127.0.0.1",
            "port": 1234,
            "streamSettings": {
                "sockopt": {
                    "mark": 7,
                    "tcpFastOpen": true,
                    "tproxy": "redirect",
                    "acceptProxyProtocol": true,
                    "tcpKeepAliveIdle": 30,
                    "tcpKeepAliveInterval": 7,
                    "tcpCongestion": "cubic",
                    "tcpWindowClamp": 65535,
                    "tcpMaxSeg": 1200,
                    "tcpUserTimeout": 5000,
                    "v6only": true,
                    "interface": "lo",
                    "tcpMptcp": true,
                    "domainStrategy": "ForceIPv6",
                    "dialerProxy": "carrier",
                    "addressPortStrategy": "SrvPortOnly",
                    "happyEyeballs": {"prioritizeIPv6": true, "tryDelayMs": 20},
                    "penetrate": true,
                    "trustedXForwardedFor": ["X-Real-IP"],
                    "customSockopt": [{
                        "system": "linux", "network": "tcp", "level": "6",
                        "opt": "1", "value": "2", "type": "int"
                    }]
                }
            },
            "settings": {
                "network": "tcp,udp",
                "followRedirect": true,
                "portMap": {"1000": "127.0.0.1:2000"},
                "userLevel": 1
            }
        }],
        "outbounds": [{"protocol": "freedom"}]
    }));
    let inbound = &config.inbound[0];
    let receiver: ReceiverConfig = unpack(&inbound.receiver_settings);
    assert!(receiver.receive_original_destination);
    let stream = receiver.stream_settings.unwrap();
    let socket = stream.socket_settings.unwrap();
    assert_eq!(socket.mark, 7);
    assert_eq!(socket.tfo, 256);
    assert_eq!(
        socket.tproxy,
        xrustcore_proto::xray::transport::internet::socket_config::TProxyMode::Redirect as i32
    );
    assert!(socket.accept_proxy_protocol);
    assert_eq!(socket.tcp_keep_alive_idle, 30);
    assert_eq!(socket.tcp_keep_alive_interval, 7);
    assert_eq!(socket.tcp_congestion, "cubic");
    assert_eq!(socket.tcp_window_clamp, 65535);
    assert_eq!(socket.tcp_max_seg, 1200);
    assert_eq!(socket.tcp_user_timeout, 5000);
    assert!(socket.v6only);
    assert_eq!(socket.interface, "lo");
    assert!(socket.tcp_mptcp);
    assert_eq!(socket.domain_strategy().as_str_name(), "FORCE_IP6");
    assert_eq!(socket.dialer_proxy, "carrier");
    assert_eq!(socket.address_port_strategy().as_str_name(), "SrvPortOnly");
    let happy = socket.happy_eyeballs.unwrap();
    assert!(happy.prioritize_ipv6);
    assert_eq!(happy.try_delay_ms, 20);
    assert_eq!(happy.interleave, 1);
    assert_eq!(happy.max_concurrent_try, 4);
    assert!(socket.penetrate);
    assert_eq!(socket.trusted_x_forwarded_for, ["X-Real-IP"]);
    // Go sets the protobuf original-destination flag when installing a
    // followRedirect receiver, not when building the JSON socket settings.
    assert!(!socket.receive_original_dest_address);
    assert_eq!(socket.custom_sockopt.len(), 1);
    assert_eq!(socket.custom_sockopt[0].value, "2");
    let dokodemo: xrustcore_proto::xray::proxy::dokodemo::Config = unpack(&inbound.proxy_settings);
    assert!(dokodemo.follow_redirect);
    assert_eq!(dokodemo.user_level, 1);
    assert_eq!(dokodemo.rewrite_port, 0);
    assert_eq!(dokodemo.allowed_networks.len(), 2);
    assert_eq!(
        dokodemo.port_map.get("1000").map(String::as_str),
        Some("127.0.0.1:2000")
    );

    for (text, expected) in [
        ("tproxy", 1),
        ("TProxy", 1),
        ("redirect", 2),
        ("off", 0),
        ("unknown", 0),
        ("", 0),
    ] {
        let config = build(json!({
            "outbounds": [{
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"tproxy": text}}
            }]
        }));
        assert_eq!(
            sender(&config, 0)
                .stream_settings
                .unwrap()
                .socket_settings
                .unwrap()
                .tproxy,
            expected,
            "{text}"
        );
    }

    let error = build_config(&ConfigValue::Json(json!({
        "outbounds": [{
            "protocol": "freedom",
            "streamSettings": {"sockopt": {"tcpFastOpen": "yes"}}
        }]
    })))
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("tcpFastOpen: only boolean and integer value is acceptable"),
        "{error}"
    );
}

#[test]
fn geosite_schema_checks_keep_header_diagnostics_with_shared_index() {
    use xrustcore_proto::Message as _;
    use xrustcore_proto::xray::common::geodata::{GeoSite, GeoSiteList};
    let dir = std::env::temp_dir().join(format!(
        "xrustcore-config-geosite-check-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let entry = |code: &str| GeoSite {
        code: code.into(),
        domain: vec![],
    };
    let valid = GeoSiteList {
        entry: vec![entry("CN"), entry("GEOLOCATION-!CN")],
    }
    .encode_to_vec();
    std::fs::write(dir.join("geosite.dat"), &valid).unwrap();
    let build = |rule: &str| {
        build_config_with_env(&ConfigValue::Json(json!({
            "env": {"xray.location.asset": dir},
            "routing": {"rules": [{"type": "field", "domain": [rule], "outboundTag": "direct"}]},
            "outbounds": [{"protocol": "freedom", "tag": "direct"}]
        })))
    };
    build("geosite:cn").ok().unwrap();
    build("geosite:geolocation-!cn").ok().unwrap();
    let err = build("geosite:missing").err().unwrap().to_string();
    assert!(
        err.contains("failed to check code MISSING from geosite.dat > EOF"),
        "{err}"
    );

    // A matching header before a malformed trailing entry still succeeds, as
    // the header-only Go check stops at the first match.
    let mut trailing = valid.clone();
    trailing.extend_from_slice(&[0x0a, 0x80]);
    std::fs::write(dir.join("geosite.dat"), &trailing).unwrap();
    build("geosite:cn").ok().unwrap();
    let err = build("geosite:missing").err().unwrap().to_string();
    assert!(err.contains("failed to fill whole buffer"), "{err}");

    // Zero-length entries and truncated varints keep the original schema
    // scanner diagnostics via the fallback path.
    std::fs::write(dir.join("geosite.dat"), [0x0a, 0x00]).unwrap();
    let err = build("geosite:cn").err().unwrap().to_string();
    assert!(err.contains("invalid geodata entry length"), "{err}");
    std::fs::write(dir.join("geosite.dat"), [0x0a, 0x80]).unwrap();
    let err = build("geosite:cn").err().unwrap().to_string();
    assert!(err.contains("failed to fill whole buffer"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
