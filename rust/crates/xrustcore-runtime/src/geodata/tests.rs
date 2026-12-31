use std::{
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr},
    sync::atomic::{AtomicUsize, Ordering},
};

use flate2::{Compression, write::GzEncoder};
use http::{Request, Response};
use http_body_util::Full;
use hyper::{
    body::{Bytes, Incoming},
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use rustls::{RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::{net::TcpListener, time::timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use xrustcore_config::{ConfigValue, build_config_with_env};
use xrustcore_geodata::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, domain};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::{
    TypedMessage,
    xray::{app::geodata::Asset, core},
};
use xrustcore_router::{RouteContext, Router};

use super::*;
use crate::{Runtime, config::RuntimeConfig};

fn asset(file: &str) -> Asset {
    Asset {
        file: file.into(),
        url: "https://example.test/asset".into(),
    }
}

#[test]
fn protobuf_validation_and_noop() {
    let dir = tempfile::tempdir().unwrap();
    let env = PlatformEnv::from_iter([("XRAY_LOCATION_ASSET", dir.path())]);
    fs::create_dir(dir.path().join("directory.dat")).unwrap();
    fs::write(dir.path().join("a.DAT"), "original").unwrap();
    let build = |spec: &str, assets| {
        Runtime::from_proto_with_env(
            &core::Config {
                app: vec![TypedMessage::pack(&Config {
                    cron: spec.into(),
                    assets,
                    ..Default::default()
                })],
                ..Default::default()
            },
            &env,
        )
    };
    for spec in ["* * * * *", "@every 1m", "@daily"] {
        build(spec, vec![asset("a.DAT")])
            .unwrap()
            .validate_for_test()
            .unwrap();
    }
    build("", vec![asset("missing.lua")]).unwrap();
    for (spec, assets, error) in [
        ("bad", vec![], "invalid geodata cron"),
        ("@every 59s", vec![], "at least 1 minute"),
        ("@every 59.999s", vec![], "at least 1 minute"),
        ("@daily", vec![asset("a.DAT"); 101], "at most 100 assets"),
        ("@daily", vec![asset("a.lua")], "extension must be .dat"),
        ("@daily", vec![asset("a")], "extension must be .dat"),
        (
            "@daily",
            vec![asset("missing.dat")],
            "invalid geodata asset file",
        ),
        ("@daily", vec![asset("../a.dat")], "asset path must stay"),
        (
            "@daily",
            vec![asset("directory.dat")],
            "asset is not a regular file",
        ),
        (
            "@daily",
            vec![Asset {
                url: "http://example.test".into(),
                ..asset("a.DAT")
            }],
            "invalid geodata asset url",
        ),
    ] {
        let err = build(spec, assets).err().unwrap().to_string();
        assert!(err.contains(error), "{err}");
    }
    assert_eq!(fs::read(dir.path().join("a.DAT")).unwrap(), b"original");
}

fn ips(last: u8) -> Vec<u8> {
    GeoIpList {
        entry: vec![GeoIp {
            code: "A".into(),
            cidr: vec![Cidr {
                ip: vec![192, 0, 2, last],
                prefix: 32,
            }],
            reverse_match: false,
        }],
    }
    .encode_to_vec()
}

fn sites(name: &str) -> Vec<u8> {
    GeoSiteList {
        entry: vec![GeoSite {
            code: "B".into(),
            domain: vec![Domain {
                value: name.into(),
                r#type: domain::Type::Domain as i32,
                attribute: vec![domain::Attribute {
                    key: "ads".into(),
                    ..Default::default()
                }],
            }],
        }],
    }
    .encode_to_vec()
}

fn matches(router: &Router, name: &str) -> bool {
    let target = Destination::new(
        Network::Tcp,
        Address::parse_host(name).unwrap(),
        Port::new(443),
    )
    .unwrap();
    router
        .match_route(&RouteContext::default().with_target(&target))
        .rule_index
        .is_some()
}

fn runtime_config(dir: &Path, send_through: Option<IpAddr>) -> RuntimeConfig {
    let built = build_config_with_env(&ConfigValue::Json(json!({
        "env": {"xray.location.asset":dir},
        "geodata":{"cron":"@every 1m"},
        "dns":{"hosts":{"ext:sites.dat:B@ads":"192.0.2.10"}},
        "inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":0,"sniffing":{
            "enabled":true,"destOverride":["http"],"domainsExcluded":["ext:sites.dat:B@ads"]
        }}],
        "outbounds":[{"tag":"deny","protocol":"blackhole"},{"tag":"direct","protocol":"freedom",
            "sendThrough":send_through,
            "settings":{"firewall":[{"action":"block","ip":["geoip:a"]}]}}],
        "routing":{"rules":[
            {"ip":["geoip:a"],"outboundTag":"deny"},
            {"domain":["ext:sites.dat:B@ads"],"outboundTag":"deny"}
        ]}
    })))
    .unwrap();
    RuntimeConfig::parse(&built.config, &built.platform_env()).unwrap()
}

fn assets() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("geoip.dat"), ips(1)).unwrap();
    fs::write(dir.path().join("sites.dat"), sites("old.test")).unwrap();
    dir
}

#[test]
fn failed_second_rename_restores_all_targets() {
    let dir = assets();
    let mut stages = Vec::new();
    for file in ["geoip.dat", "sites.dat"] {
        let target = dir.path().join(file);
        let temp = transaction::temp_file(&target, ".tmp")
            .unwrap()
            .into_temp_path();
        stages.push(transaction::Stage { target, temp });
    }
    fs::remove_file(&stages[1].temp).unwrap();
    let registry = GeoRegistry::new(PlatformEnv::default());
    assert!(transaction::apply(stages, &registry, &RuntimeLogger::default()).is_err());
    assert_eq!(fs::read(dir.path().join("geoip.dat")).unwrap(), ips(1));
    assert_eq!(
        fs::read(dir.path().join("sites.dat")).unwrap(),
        sites("old.test")
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

fn service(mut config: RuntimeConfig) -> Service {
    Service::new(
        config.geodata.take().unwrap(),
        config.dispatcher,
        config.log,
        CancellationToken::new(),
    )
}

#[tokio::test]
async fn pooled_lua_matchers_follow_the_runtime_snapshot() {
    let dir = assets();
    let dns_script = dir.path().join("dns.lua");
    let route_script = dir.path().join("route.lua");
    fs::write(
        &dns_script,
        r#"
        local sites = require("xray.geodata").BuildDomainMatcher("ext:sites.dat:B@ads")
        function HandleDNSQuery(name)
            return nil, 0, sites:MatchAny(name) and "blocked" or "allowed"
        end
        "#,
    )
    .unwrap();
    fs::write(
        &route_script,
        r#"
        local ips = require("xray.geodata").BuildIPMatcher("geoip:a")
        function HandleRoute(ctx)
            return ips:AnyMatch(ctx:GetTargetIPs()) and "blocked" or "allowed"
        end
        "#,
    )
    .unwrap();
    let built = build_config_with_env(&ConfigValue::Json(json!({
        "env":{"XRAY_LOCATION_ASSET":dir.path()},
        "geodata":{"cron":"@daily"},
        "dns":{"script":dns_script},
        "routing":{"script":route_script},
        "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"allowed","protocol":"freedom"}]
    })))
    .unwrap();
    let app = service(RuntimeConfig::parse(&built.config, &built.platform_env()).unwrap());
    let table = app.connector.dispatcher.routing.snapshot();
    let script = table.script.as_ref().unwrap();
    let target = "tcp:192.0.2.1:80".parse().unwrap();
    let check = async |expected: &str| {
        let input = crate::routing::script_input(&RouteContext::default().with_target(&target));
        let route = script.pick_route(input, None, None).await.unwrap().unwrap();
        assert_eq!(route.outbound_tag, expected);
        let result = app.connector.dispatcher.dns.resolve_ip("old.test").await;
        assert!(matches!(result, Err(xrustcore_dns::DnsError::Script(s)) if s == expected));
    };
    check("blocked").await;
    fs::write(dir.path().join("geoip.dat"), ips(2)).unwrap();
    fs::write(dir.path().join("sites.dat"), b"broken").unwrap();
    assert!(app.plan.execute(&app.connector, None).await.is_err());
    check("blocked").await;
    fs::write(dir.path().join("sites.dat"), sites("new.test")).unwrap();
    app.plan.execute(&app.connector, None).await.unwrap();
    check("allowed").await;
}

#[tokio::test]
async fn live_router_dns_and_failed_generation() {
    let dir = assets();
    let config = runtime_config(dir.path(), None);
    let sniffing = config.inbounds[0].1.sniffing.clone();
    let overrides = |name: &str| {
        let target = "tcp:192.0.2.3:80".parse().unwrap();
        let sniffed = crate::sniff::Sniffed {
            protocol: "http",
            domain: Some(name.into()),
        };
        sniffing
            .override_address(&sniffed, &target, false)
            .is_some()
    };
    let app = service(config);
    let other = service(runtime_config(dir.path(), None));
    let table = app.connector.dispatcher.routing.snapshot();
    let router = &table.compiled.as_ref().unwrap().0;
    let crate::dispatch::OutboundHandler::Freedom { firewall, .. } =
        &table.tagged("direct").unwrap().handler
    else {
        panic!("missing freedom outbound")
    };
    let blocked = |host| {
        firewall
            .match_rule(
                Network::Tcp,
                &Address::parse_host(host).unwrap(),
                Port::new(80),
                None,
            )
            .is_some()
    };
    let dns = &app.connector.dispatcher.dns;
    assert!(matches(router, "192.0.2.1") && matches(router, "old.test"));
    assert!(blocked("192.0.2.1") && !blocked("192.0.2.2"));
    assert!(!overrides("old.test") && overrides("new.test"));
    assert_eq!(
        dns.resolve_ip("old.test").await.unwrap()[0].to_string(),
        "192.0.2.10"
    );
    fs::write(dir.path().join("geoip.dat"), ips(2)).unwrap();
    fs::write(dir.path().join("sites.dat"), b"broken").unwrap();
    assert!(app.plan.execute(&app.connector, None).await.is_err());
    assert!(matches(router, "192.0.2.1") && !matches(router, "192.0.2.2"));
    fs::write(dir.path().join("sites.dat"), sites("new.test")).unwrap();
    app.plan.execute(&app.connector, None).await.unwrap();
    assert!(!matches(router, "192.0.2.1") && matches(router, "192.0.2.2"));
    assert!(!matches(router, "old.test") && matches(router, "new.test"));
    assert!(!blocked("192.0.2.1") && blocked("192.0.2.2"));
    assert!(overrides("old.test") && !overrides("new.test"));
    assert_eq!(
        dns.resolve_ip("new.test").await.unwrap()[0].to_string(),
        "192.0.2.10"
    );
    let table = other.connector.dispatcher.routing.snapshot();
    assert!(matches(&table.compiled.as_ref().unwrap().0, "old.test"));
}

#[tokio::test(start_paused = true)]
async fn skips_busy_ticks_and_stops() {
    let calls = Arc::new(AtomicUsize::new(0));
    let cancel = CancellationToken::new();
    let worker = tokio::spawn({
        let calls = calls.clone();
        let cancel = cancel.clone();
        async move {
            run(
                &Schedule::Every(Duration::from_secs(60)),
                &cancel,
                || async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(90)).await;
                },
            )
            .await;
        }
    });
    tokio::task::yield_now().await;
    for (delta, expected) in [(60, 1), (60, 1), (31, 1), (29, 2)] {
        tokio::time::advance(Duration::from_secs(delta)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), expected);
    }
    cancel.cancel();
    worker.await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

pub(super) fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

#[tokio::test(start_paused = true)]
async fn runtime_shutdown_cancels_stalled_download() {
    let dir = assets();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/a", listener.local_addr().unwrap());
    let runtime = Runtime::from_config_value(&ConfigValue::Json(json!({
        "env":{"XRAY_LOCATION_ASSET":dir.path()},
        "outbounds":[{"protocol":"freedom","tag":"normal"}],
        "geodata":{"cron":"@every 1m","assets":[{"url":url,"file":"geoip.dat"}]}
    })))
    .unwrap();
    runtime.start().await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(60)).await;
    // Use real time for loopback IO so the paused clock doesn't race the
    // socket with a synthetic idle timeout.
    tokio::time::resume();
    let (_peer, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), runtime.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fs::read(dir.path().join("geoip.dat")).unwrap(), ips(1));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

async fn server(h2: bool, source: IpAddr) -> (String, TlsConnector, JoinHandle<()>) {
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(key.cert.der().clone()).unwrap();
    let mut tls = ServerConfig::builder_with_provider(download::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    let accept = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), source);
            let stream = accept.accept(stream).await.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol() == Some(b"h2"), h2);
            let service = service_fn(|request: Request<Incoming>| async move {
                assert_eq!(request.headers()["sec-fetch-mode"], "navigate");
                let mut builder = Response::builder();
                let body = match request.uri().path() {
                    "/redirect" => {
                        builder = builder.status(302).header("Location", "/ip");
                        vec![]
                    }
                    "/ip" => gzip(&ips(2)),
                    "/site" => sites("new.test"),
                    "/broken" => b"broken".to_vec(),
                    _ => {
                        builder = builder.status(404);
                        vec![]
                    }
                };
                builder.body(Full::new(Bytes::from(body)))
            });
            let io = TokioIo::new(stream);
            if h2 {
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, service)
                    .await;
            } else {
                let _ = http1::Builder::new().serve_connection(io, service).await;
            }
        }
    });
    (url, download::with_roots(roots), task)
}

#[tokio::test]
async fn tagged_https_stage_rollback_and_commit() {
    let alternate = Ipv4Addr::new(127, 0, 0, 2);
    let source = if TcpListener::bind((alternate, 0)).await.is_ok() {
        alternate.into()
    } else {
        Ipv4Addr::LOCALHOST.into()
    };
    for h2 in [true, false] {
        let (url, tls, server) = server(h2, source).await;
        let dir = assets();
        let mut config = runtime_config(dir.path(), Some(source));
        let mut plan = config.geodata.take().unwrap();
        plan.config.outbound = "direct".into(); // default outbound is blackhole
        let service = Service::new(
            plan,
            config.dispatcher,
            config.log,
            CancellationToken::new(),
        );
        let mut plan = Arc::try_unwrap(service.plan).ok().unwrap();
        let table = service.connector.dispatcher.routing.snapshot();
        let router = &table.compiled.as_ref().unwrap().0;
        for (path, error) in [
            ("missing", Some("unexpected status code: 404")),
            ("broken", Some("decode")),
            ("site", None),
        ] {
            plan.config.assets = vec![
                Asset {
                    url: format!("{url}/redirect"),
                    ..asset("geoip.dat")
                },
                Asset {
                    url: format!("{url}/{path}"),
                    ..asset("sites.dat")
                },
            ];
            let result = timeout(
                Duration::from_secs(5),
                plan.execute(&service.connector, Some(&tls)),
            )
            .await
            .unwrap();
            let ip = fs::read(dir.path().join("geoip.dat")).unwrap();
            let site = fs::read(dir.path().join("sites.dat")).unwrap();
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
            if let Some(expected) = error {
                let e = result.unwrap_err().to_string();
                assert!(e.contains(expected), "{e}");
                assert_eq!(ip, ips(1));
                assert_eq!(site, sites("old.test"));
                assert!(matches(router, "192.0.2.1") && matches(router, "old.test"));
            } else {
                result.unwrap();
                assert_eq!(ip, [b"\x12\x01\x00".as_slice(), &ips(2)].concat());
                assert_eq!(
                    site,
                    [b"\x12\x01\x00".as_slice(), &sites("new.test")].concat()
                );
                assert!(matches(router, "192.0.2.2") && matches(router, "new.test"));
            }
        }
        server.abort();
    }
}
