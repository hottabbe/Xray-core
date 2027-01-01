use std::sync::Arc;

use http::{HeaderValue, Version, header};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{
        TransportConfig,
        chimera::{Config, Route12},
        tls,
    },
};
use xrustcore_session::CancellationToken;

use super::{ChimeraConfig, ClientPlan, Mode, Route12Config, TrafficProfile, valid_http_host};
use crate::{
    DialContext, MemoryStreamConfig, SecurityType, StreamConfig, TransportError, TransportRegistry,
};

mod backend;
mod flow;
#[cfg(unix)]
mod relay;
mod site;
mod wire;

fn config() -> Config {
    Config {
        host: "entry.test".into(),
        path: "api/stream/?q=a+b".into(),
        token: "token".into(),
        ..Config::default()
    }
}

fn route(direct: &str) -> Route12 {
    Route12 {
        version: 1,
        sni: "entry.test".into(),
        key: "07".repeat(32),
        direct: direct.into(),
        bootstrap_port: if direct == "resume-only" { 8443 } else { 0 },
        ..Default::default()
    }
}

fn tls() -> tls::Config {
    tls::Config {
        min_version: "1.2".into(),
        max_version: "1.2".into(),
        server_name: "entry.test".into(),
        next_protocol: vec!["h2".into()],
        fingerprint: "yandex".into(),
        ..Default::default()
    }
}

fn tunnel() -> tls::Config {
    tls::Config {
        min_version: "1.3".into(),
        max_version: "1.3".into(),
        server_name: "entry.test".into(),
        ..Default::default()
    }
}

fn memory(cfg: Config, settings: Option<tls::Config>) -> MemoryStreamConfig {
    let msg = TypedMessage::pack(&cfg);
    assert_eq!(msg.r#type, "xray.transport.internet.chimera.Config");
    MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "chimera".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "chimera".into(),
            settings: Some(msg),
        }],
        security_type: if settings.is_some() {
            "tls".into()
        } else {
            String::new()
        },
        security_settings: settings.iter().map(TypedMessage::pack).collect(),
        ..Default::default()
    })
    .unwrap()
}

fn client(cfg: Config, settings: tls::Config) -> Result<ClientPlan, TransportError> {
    ClientPlan::new(
        &memory(cfg, Some(settings)),
        &"127.0.0.1:443".parse().unwrap(),
    )
}

#[test]
fn defaults_and_normalized_subpaths() {
    let c = ChimeraConfig::try_from(Config::default()).unwrap();
    assert_eq!(c.mode, Mode::StreamOne);
    assert_eq!(c.traffic, TrafficProfile::Standard);
    assert_eq!(c.path, "/");
    assert_eq!(c.breaker_path(), "/16kb/");
    assert_eq!(c.subpath("probe/204"), "/probe/204");
    assert_eq!(
        (c.client_header_limit, c.server_header_limit),
        (262144, 8192)
    );
    assert_eq!((&*c.index, &*c.not_found), ("index.html", "404.html"));
    let c = ChimeraConfig::try_from(config()).unwrap();
    assert_eq!(c.path, "/api/stream/");
    assert_eq!(c.query, "q=a+b");
    assert_eq!(c.breaker_path(), "/api/stream/16kb/");
    assert_eq!(c.subpath("probe/64k"), "/api/stream/probe/64k");
}

#[test]
fn reject_bad_fields_and_check_inclusive_limits() {
    for bad in [
        Config {
            path: "a".repeat(2049),
            ..config()
        },
        Config {
            path: "x\0".into(),
            ..config()
        },
        Config {
            token: "a=b".into(),
            ..config()
        },
        Config {
            token: "abc===".into(),
            ..config()
        },
        Config {
            token: "a".repeat(513),
            ..config()
        },
        Config {
            mode: "stream-up".into(),
            ..config()
        },
        Config {
            traffic_profile: "feed".into(),
            ..config()
        },
        Config {
            open_timeout_ms: 999,
            ..config()
        },
        Config {
            open_timeout_ms: 120001,
            ..config()
        },
        Config {
            reuse_timeout_ms: 499,
            ..config()
        },
        Config {
            reuse_timeout_ms: 60001,
            ..config()
        },
        Config {
            reuse_timeout_ms: 1000,
            open_timeout_ms: 1000,
            ..config()
        },
        Config {
            tcp_not_sent_lowat: 4095,
            ..config()
        },
        Config {
            tcp_not_sent_lowat: 262145,
            ..config()
        },
        Config {
            max_header_bytes: -1,
            ..config()
        },
        Config {
            max_header_bytes: 1048577,
            ..config()
        },
        Config {
            index_file: "..".into(),
            ..config()
        },
        Config {
            not_found_file: "../x".into(),
            ..config()
        },
        Config {
            server_header: "x\r\n".into(),
            ..config()
        },
        Config {
            web_root: "e".repeat(4097),
            ..config()
        },
    ] {
        assert!(ChimeraConfig::try_from(bad).is_err());
    }
    for value in [
        "//entry.test",
        "file:///tmp",
        "https://a@entry.test/",
        "http://",
        "https://entry.test/\t",
        "https://entry.test/%gh",
    ] {
        assert!(
            ChimeraConfig::try_from(Config {
                redirect_url: value.into(),
                ..config()
            })
            .is_err()
        );
    }
    for (open_timeout_ms, reuse_timeout_ms, tcp_not_sent_lowat) in
        [(1000, 500, 4096), (120000, 60000, 262144)]
    {
        let c = ChimeraConfig::try_from(Config {
            open_timeout_ms,
            reuse_timeout_ms,
            tcp_not_sent_lowat,
            max_header_bytes: 1 << 20,
            token: "AZaz09._~+/-==".into(),
            path: "a".repeat(2048),
            ..config()
        })
        .unwrap();
        assert_eq!(c.server_header_limit, 1 << 20);
    }
}

#[test]
fn browser_defaults_fresh_headers_and_constant_bearer_match() {
    let p = client(config(), tls()).unwrap();
    let mut req = p.stream_request().unwrap();
    assert_eq!(req.version(), Version::HTTP_2);
    assert_eq!(req.uri(), "https://entry.test/api/stream/?q=a+b");
    let h = req.headers_mut();
    assert_eq!(
        h["sec-ch-ua"],
        r#""Chromium";v="156", "Not)A;Brand";v="24", "YaBrowser";v="26""#
    );
    assert_eq!(
        h["user-agent"],
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.118 YaBrowser/26.12.1.118.00 Mobile Safari/537.36"
    );
    assert_eq!(h["accept-language"], "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7");
    assert_eq!(h["accept-encoding"], "gzip, deflate, br, zstd, sdch");
    assert_eq!(h["priority"], "u=1, i");
    assert_eq!(h["origin"], "https://entry.test");
    assert_eq!(h["referer"], "https://entry.test/");
    assert_eq!(h["authorization"], "Bearer token");
    assert!(h["authorization"].is_sensitive());
    assert!(p.config().authorized(h));
    h.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer token"),
    );
    assert!(!p.config().authorized(h));
    h.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("bearer token"),
    );
    assert!(!p.config().authorized(h));
    h.clear();
    assert!(!p.config().authorized(h));
    assert!(p.config().authorized(p.stream_request().unwrap().headers()));
}

#[test]
fn header_validation_and_overrides() {
    for (name, value) in [
        ("X Name", "v"),
        ("X-Foo", "v\x7f"),
        ("X-Foo", " a"),
        ("X-Foo", "v\t"),
        ("Proxy-Connection", "close"),
        ("Keep-Alive", "timeout=3"),
        ("Te", "gzip"),
        ("HOST", "x"),
        ("Connection", "close"),
        ("Upgrade", "x"),
        ("Transfer-Encoding", "chunked"),
        ("Content-Length", "1"),
        ("Authorization", "a"),
        (":path", "/"),
    ] {
        let mut c = config();
        c.headers.insert(name.into(), value.into());
        assert!(ChimeraConfig::try_from(c).is_err(), "{name}");
    }
    let mut c = config();
    c.headers.insert("Priority".into(), "u=5".into());
    c.headers.insert("priority".into(), "u=2".into());
    assert!(ChimeraConfig::try_from(c.clone()).is_err());
    c.headers.remove("priority");
    c.headers.insert("TE".into(), "trailers".into());
    c.headers.insert("User-Agent".into(), "custom".into());
    c.headers
        .insert("Origin".into(), "https://other.test".into());
    let req = client(c, tls()).unwrap().stream_request().unwrap();
    assert_eq!(req.headers()["priority"], "u=5");
    assert_eq!(req.headers()["origin"], "https://other.test");
    assert!(!req.headers().contains_key("sec-ch-ua"));
}

#[test]
fn destination_authority_and_host_ports() {
    let dest = "127.0.0.1:8443".parse().unwrap();
    for (host, expected) in [
        ("", "entry.test:8443"),
        ("entry.test:9443", "entry.test:9443"),
        ("Entry.test.", "Entry.test.:8443"),
    ] {
        let p = ClientPlan::new(
            &memory(
                Config {
                    host: host.into(),
                    ..config()
                },
                Some(tls()),
            ),
            &dest,
        )
        .unwrap();
        assert_eq!(p.authority().as_str(), expected);
        assert_eq!(p.verify_name(), "entry.test");
    }
    for host in [
        "other.test",
        "entry.test@entry.test",
        "entry.test/extra",
        "entry.test:65536",
        "entry.test:bad",
    ] {
        assert!(
            client(
                Config {
                    host: host.into(),
                    ..config()
                },
                tls()
            )
            .is_err()
        );
    }
    assert!(valid_http_host("ENTRY.test.:8443", "entry.test"));
    assert!(valid_http_host("entry.test", "entry.test:8443"));
    assert!(!valid_http_host("entry.test:443", "entry.test:8443"));
    assert!(valid_http_host("[::1]:8443", "::1"));
    let p = ClientPlan::new(
        &memory(
            Config::default(),
            Some(tls::Config {
                server_name: "::1".into(),
                ..tls()
            }),
        ),
        &dest,
    )
    .unwrap();
    assert_eq!(p.authority().as_str(), "[::1]:8443");
}

#[test]
fn route12_accepts_tls_preferences_and_certificate_entries() {
    let cfg = Config {
        route12: Some(route("")),
        ..config()
    };
    let mut settings = tls::Config {
        cipher_suites: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        curve_preferences: vec!["CurveP256".into()],
        ..tls()
    };
    client(cfg.clone(), settings.clone()).unwrap();
    settings.certificate.push(tls::Certificate {
        key_path: "client.key".into(),
        certificate_path: "client.pem".into(),
        ..Default::default()
    });
    client(cfg, settings).unwrap();
}

#[test]
fn go_config_and_dial_boundaries_for_ordinary_tls() {
    use serde_json::json;
    use xrustcore_config::{ConfigValue, build_config};
    use xrustcore_proto::xray::app::proxyman::SenderConfig;

    // Paired with Go StreamConfig.Build -> Chimera.Dial: ordinary profile
    // pins are accepted by Build and rejected by the strict authority check.
    for (mode, field, value, builds, plans) in [
        (
            "stream-one",
            "pinnedPeerCertSha256",
            json!("ab".repeat(32)),
            true,
            false,
        ),
        (
            "chimera-16kb",
            "verifyPeerCertByName",
            json!("entry.test"),
            true,
            false,
        ),
        ("stream-one", "allowInsecure", json!(true), false, false),
        (
            "chimera-16kb",
            "masterKeyLog",
            json!("unused.log"),
            true,
            true,
        ),
        ("stream-one", "echConfigList", json!("AQIE"), true, true),
        ("stream-one", "echServerKeys", json!("AQIE"), true, true),
    ] {
        let mut settings = json!({
            "minVersion": "1.2", "maxVersion": "1.3", "fingerprint": "yandex",
            "alpn": ["h2"], "serverName": "entry.test"
        });
        settings[field] = value;
        let built = build_config(&ConfigValue::Json(json!({
            "outbounds": [{"protocol": "freedom", "streamSettings": {
                "network": "chimera", "security": "tls",
                "chimeraSettings": {"mode": mode, "host": "entry.test"},
                "tlsSettings": settings
            }}]
        })));
        assert_eq!(built.is_ok(), builds, "{field}");
        if let Ok(built) = built {
            let sender: SenderConfig = built.outbound[0]
                .sender_settings
                .as_ref()
                .unwrap()
                .unpack()
                .unwrap();
            let memory = MemoryStreamConfig::try_from(sender.stream_settings.unwrap()).unwrap();
            memory.validate_chimera_settings().unwrap();
            memory.validate_chimera_role(false).unwrap();
            let dest = "127.0.0.1:443".parse().unwrap();
            assert_eq!(ClientPlan::new(&memory, &dest).is_ok(), plans, "{field}");
        }
    }

    let mut settings = tunnel();
    settings.ech_socket_settings = Some(Default::default());
    let cfg = Config {
        route12: Some(route("tls13-full")),
        ..config()
    };
    client(cfg.clone(), settings.clone()).unwrap();
    settings.ech_server_keys = vec![1];
    assert!(client(cfg, settings).is_err());
}

#[test]
fn strict_tls_matrix() {
    for (min, max, ok) in [
        ("1.2", "1.2", true),
        ("1.2", "1.3", true),
        ("1.3", "1.3", true),
        ("1.3", "1.2", false),
        ("", "", false),
        ("1.1", "1.2", false),
    ] {
        let t = tls::Config {
            min_version: min.into(),
            max_version: max.into(),
            ..tls()
        };
        assert_eq!(client(config(), t.clone()).is_ok(), ok);
        assert_eq!(
            client(
                Config {
                    route12: Some(route("")),
                    ..config()
                },
                t
            )
            .is_ok(),
            min == "1.2" && max == "1.2"
        );
    }
    for bad in [
        tls::Config {
            fingerprint: "chrome".into(),
            ..tls()
        },
        tls::Config {
            next_protocol: vec!["h2".into(), "http/1.1".into()],
            ..tls()
        },
        tls::Config {
            ech_config_list: "invalid".into(),
            ..tls()
        },
        tls::Config {
            verify_peer_cert_by_name: vec!["other.test".into()],
            ..tls()
        },
    ] {
        assert!(client(config(), bad).is_err());
    }
    let dest = "entry.test:443".parse().unwrap();
    let mut m = memory(config(), Some(tls()));
    m.tls.verification = crate::tls::PeerVerification::AllowInsecure;
    assert!(ClientPlan::new(&m, &dest).is_err());
    m.security_type = SecurityType::Reality;
    assert!(matches!(
        m.validate_chimera_settings(),
        Err(TransportError::UnsupportedSecurity(SecurityType::Reality))
    ));
    assert!(ClientPlan::new(&memory(config(), None), &dest).is_err());
}

#[test]
fn dedicated_tls13_roles_and_identity() {
    let c = Config {
        route12: Some(route("tls13-full")),
        ..config()
    };
    assert!(client(c.clone(), tunnel()).is_ok());
    for bad in [
        tls::Config {
            next_protocol: vec!["h2".into()],
            ..tunnel()
        },
        tls::Config {
            fingerprint: "yandex".into(),
            ..tunnel()
        },
        tls::Config {
            enable_session_resumption: true,
            ..tunnel()
        },
        tls::Config {
            min_version: "1.2".into(),
            ..tunnel()
        },
        tls::Config {
            server_name: "other.test".into(),
            ..tunnel()
        },
    ] {
        assert!(client(c.clone(), bad).is_err());
    }
    assert!(
        client(
            Config {
                token: String::new(),
                ..c.clone()
            },
            tunnel()
        )
        .is_err()
    );
    assert!(
        client(
            Config {
                tls13_tunnel: true,
                ..c
            },
            tunnel()
        )
        .is_err()
    );
    let server = Config {
        tls13_tunnel: true,
        ..config()
    };
    assert!(
        memory(server.clone(), Some(tunnel()))
            .validate_chimera_settings()
            .is_err()
    );
    let t = tls::Config {
        certificate: vec![tls::Certificate::default()],
        ..tunnel()
    };
    memory(server.clone(), Some(t.clone()))
        .validate_chimera_settings()
        .unwrap();
    assert!(client(server, t).is_err());
}

#[test]
fn resume_only_requires_same_name_resumption_and_distinct_port() {
    let c = Config {
        route12: Some(route("resume-only")),
        ..config()
    };
    let t = tls::Config {
        enable_session_resumption: true,
        ..tls()
    };
    assert!(client(c.clone(), tls()).is_err());
    assert!(client(c.clone(), t.clone()).is_ok());
    assert!(
        ClientPlan::new(
            &memory(c.clone(), Some(t.clone())),
            &"entry.test:8443".parse().unwrap()
        )
        .is_err()
    );
    for host in [
        "[entry.test]:443",
        "entry.test:0",
        "entry.test.",
        "other.test",
    ] {
        assert!(
            client(
                Config {
                    host: host.into(),
                    ..c.clone()
                },
                t.clone()
            )
            .is_err()
        );
    }
    let mut r = Route12 {
        sni: "other.test".into(),
        ..route("")
    };
    assert!(
        client(
            Config {
                route12: Some(r.clone()),
                ..config()
            },
            tls()
        )
        .is_ok()
    );
    r.require_same_name = true;
    assert!(
        client(
            Config {
                route12: Some(r),
                ..config()
            },
            tls()
        )
        .is_err()
    );
}

#[tokio::test]
async fn registered_dialer_validates_before_network() {
    let reg = TransportRegistry::new();
    let ctx = |c, t| {
        DialContext::new(
            "entry.test:443".parse().unwrap(),
            Arc::new(memory(c, t)),
            CancellationToken::new(),
        )
    };
    assert!(matches!(
        reg.dial(ctx(config(), None)).await,
        Err(TransportError::InvalidConfig(_))
    ));
    for c in [
        config(),
        Config {
            route12: Some(route("")),
            ..config()
        },
    ] {
        assert!(matches!(
            reg.dial(ctx(
                c,
                Some(tls::Config {
                    disable_system_root: true,
                    ..tls()
                })
            ))
            .await,
            Err(TransportError::Certificate(_))
        ));
    }
    let d = ctx(config(), Some(tls()));
    d.cancel.cancel();
    assert!(matches!(reg.dial(d).await, Err(TransportError::Cancelled)));
}
