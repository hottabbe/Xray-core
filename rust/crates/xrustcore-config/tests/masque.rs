use serde_json::{Value, json};
use xrustcore_config::{ConfigValue, build_config};
use xrustcore_proto::xray::{
    app::proxyman::{ReceiverConfig, SenderConfig},
    proxy::masque as masque_proxy,
    transport::internet::{masque, splithttp},
};
use xrustcore_util::base64;

const GO_PKCS8_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze+hRANCAATYzRLqXGfy+KAMESSJPtz6Z1TE1s7ea+E73yKVyBCpf6WonS0qNgwMqaTWx8ntSyjT4ZnWYn8uaW1onDEKWw9I";
const GO_SEC1_B64: &str = "MHcCAQEEIAEjRWeJq83vASNFZ4mrze8BI0VniavN7wEjRWeJq83voAoGCCqGSM49AwEHoUQDQgAE2M0S6lxn8vigDBEkiT7c+mdUxNbO3mvhO98ilcgQqX+lqJ0tKjYMDKmk1sfJ7Uso0+GZ1mJ/LmltaJwxClsPSA==";
const GO_PUB_B64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2M0S6lxn8vigDBEkiT7c+mdUxNbO3mvhO98ilcgQqX+lqJ0tKjYMDKmk1sfJ7Uso0+GZ1mJ/LmltaJwxClsPSA==";

fn build(raw: Value) -> xrustcore_proto::xray::core::Config {
    build_config(&ConfigValue::Json(raw)).unwrap()
}

fn outbound_stream(raw: Value) -> (SenderConfig, masque::Config) {
    let mut config = build(json!({"outbounds": [raw]}));
    assert_eq!(config.outbound.len(), 1);
    let sender: SenderConfig = config
        .outbound
        .remove(0)
        .sender_settings
        .unwrap()
        .unpack()
        .unwrap();
    let stream = sender.stream_settings.as_ref().unwrap();
    let transport = stream
        .transport_settings
        .iter()
        .find(|entry| entry.protocol_name == "masque")
        .unwrap();
    let masque: masque::Config = transport.settings.as_ref().unwrap().unpack().unwrap();
    (sender, masque)
}

fn warp_config(extra: Value) -> Value {
    let mut masque = json!({
        "warp": {
            "privateKey": GO_SEC1_B64,
            "publicKey": GO_PUB_B64,
            "address": ["172.16.0.2", "2606:4700:110:8a36::2/128"]
        }
    });
    if let (Some(obj), Some(extra)) = (masque.as_object_mut(), extra.as_object()) {
        for (k, v) in extra {
            obj.insert(k.clone(), v.clone());
        }
    }
    json!({
        "protocol": "masque",
        "settings": {"address": "cloudflareaccess.com", "port": 443},
        "streamSettings": {"network": "masque", "security": "tls", "masqueSettings": masque}
    })
}

#[test]
fn masque_warp_builds_proto_and_defaults_host_path() {
    let (_, cfg) = outbound_stream(warp_config(json!({})));
    assert_eq!(cfg.host, "cloudflareaccess.com");
    assert_eq!(cfg.path, "/");
    let warp = cfg.warp.unwrap();
    assert_eq!(
        warp.private_key,
        base64::STANDARD.decode(GO_PKCS8_B64).unwrap()
    );
    assert_eq!(
        warp.public_key,
        base64::STANDARD.decode(GO_PUB_B64).unwrap()
    );
    assert_eq!(warp.address, ["172.16.0.2/32", "2606:4700:110:8a36::2/128"]);
    let xmux = cfg.xmux.unwrap();
    assert_eq!(xmux.max_connections.unwrap().from, 1);
    assert_eq!(xmux.max_connections.unwrap().to, 1);
    assert_eq!(xmux.h_max_reusable_secs.unwrap().from, 1800);
    assert_eq!(xmux.h_max_reusable_secs.unwrap().to, 3000);

    let (_, cfg) = outbound_stream(warp_config(json!({
        "host": "example.com",
        "path": "/warp",
        "warp": {
            "privateKey": GO_PKCS8_B64,
            "publicKey": GO_PUB_B64,
            "address": ["172.16.0.2/32"]
        }
    })));
    assert_eq!(cfg.host, "example.com");
    assert_eq!(cfg.path, "/warp");
    assert_eq!(cfg.warp.unwrap().address, ["172.16.0.2/32"]);
}

#[test]
fn masque_headers_path_user_and_xmux_match_go() {
    let (_, cfg) = outbound_stream(json!({
        "protocol": "masque",
        "settings": {"address": "example.com", "port": 443},
        "streamSettings": {
            "network": "masque",
            "security": "tls",
            "masqueSettings": {
                "host": "example.com:8443",
                "path": "/well-known/masque/ip/{target}/{ipproto}/",
                "user": "u",
                "pass": "p:q",
                "headers": {"X-Token": "a"}
            }
        }
    }));
    assert_eq!(cfg.host, "example.com:8443");
    assert_eq!(cfg.path, "/well-known/masque/ip/*/*/");
    assert_eq!(cfg.headers["Authorization"], "Basic dTpwOnE=");
    assert_eq!(cfg.headers["X-Token"], "a");
    assert!(cfg.warp.is_none());

    let (_, cfg) = outbound_stream(json!({
        "protocol": "masque",
        "settings": {"address": "example.com", "port": 443},
        "streamSettings": {
            "network": "masque",
            "security": "tls",
            "masqueSettings": {"path": "/masque/ip{?target,ipproto}"}
        }
    }));
    assert_eq!(cfg.path, "/masque/ip?target=*&ipproto=*");
    let xmux: Option<splithttp::XmuxConfig> = cfg.xmux;
    assert_eq!(xmux.unwrap().max_connections.unwrap().to, 1);
}

#[test]
fn masque_warp_and_headers_reject_invalid_inputs() {
    let invalid = [
        warp_config(json!({"user": "u"})),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"warp": {}}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"warp": {
                    "privateKey": "bm90IGEga2V5",
                    "publicKey": GO_PUB_B64,
                    "address": ["172.16.0.2"]
                }}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"warp": {
                    "privateKey": GO_SEC1_B64,
                    "publicKey": GO_PKCS8_B64,
                    "address": ["172.16.0.2"]
                }}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"warp": {
                    "privateKey": GO_SEC1_B64,
                    "publicKey": GO_PUB_B64,
                    "address": ["172.16.0.2", "172.16.0.3"]
                }}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"warp": {
                    "privateKey": GO_SEC1_B64,
                    "publicKey": GO_PUB_B64,
                    "address": []
                }}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"path": "/masque/{target}/{ipproto}/{dns}"}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"path": "masque"}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"host": "example.com/path"}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"headers": {"host": "example.com"}}
            }
        }),
        json!({
            "protocol": "masque",
            "settings": {"address": "example.com", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "masqueSettings": {"headers": {"Capsule-Protocol": "?0"}}
            }
        }),
    ];
    for input in invalid {
        let result = build_config(&ConfigValue::Json(json!({"outbounds": [input]})));
        assert!(result.is_err(), "{result:?}");
    }
}

#[test]
fn masque_proxy_server_and_client_settings_build_go_compatible_proto() {
    let config = build(json!({
        "inbounds": [{
            "tag": "masque-in",
            "protocol": "masque",
            "listen": "127.0.0.1",
            "port": 443,
            "settings": {
                "clients": [{"email": "u@example.com", "pass": "p:q", "level": 1}],
                "address": ["10.13.0.1/24", "fd13::1/64"],
                "mtu": 1400
            },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "masqueSettings": {}
            }
        }],
        "outbounds": [{
            "tag": "masque-out",
            "protocol": "masque",
            "settings": {
                "address": "example.com",
                "port": 443,
                "remoteDNS": ["192.0.2.53"]
            },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "masqueSettings": {
                    "path": "/connect-ip",
                    "user": "u@example.com",
                    "pass": "p:q"
                }
            }
        }]
    }));
    let server: masque_proxy::ServerConfig = config.inbound[0]
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    assert_eq!(server.address, ["10.13.0.1/24", "fd13::1/64"]);
    assert_eq!(server.mtu, 1400);
    assert_eq!(server.users.len(), 1);
    assert_eq!(server.users[0].email, "u@example.com");
    assert_eq!(server.users[0].level, 1);
    let account: masque_proxy::Account =
        server.users[0].account.as_ref().unwrap().unpack().unwrap();
    assert_eq!(account.password, "p:q");
    let receiver: ReceiverConfig = config.inbound[0]
        .receiver_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    assert_eq!(receiver.stream_settings.unwrap().protocol_name, "masque");

    let client: masque_proxy::ClientConfig = config.outbound[0]
        .proxy_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    let server = client.server.unwrap();
    assert_eq!(server.port, 443);
    assert_eq!(client.remote_dns, ["192.0.2.53"]);
    let sender: SenderConfig = config.outbound[0]
        .sender_settings
        .as_ref()
        .unwrap()
        .unpack()
        .unwrap();
    assert_eq!(sender.stream_settings.unwrap().protocol_name, "masque");
}

#[test]
fn masque_proxy_settings_reject_invalid_inputs() {
    let inbound = |settings: Value| {
        build_config(&ConfigValue::Json(json!({
            "inbounds": [{
                "tag": "masque-in",
                "protocol": "masque",
                "listen": "127.0.0.1",
                "port": 443,
                "settings": settings,
                "streamSettings": {"network": "masque", "security": "tls"}
            }]
        })))
    };
    for bad in [
        json!({"users": [{"email": "u:v", "pass": "p"}], "address": ["10.13.0.1/24"]}),
        json!({"users": [{"email": "", "pass": "p"}], "address": ["10.13.0.1/24"]}),
        json!({"users": [{"email": "u", "pass": ""}], "address": ["10.13.0.1/24"]}),
        json!({"users": [{"email": "u", "pass": "p"}, {"email": "U", "pass": "q"}],
            "address": ["10.13.0.1/24"]}),
        json!({"users": [{"email": "u", "pass": "p"}]}),
        json!({"users": [{"email": "u", "pass": "p"}], "address": ["10.13.0.1"]}),
        json!({"users": [{"email": "u", "pass": "p"}],
            "address": ["10.13.0.1/24", "10.14.0.1/24"]}),
        json!({"users": [{"email": "u", "pass": "p"}],
            "address": ["fd13::1/64", "fd14::1/64"]}),
        json!({"users": [{"email": "u", "pass": "p"}], "address": ["10.13.0.1/24"],
            "mtu": 1000}),
        json!({"users": [{"email": "u", "pass": "p"}], "address": ["10.13.0.1/24"],
            "mtu": 70000}),
    ] {
        assert!(inbound(bad.clone()).is_err(), "{bad}");
    }
    let outbound = |settings: Value| {
        build_config(&ConfigValue::Json(json!({
            "outbounds": [{
                "protocol": "masque",
                "settings": settings,
                "streamSettings": {"network": "masque", "security": "tls"}
            }]
        })))
    };
    for bad in [
        json!({"address": "example.com"}),
        json!({"address": "example.com", "port": 443, "remoteDNS": ["not-an-ip"]}),
        json!({"address": "example.com", "port": 443, "remoteDNS": ["1.2.3.4:53"]}),
    ] {
        assert!(outbound(bad.clone()).is_err(), "{bad}");
    }
    assert!(outbound(json!({"address": "example.com", "port": 443})).is_ok());
    assert!(inbound(json!({"address": ["10.13.0.1/24"]})).is_ok());
}

#[test]
fn masque_transport_on_wrong_proxy_is_rejected() {
    let result = build_config(&ConfigValue::Json(json!({
        "outbounds": [{
            "protocol": "freedom",
            "streamSettings": {"network": "masque", "security": "tls"}
        }]
    })));
    assert!(result.is_err());
}
