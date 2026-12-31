use std::net::{Ipv4Addr, Ipv6Addr};

use xrustcore_net::{Address, Network};
use xrustcore_proto::{
    Message, TypedMessage,
    typed_message::TypedMessageError,
    xray::{
        common::net::{IpOrDomain, ip_or_domain},
        transport::internet::{SocketConfig, TransportConfig, raw, tls},
    },
};
use xrustcore_transport::{
    MemoryStreamConfig, SecurityType, StreamConfig, TransportError, TransportSettings,
    unified_protocol_name,
};

#[test]
fn normalizes_go_protocol_aliases() {
    for (input, expected) in [
        ("", "raw"),
        ("tcp", "raw"),
        ("raw", "raw"),
        ("splithttp", "xhttp"),
        ("xhttp", "xhttp"),
        ("ws", "websocket"),
        ("websocket", "websocket"),
        ("httpupgrade", "httpupgrade"),
        ("TCP", "TCP"),
    ] {
        assert_eq!(unified_protocol_name(input), expected);
    }
}

#[test]
fn converts_effective_proto_settings_and_tcp_endpoint() {
    let proxy_settings = TypedMessage::pack(&raw::Config {
        accept_proxy_protocol: true,
        ..Default::default()
    });
    let tls_settings = TypedMessage::pack(&tls::Config::default());
    let config = StreamConfig {
        address: Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(
                Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets().to_vec(),
            )),
        }),
        port: 65535,
        protocol_name: "tcp".into(),
        transport_settings: vec![
            TransportConfig {
                protocol_name: "grpc".into(),
                settings: None,
            },
            TransportConfig {
                protocol_name: String::new(),
                settings: Some(proxy_settings),
            },
            TransportConfig {
                protocol_name: "raw".into(),
                settings: None,
            },
        ],
        security_type: tls_settings.r#type.clone(),
        security_settings: vec![TypedMessage::default(), tls_settings.clone()],
        socket_settings: Some(SocketConfig {
            dialer_proxy: "out".into(),
            ..Default::default()
        }),
        tcpmasks: vec![TypedMessage::default()],
        ..Default::default()
    };
    let bytes = config.encode_to_vec();
    let memory =
        MemoryStreamConfig::try_from(StreamConfig::decode(bytes.as_slice()).unwrap()).unwrap();

    assert_eq!(memory.protocol_name, "raw");
    let dest = memory.destination().unwrap().unwrap();
    assert_eq!(dest.address, Address::Ipv4(Ipv4Addr::LOCALHOST));
    assert_eq!(dest.port.get(), 65535);
    assert_eq!(dest.network, Network::Tcp);
    assert!(matches!(
        memory.transport_settings,
        Some(TransportSettings::Raw(raw::Config {
            accept_proxy_protocol: true,
            ..
        }))
    ));
    assert_eq!(memory.security_type, SecurityType::Tls);
    assert_eq!(memory.security_settings, Some(tls_settings));
    assert_eq!(memory.dialer_proxy(), Some("out"));
    assert_eq!(memory.finalmask.tcp.len(), 1);
}

#[test]
fn preserves_opaque_settings_for_future_transports() {
    let settings = TypedMessage {
        r#type: "future.Config".into(),
        value: vec![0xff],
    };
    let memory = MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "xhttp".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "splithttp".into(),
            settings: Some(settings.clone()),
        }],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(memory.protocol_name, "xhttp");
    assert!(
        matches!(memory.transport_settings, Some(TransportSettings::Typed(value)) if value == settings)
    );
}

#[test]
fn recognizes_security_and_rejects_unknown_or_inconsistent_types() {
    for (name, expected) in [
        ("", SecurityType::None),
        ("none", SecurityType::None),
        ("tls", SecurityType::Tls),
        ("xray.transport.internet.tls.Config", SecurityType::Tls),
        ("reality", SecurityType::Reality),
        (
            "xray.transport.internet.reality.Config",
            SecurityType::Reality,
        ),
    ] {
        assert_eq!(name.parse::<SecurityType>().unwrap(), expected);
    }
    assert!(matches!(
        MemoryStreamConfig::try_from(StreamConfig { security_type: "xtls".into(), ..Default::default() }),
        Err(TransportError::UnknownSecurity(name)) if name == "xtls"
    ));
    assert!(matches!(
        MemoryStreamConfig::try_from(StreamConfig {
            security_settings: vec![TypedMessage::pack(&tls::Config::default())],
            ..Default::default()
        }),
        Err(TransportError::InvalidConfig(_))
    ));
    let default = MemoryStreamConfig::try_from(StreamConfig::default()).unwrap();
    assert_eq!(default.security_type, SecurityType::None);
    assert!(default.destination().unwrap().is_none());
}

#[test]
fn rejects_malformed_endpoint_and_settings() {
    for port in [65536, u32::MAX] {
        assert!(matches!(
            MemoryStreamConfig::try_from(StreamConfig {
                port,
                ..Default::default()
            }),
            Err(TransportError::InvalidConfig(_))
        ));
    }
    for len in 0..=32 {
        let config = StreamConfig {
            address: Some(IpOrDomain {
                address: Some(ip_or_domain::Address::Ip(vec![0; len])),
            }),
            ..Default::default()
        };
        assert_eq!(
            MemoryStreamConfig::try_from(config).is_ok(),
            matches!(len, 4 | 16)
        );
    }
    assert!(matches!(
        MemoryStreamConfig::try_from(StreamConfig {
            address: Some(IpOrDomain::default()),
            ..Default::default()
        }),
        Err(TransportError::InvalidConfig(_))
    ));
    let config = StreamConfig {
        address: Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(
                Ipv6Addr::LOCALHOST.octets().to_vec(),
            )),
        }),
        ..Default::default()
    };
    assert_eq!(
        MemoryStreamConfig::try_from(config).unwrap().address,
        Some(Address::Ipv6(Ipv6Addr::LOCALHOST))
    );
    let with_raw = |settings| StreamConfig {
        transport_settings: vec![TransportConfig {
            protocol_name: "tcp".into(),
            settings,
        }],
        ..Default::default()
    };
    assert!(matches!(
        MemoryStreamConfig::try_from(with_raw(None)),
        Err(TransportError::InvalidConfig(_))
    ));
    assert!(matches!(
        MemoryStreamConfig::try_from(with_raw(Some(TypedMessage::pack(&tls::Config::default())))),
        Err(TransportError::TypedMessage(
            TypedMessageError::TypeMismatch { .. }
        ))
    ));
    let mut invalid = TypedMessage::pack(&raw::Config::default());
    invalid.value = vec![0xff];
    assert!(matches!(
        MemoryStreamConfig::try_from(with_raw(Some(invalid))),
        Err(TransportError::TypedMessage(
            TypedMessageError::InvalidPayload { .. }
        ))
    ));
}

#[test]
fn fuzz_like_byte_inputs_do_not_panic() {
    let mut seed = 0x1234_5678_u32;
    for len in 0..128 {
        for _ in 0..16 {
            let bytes: Vec<_> = (0..len)
                .map(|_| {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    (seed >> 24) as u8
                })
                .collect();
            if let Ok(config) = StreamConfig::decode(bytes.as_slice()) {
                let _ = MemoryStreamConfig::try_from(config);
            }
            let mut raw = TypedMessage::pack(&raw::Config::default());
            raw.value = bytes;
            let _ = MemoryStreamConfig::try_from(StreamConfig {
                transport_settings: vec![TransportConfig {
                    protocol_name: "raw".into(),
                    settings: Some(raw),
                }],
                ..Default::default()
            });
        }
    }
}

#[test]
fn maps_proto_socket_options_to_net_listen_and_dial_types() {
    use xrustcore_net::TproxyMode;
    use xrustcore_proto::xray::transport::internet::{
        CustomSockopt, socket_config::TProxyMode as ProtoTproxy,
    };

    let config = SocketConfig {
        mark: 7,
        tfo: 32,
        tproxy: ProtoTproxy::Redirect as i32,
        receive_original_dest_address: true,
        accept_proxy_protocol: true,
        tcp_keep_alive_interval: 7,
        tcp_keep_alive_idle: 30,
        tcp_congestion: "cubic".into(),
        interface: "lo".into(),
        v6only: true,
        tcp_window_clamp: 65535,
        tcp_user_timeout: 5000,
        tcp_max_seg: 1200,
        tcp_mptcp: true,
        custom_sockopt: vec![CustomSockopt {
            system: "linux".into(),
            network: "tcp".into(),
            level: "6".into(),
            opt: "1".into(),
            value: "2".into(),
            r#type: "int".into(),
        }],
        ..Default::default()
    };
    let listen = xrustcore_transport::raw::listen_options(Some(&config), true).unwrap();
    assert!(listen.ipv6_only);
    assert!(listen.accept_proxy_protocol);
    assert_eq!(listen.socket.mark, 7);
    assert_eq!(listen.socket.tfo_value(), 32);
    assert_eq!(listen.socket.tproxy, TproxyMode::Redirect);
    assert!(listen.socket.receive_original_destination);
    assert_eq!(listen.socket.tcp_keepalive_idle, 30);
    assert_eq!(listen.socket.tcp_keepalive_interval, 7);
    assert_eq!(listen.socket.tcp_congestion.as_deref(), Some("cubic"));
    assert_eq!(listen.socket.interface.as_deref(), Some("lo"));
    assert_eq!(listen.socket.tcp_window_clamp, 65535);
    assert_eq!(listen.socket.tcp_user_timeout, 5000);
    assert_eq!(listen.socket.tcp_max_seg, 1200);
    assert!(listen.socket.tcp_mptcp);
    assert_eq!(listen.socket.custom_sockopt.len(), 1);
    assert_eq!(listen.socket.custom_sockopt[0].kind, "int");

    let dial = xrustcore_transport::raw::dial_socket_options(Some(&config)).unwrap();
    assert_eq!(dial, listen.socket);
    assert_eq!(
        xrustcore_transport::raw::dial_socket_options(None).unwrap(),
        Default::default()
    );
    // Unknown numeric enum values are treated as Off, as in Go's switch.
    let unknown = SocketConfig {
        tproxy: 99,
        ..Default::default()
    };
    assert_eq!(
        xrustcore_transport::raw::dial_socket_options(Some(&unknown))
            .unwrap()
            .tproxy,
        TproxyMode::Off
    );
}
