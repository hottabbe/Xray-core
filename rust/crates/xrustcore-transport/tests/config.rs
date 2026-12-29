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
