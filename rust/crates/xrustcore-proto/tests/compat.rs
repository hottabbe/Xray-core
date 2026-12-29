use xrustcore_proto::prost_reflect::{ReflectMessage, Value};
use xrustcore_proto::typed_message::new_message;
use xrustcore_proto::xray::common::serial::TypedMessage;
use xrustcore_proto::xray::core::{Config, InboundHandlerConfig, OutboundHandlerConfig};
use xrustcore_proto::xray::proxy::vless;
use xrustcore_proto::xray::transport::internet::{chimera, grpc::encoding};
use xrustcore_proto::{CONFIG_FULL_NAME, Message, Name, TypedMessageError, descriptor_pool};

// Go: proto.Marshal(serial.ToTypedMessage(config)) for the two settings below.
const GO_TYPED_CONFIG: &[u8] = b"\x0a\x10xray.core.Config\x12\x37\
    \x0a\x04\x0a\x02in\x12\x2f\x0a\x03out\x1a\x28\
    \x0a\x20xray.proxy.vless.outbound.Config\x12\x04\x12\x02\x30\x01";
const GO_TYPED_CHIMERA: &[u8] = b"\x0a\x26xray.transport.internet.chimera.Config\x12\x0f\
    \x0a\x04test\x62\x04\x08\x01\x50\x01\x90\x01\x01";

#[test]
fn registry_contains_the_reference_schemas_and_root_fields() {
    let pool = descriptor_pool();
    assert_eq!(pool.files().len(), 84);
    assert_eq!(Config::full_name(), CONFIG_FULL_NAME);
    let root = pool.get_message_by_name(CONFIG_FULL_NAME).unwrap();
    assert_eq!(root.parent_file().name(), "core/configpb/config.proto");
    for (number, name) in [
        (1, "inbound"),
        (2, "outbound"),
        (4, "app"),
        (6, "extension"),
    ] {
        let field = root.get_field(number).unwrap();
        assert_eq!(field.name(), name);
        assert!(field.is_list());
    }
}

#[test]
fn registry_includes_management_and_bidirectional_grpc_methods() {
    let pool = descriptor_pool();
    for name in [
        "xray.app.log.command.LoggerService",
        "xray.app.proxyman.command.HandlerService",
        "xray.app.router.command.RoutingService",
        "xray.app.stats.command.StatsService",
        "xray.core.app.observatory.command.ObservatoryService",
    ] {
        assert!(pool.get_service_by_name(name).is_some(), "{name}");
    }
    let grpc = pool
        .get_service_by_name("xray.transport.internet.grpc.encoding.GRPCService")
        .unwrap();
    for (name, message) in [
        ("Tun", encoding::Hunk::full_name()),
        ("TunMulti", encoding::MultiHunk::full_name()),
    ] {
        let method = grpc.methods().find(|m| m.name() == name).unwrap();
        assert!(method.is_client_streaming() && method.is_server_streaming());
        assert_eq!(method.input().full_name(), message);
        assert_eq!(method.output(), method.input());
    }
}

#[test]
fn config_round_trips_with_go_vless_settings() {
    let proxy = vless::outbound::Config {
        multiplex: Some(vless::Multiplex {
            hray_no_udp_mux: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let config = Config {
        inbound: vec![InboundHandlerConfig {
            tag: "in".into(),
            ..Default::default()
        }],
        outbound: vec![OutboundHandlerConfig {
            tag: "out".into(),
            proxy_settings: Some(TypedMessage::pack(&proxy)),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(TypedMessage::pack(&config).encode_to_vec(), GO_TYPED_CONFIG);
    let packed = TypedMessage::decode(GO_TYPED_CONFIG).unwrap();
    assert_eq!(Config::decode(packed.value.as_slice()).unwrap(), config);
}

#[test]
fn nested_typed_message_and_config_resolve_by_full_name() {
    let outer = TypedMessage {
        r#type: "xray.common.serial.TypedMessage".into(),
        value: GO_TYPED_CONFIG.to_vec(),
    };
    let envelope = outer.unpack_dynamic().unwrap();
    assert_eq!(
        envelope.get_field_by_name("type").unwrap().as_str(),
        Some(CONFIG_FULL_NAME)
    );
    let inner = TypedMessage::pack_dynamic(&envelope)
        .unpack::<TypedMessage>()
        .unwrap();
    let config = inner.unpack_dynamic().unwrap();
    assert_eq!(config.descriptor().full_name(), CONFIG_FULL_NAME);
    assert_eq!(TypedMessage::pack_dynamic(&config), inner);
}

#[test]
fn dynamic_hray_settings_match_generated_types_and_go() {
    let mut mux = new_message("xray.proxy.vless.Multiplex").unwrap();
    mux.try_set_field_by_name("hrayNoUdpMux", Value::Bool(true))
        .unwrap();
    let packed = TypedMessage::pack_dynamic(&mux);
    assert!(packed.unpack::<vless::Multiplex>().unwrap().hray_no_udp_mux);

    let chimera = chimera::Config {
        host: "test".into(),
        route12: Some(chimera::Route12 {
            version: 1,
            require_same_name: true,
            ..Default::default()
        }),
        tls13_tunnel: true,
        ..Default::default()
    };
    assert_eq!(
        TypedMessage::pack(&chimera).encode_to_vec(),
        GO_TYPED_CHIMERA
    );
    let dynamic = TypedMessage::decode(GO_TYPED_CHIMERA)
        .unwrap()
        .unpack_dynamic()
        .unwrap();
    assert_eq!(dynamic.transcode_to::<chimera::Config>().unwrap(), chimera);
}

#[test]
fn unpack_checks_the_type_even_for_an_empty_payload() {
    let account = TypedMessage::pack(&vless::Account::default());
    assert_eq!(account.r#type, "xray.proxy.vless.Account");
    assert!(account.unpack_dynamic().is_ok());
    assert!(matches!(
        account.unpack::<Config>(),
        Err(TypedMessageError::TypeMismatch { .. })
    ));
}

#[test]
fn rejects_unknown_names_aliases_and_synthetic_messages() {
    for name in [
        "",
        "xray.missing.Config",
        ".xray.core.Config",
        "type.googleapis.com/xray.core.Config",
        "xray.transport.internet.chimera.Config.HeadersEntry",
    ] {
        let packed = TypedMessage {
            r#type: name.into(),
            value: vec![],
        };
        assert!(matches!(
            packed.unpack_dynamic(),
            Err(TypedMessageError::UnknownType(actual)) if actual == name
        ));
    }
}

#[test]
fn malformed_payloads_are_decode_errors() {
    for value in [
        vec![0xff],                   // unterminated key
        vec![0x0a, 2, 0x0a],          // truncated inbound
        vec![0x0a, 3, 0x0a, 1, 0xff], // invalid UTF-8 tag
    ] {
        let packed = TypedMessage {
            r#type: CONFIG_FULL_NAME.into(),
            value,
        };
        assert!(matches!(
            packed.unpack_dynamic(),
            Err(TypedMessageError::InvalidPayload { .. })
        ));
        assert!(matches!(
            packed.unpack::<Config>(),
            Err(TypedMessageError::InvalidPayload { .. })
        ));
    }
}
