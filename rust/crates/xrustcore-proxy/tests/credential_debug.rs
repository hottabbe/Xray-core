use std::fmt::Debug;

use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    http::{BasicAuth, Header, HttpProxyClientConfig},
    masque::{MasqueProxyConfig, MasqueServerConfig, MasqueUser, MasqueUsers, StaticMasqueAuth},
    socks::{Socks5ClientConfig, SocksAuth},
    vless::{self, vision},
    vmess,
};

const SECRET: &str = "test-credential-not-for-debug";
const BYTES: [u8; 16] = [173; 16];

fn assert_redacted(value: &impl Debug, secret: &str) {
    let output = format!("{value:?}");
    assert!(output.contains("<redacted>"));
    assert!(!output.contains(secret));
}

#[test]
fn password_debug_is_redacted_in_users_headers_and_configs() {
    let auth = BasicAuth::new("observer", SECRET);
    assert_redacted(&auth, SECRET);
    assert!(format!("{auth:?}").contains("observer"));
    assert_redacted(&HttpProxyClientConfig::new().with_auth(auth), SECRET);

    let header = Header {
        name: "PrOxY-AuThOrIzAtIoN".into(),
        value: SECRET.into(),
    };
    assert_redacted(&header, SECRET);
    let mut http = HttpProxyClientConfig::new();
    http.headers.append(header.name, header.value);
    http.headers.append("Accept", "application/json");
    assert_redacted(&http, SECRET);
    assert!(format!("{http:?}").contains("application/json"));

    let auth = SocksAuth {
        username: "observer".into(),
        password: SECRET.into(),
    };
    assert_redacted(&auth, SECRET);
    assert_redacted(&Socks5ClientConfig::new().with_auth(auth), SECRET);

    let user = MasqueUser::new("user@example.test".into(), SECRET.into(), 3).unwrap();
    assert_redacted(&user, SECRET);
    let server = MasqueServerConfig {
        users: vec![user],
        addresses: vec!["10.13.0.1/24".into()],
        ..Default::default()
    };
    assert_redacted(&server, SECRET);
    let proxy = MasqueProxyConfig::new(&server).unwrap();
    assert_redacted(&proxy, SECRET);
    let users = MasqueUsers::new(server.users).unwrap();
    assert_redacted(&users, SECRET);
    assert_redacted(&StaticMasqueAuth::from_users(users), SECRET);
}

#[test]
fn user_ids_and_vmess_keys_are_redacted() {
    let bytes = format!("{BYTES:?}");
    let uuid = vless::Uuid::from_bytes(BYTES);
    assert_redacted(&uuid, &bytes);
    assert_redacted(&uuid, &uuid.to_string());
    let target = Destination {
        network: Network::Tcp,
        address: Address::Domain("target.test".into()),
        port: Port::new(443),
    };
    let user = vless::VlessUser::new(uuid);
    assert_redacted(&user, &bytes);
    assert_redacted(&vless::VlessClientConfig::new(uuid), &bytes);
    assert_redacted(&vless::VlessServerConfig::new([user]), &bytes);
    assert_redacted(
        &vless::RequestHeader {
            version: 0,
            uuid,
            addons: Default::default(),
            command: vless::RequestCommand::Tcp,
            destination: target.clone(),
        },
        &bytes,
    );

    let traffic = vision::TrafficState::new(BYTES);
    assert_redacted(&traffic, &bytes);
    assert_redacted(
        &vision::VisionWriter::new(&traffic, vision::TestSeed::DEFAULT),
        &bytes,
    );
    assert_redacted(
        &vision::VisionStreamConfig::client(vision::Flow::Vision, BYTES, vision::TestSeed::DEFAULT),
        &bytes,
    );

    assert_redacted(&vmess::VmessUser::new(BYTES), &bytes);
    assert_redacted(&vmess::VmessClientConfig::new(BYTES), &bytes);
    assert_redacted(
        &vmess::RequestHeader {
            version: 1,
            body_iv: BYTES,
            body_key: BYTES,
            response_header: 0,
            option: vmess::default_client_option(),
            security: vmess::SecurityType::Auto,
            command: vmess::RequestCommand::Tcp,
            destination: target,
        },
        &bytes,
    );
    assert_redacted(
        &vmess::VmessHandshakeInputs {
            body_key: Some(BYTES),
            body_iv: Some(BYTES),
            ..Default::default()
        },
        &bytes,
    );
    assert_redacted(&vmess::VmessBodyKeys::request(BYTES, BYTES), &bytes);
    assert_redacted(
        &vmess::VmessSessionId {
            user: BYTES,
            key: BYTES,
            nonce: BYTES,
        },
        &bytes,
    );
}

#[test]
fn malformed_vmess_user_id_is_redacted_in_errors() {
    let id = "not-a-valid-configured-vmess-user-id";
    let error = vmess::VmessUser::parse(id).unwrap_err();
    assert!(matches!(error, vmess::VmessConfigError::InvalidId(_)));
    assert_redacted(&error, id);
    let message = error.to_string();
    assert!(message.contains("<redacted>"));
    assert!(!message.contains(id));
}
