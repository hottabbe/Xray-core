use std::{net::IpAddr, time::Duration};

use xrustcore_proto::{
    TypedMessage,
    xray::{common::protocol::User, proxy::wireguard as proto},
};
use xrustcore_wireguard::{
    AllowedIps, DeviceConfig, Error, PeerConfig, Prefix, PresharedKey, PublicKey, SecretKey, Time,
    WireGuardDevice,
    wire::{self, Message},
};

fn peer() -> proto::PeerConfig {
    proto::PeerConfig {
        public_key: SecretKey::from_bytes([2; 32])
            .unwrap()
            .public_key()
            .to_base64(),
        pre_shared_key: "aF".repeat(32),
        endpoint: "wg.example:51820".into(),
        keep_alive: "25".into(),
        allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
    }
}

fn config() -> proto::DeviceConfig {
    proto::DeviceConfig {
        secret_key: "01".repeat(32),
        endpoint: vec!["10.0.0.1/24".into(), "fd00::1".into()],
        peers: vec![peer()],
        is_client: true,
        dns: vec!["10.0.0.9".into()],
        no_kernel_tun: true,
        reserved: vec![1, 2, 3],
        ..Default::default()
    }
}

#[test]
fn standard_base64_round_trip_and_key_validation() {
    let b64 = "//////////////////////////////////////////8=";
    let secret: SecretKey = b64.parse().unwrap();
    assert_eq!(secret.to_base64().as_str(), b64);
    assert_eq!(
        secret.public_key().to_base64().parse(),
        Ok(secret.public_key())
    );
    assert_eq!(
        b64.parse::<PresharedKey>().unwrap().to_base64().as_str(),
        b64
    );
    for bad in [
        "".into(),
        b64[..43].into(),
        "0".repeat(63),
        "g".repeat(64),
        "A".repeat(44),
        format!("{}==", "A".repeat(42)),
        format!("{}B=", "A".repeat(42)),
    ] {
        assert!(bad.parse::<PublicKey>().is_err(), "{bad}");
    }
    assert!(SecretKey::from_bytes([0; 32]).is_err());
    for first in [0, 1] {
        let mut raw = config();
        raw.peers[0].public_key = format!("{first:02x}{}", "00".repeat(31));
        let cfg = DeviceConfig::try_from(raw).unwrap();
        assert!(matches!(WireGuardDevice::new(cfg), Err(Error::Key)));
    }
}

#[test]
fn xray_client_domain_resolution_and_interface_settings() {
    let cfg = DeviceConfig::try_from(config()).unwrap();
    assert_eq!(cfg.local_addresses[0].to_string(), "10.0.0.1");
    assert_eq!(cfg.local_addresses[1].to_string(), "fd00::1");
    assert_eq!(cfg.dns[0].to_string(), "10.0.0.9");
    assert_eq!(cfg.mtu, 1420);
    assert!(cfg.no_kernel_tun && cfg.is_client);
    assert_eq!(cfg.reserved, [1, 2, 3]);
    let key = cfg.peers[0].public_key;
    assert_eq!(cfg.peers[0].keep_alive, 25);
    assert_eq!(
        cfg.peers[0].pre_shared_key.to_base64(),
        PresharedKey::from_bytes([0xaf; 32]).to_base64()
    );
    let mut device = WireGuardDevice::new(cfg).unwrap();
    let now = Time {
        monotonic: Duration::ZERO,
        unix: Duration::ZERO,
    };
    assert_eq!(device.next_deadline(), None);
    assert_eq!(device.initiate(key, now), Err(Error::Endpoint));
    let ep = "[2001:db8::1]:51820".parse().unwrap();
    device.set_endpoint(key, ep).unwrap();
    let init = device.poll_timeout(now).unwrap().unwrap();
    assert_eq!(init.dst, ep);
    assert_eq!(&init.bytes[..4], &[1, 1, 2, 3]);
}

#[test]
fn xray_server_unpacks_typed_user_accounts() {
    let mut raw = config();
    raw.is_client = false;
    raw.peers.clear();
    raw.users.push(User {
        email: "one@example.org".into(),
        level: 4,
        account: Some(TypedMessage::pack(&peer())),
    });
    let cfg = DeviceConfig::try_from(raw.clone()).unwrap();
    assert_eq!(cfg.reserved, [0; 3]);
    let device = WireGuardDevice::new(cfg).unwrap();
    let key = device.peer_for_ip("fd00::8".parse().unwrap()).unwrap();
    let user = device.peer_config(key).unwrap().user.as_ref().unwrap();
    assert_eq!(user.level, 4);
    assert_eq!(user.email, "one@example.org");
    assert_eq!(device.endpoint(key), None);
    raw.users[0].account = Some(TypedMessage::pack(&User::default()));
    assert!(DeviceConfig::try_from(raw).is_err());
}

#[test]
fn rejects_invalid_endpoints_keys_limits_and_networks() {
    for addr in [
        ":51820",
        "wg.example:0",
        "[::1]",
        "2001:db8::1:443",
        "bad host:1",
        "a..b:1",
        "a:65536",
    ] {
        let mut raw = config();
        raw.peers[0].endpoint = addr.into();
        assert!(
            matches!(DeviceConfig::try_from(raw), Err(Error::Endpoint)),
            "{addr}"
        );
    }
    for cidr in [
        "10.0.0.0/33",
        "10.1/8",
        "fd00::/129",
        "1.1.1.1",
        "1.1.1.1/+1",
        "a/b",
    ] {
        assert!(cidr.parse::<Prefix>().is_err());
    }
    for mtu in [-1, 67, 65504, i32::MAX] {
        let mut raw = config();
        raw.mtu = mtu;
        assert!(DeviceConfig::try_from(raw).is_err());
    }
    let mut raw = config();
    raw.peers.push(peer());
    assert!(DeviceConfig::try_from(raw).is_err());
    let mut raw = config();
    raw.reserved.pop();
    assert!(DeviceConfig::try_from(raw).is_err());
    let mut raw = peer();
    raw.keep_alive = "65536".into();
    assert!(PeerConfig::try_from(raw).is_err());
}

#[test]
fn lpm_splits_compressed_prefixes_overwrites_ties_and_separates_families() {
    let mut routes = AllowedIps::default();
    for (cidr, id) in [
        ("192.0.2.1/32", 1),
        ("192.0.2.2/32", 2),
        ("192.0.2.99/24", 3),
        ("192.0.2.128/25", 4),
        ("0.0.0.0/0", 5),
        ("192.0.2.0/24", 6),
        ("::/0", 7),
        ("2001:db8::cafe/128", 8),
        ("2001:db8::/32", 9),
        ("2001:db8::caff/128", 10),
        ("2001:db8::cafe/127", 11),
    ] {
        routes.insert(cidr.parse().unwrap(), PublicKey([id; 32]));
    }
    for (ip, id) in [
        ("192.0.2.1", 1),
        ("192.0.2.2", 2),
        ("192.0.2.3", 6),
        ("192.0.2.200", 4),
        ("0.0.0.0", 5),
        ("::ffff:192.0.2.1", 7),
        ("2001:db8::cafe", 8),
        ("2001:db8::caff", 10),
        ("2001:db8:ffff::", 9),
        ("::", 7),
    ] {
        assert_eq!(
            routes.lookup(ip.parse::<IpAddr>().unwrap()),
            Some(PublicKey([id; 32])),
            "{ip}"
        );
    }
}

#[test]
fn wire_exact_lengths_and_round_trip_random_fields() {
    let mut state = 0xabcdef0123456789_u64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    };
    for kind in 0..=5 {
        for size in (0..256).chain([wire::MAX_MESSAGE, wire::MAX_MESSAGE + 1]) {
            let mut input: Vec<u8> = (0..size).map(|_| random()).collect();
            if size >= 4 {
                input[..4].copy_from_slice(&[kind, 0, 0, 0]);
            }
            let valid = matches!((kind, size), (1, 148) | (2, 92) | (3, 64) | (4, 32..=65535));
            let result = Message::parse(&input);
            assert_eq!(result.is_ok(), valid, "type={kind} len={size}");
            if let Ok(msg) = result {
                assert_eq!(msg.encode().unwrap(), input);
            }
        }
    }
}
