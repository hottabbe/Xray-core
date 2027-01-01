mod common;

use std::time::Duration;

use common::{hex, params};
use xrustcore_utls::{ClientHelloSpec::*, reality::*, *};

const NOW: Duration = Duration::from_secs(1_700_000_000);
const SHORT_ID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const SERVER_HELLO: &[u8] = include_bytes!("go/sh.bin");
const GO_LEAF: &[u8] = include_bytes!("go/leaf.der");
const GO_PQ_LEAF: &[u8] = include_bytes!("go/leaf-pq.der");

fn configs() -> (RealityClientConfig, RealityServerConfig) {
    let server = RealityServerConfig::new(
        "entry.test:443".into(),
        vec!["entry.test".into()],
        [11; 32],
        vec![SHORT_ID],
    );
    let mut client = RealityClientConfig::new("entry.test".into(), server.public_key(), SHORT_ID);
    client.fingerprint = "Yandex".into();
    (client, server)
}

// Go 1.27.3 crypto/ecdh, hkdf.Key, aes.NewCipher and cipher.NewGCM;
// same zero-SID AD as Xray reality.UClient and xtls/reality 4bb46b2afd8b.
fn go_sealed() -> Vec<u8> {
    let mut hello = include_bytes!("go/chrome155.bin")[5..].to_vec();
    hello[39..71].copy_from_slice(&hex::<32>(
        "3f3f878b991b0ce6351ed830a47ef9386a876680a3afee546530efabcda59182",
    ));
    hello
}

#[test]
fn go_seal_rust_open_and_exact_rust_seal() {
    let (client, server) = configs();
    let go = go_sealed();
    let auth_key = hex::<32>("bc60dbe8659640db4007ff411508b3ce59764deb436e33a28e4639361f622980");
    for wire in [&go, &record(&go).unwrap()] {
        let opened = server.open(wire, NOW).unwrap();
        assert_eq!(opened.auth_key.as_bytes(), &auth_key);
        assert_eq!(opened.hello.raw, go);
        assert_eq!(opened.version, [26, 12, 22]);
        assert_eq!(opened.unix_seconds, 1_700_000_000);
        assert_eq!(opened.short_id, SHORT_ID);
    }
    let mut p = params(Chrome155);
    p.server_name = "ignored.test";
    p.session_id = [0xff; 32];
    let sealed = client.seal(p, 1_700_000_000).unwrap();
    assert_eq!(sealed.auth_key.as_bytes(), &auth_key);
    assert_eq!(sealed.raw, go);
}

#[test]
fn classical_profiles_match_sealed_go_records_but_fail_current_server_policy() {
    let (mut client, server) = configs();
    // Same Go seal and synthetic inputs as go_sealed(), with each profile's
    // complete uTLS record as associated data (zero SID, no record header).
    for (name, spec, record, sid) in [
        (
            "ios",
            Ios14,
            include_bytes!("go/ios14.bin").as_slice(),
            "3f3f878b991b0ce6351ed830a47ef938f93fd43a4c1acd5b8c0d134c691b4197",
        ),
        (
            "edge",
            Edge85,
            include_bytes!("go/edge85.bin").as_slice(),
            "3f3f878b991b0ce6351ed830a47ef938601290ac8b8b6c23cba7ff066a8d0134",
        ),
        (
            "qq",
            Qq11_1,
            include_bytes!("go/qq.bin").as_slice(),
            "3f3f878b991b0ce6351ed830a47ef938f2e90933d0584f64324c2bd3eb47a3b2",
        ),
    ] {
        client.fingerprint = name.into();
        assert_eq!(client.spec(), Ok(spec));
        let sealed = client.seal(params(spec), 1_700_000_000).unwrap();
        let mut expected = record[5..].to_vec();
        expected[39..71].copy_from_slice(&hex::<32>(sid));
        assert_eq!(sealed.raw, expected, "{name}");
        let hello = parse_client_hello(&sealed.raw).unwrap();
        assert!(hello.supported_versions.contains(&0x0304));
        let [grease, x] = hello.key_shares.as_slice() else {
            panic!("expected GREASE and X25519 for {name}");
        };
        assert_eq!(grease.group & 0x0f0f, 0x0a0a);
        assert_eq!(grease.data, [0]);
        assert_eq!((x.group, x.data.len()), (X25519, 32));
        assert_eq!(
            server.open(&sealed.raw, NOW).err(),
            Some(Error::RealityOffer)
        );
    }
}

#[test]
fn modern_profiles_with_and_without_separate_x25519() {
    let (mut client, server) = configs();
    client.server_name.clear(); // use destination
    for name in [
        "hellochrome_131",
        "hellochrome_133",
        "yandex",
        "firefox",
        "safari",
    ] {
        client.fingerprint = name.into();
        for hybrid_only in [false, true] {
            let mut p = ClientHelloParams::new(client.spec().unwrap(), "entry.test").unwrap();
            if hybrid_only {
                p.keys = p.keys.without_classical().unwrap();
            }
            let sealed = client.seal(p, 42).unwrap();
            let opened = server.open(&sealed.raw, NOW).unwrap();
            assert_eq!(opened.auth_key.as_bytes(), sealed.auth_key.as_bytes());
            assert_eq!(opened.hello.key_share(X25519).is_none(), hybrid_only);
            let peer = opened.hello.key_share(X25519_MLKEM768).unwrap();
            let response = server_key_share(X25519_MLKEM768, peer).unwrap();
            let secret = sealed
                .keys
                .complete(X25519_MLKEM768, &response.data)
                .unwrap();
            assert_eq!(*secret, *response.secret);
            assert_ne!(&secret[32..], opened.auth_key.as_bytes());
        }
    }
}

#[test]
fn historical_and_randomized_reality_use_the_selected_keys() {
    let (mut client, server) = configs();
    for name in [
        "hellochrome_70",
        "hellochrome_120_pq",
        "hellofirefox_63",
        "helloios_13",
        "hellosafari_16_0",
        "hello360_11_0",
        "randomized",
        "randomizednoalpn",
        "hellorandomized",
        "hellorandomizedalpn",
        "hellorandomizednoalpn",
    ] {
        client.fingerprint = name.into();
        let spec = client.spec().unwrap();
        let params = ClientHelloParams::new(spec, "entry.test").unwrap();
        let sealed = client.seal(params, 42).unwrap();
        let hello = parse_client_hello(&sealed.raw).unwrap();
        assert_eq!(hello.extension(16).is_some(), !spec.protocols().is_empty());
        let response = server_key_share(X25519, hello.key_share(X25519).unwrap()).unwrap();
        assert_eq!(
            *sealed.keys.complete(X25519, &response.data).unwrap(),
            *response.secret
        );
        if hello.key_share(X25519_MLKEM768).is_some() {
            assert_eq!(
                server.open(&sealed.raw, NOW).unwrap().auth_key.as_bytes(),
                sealed.auth_key.as_bytes()
            );
        } else {
            assert_eq!(
                server.open(&sealed.raw, NOW).err(),
                Some(Error::RealityOffer)
            );
        }
    }
}

#[test]
fn version_and_time_boundaries() {
    let (_, mut server) = configs();
    let h = go_sealed();
    server.min_client_ver = Some(XRAY_VERSION);
    server.max_client_ver = Some(XRAY_VERSION);
    server.max_time_diff = 1750;
    let bound = Duration::from_millis(server.max_time_diff);
    let outside = bound + Duration::from_nanos(1);
    for time in [NOW, NOW - bound, NOW + bound] {
        assert!(server.open(&h, time).is_ok());
    }
    for time in [NOW - outside, NOW + outside] {
        assert_eq!(server.open(&h, time).err(), Some(Error::Time));
    }
    server.min_client_ver = Some([26, 12, 23]);
    server.max_client_ver = None;
    assert_eq!(server.open(&h, NOW).err(), Some(Error::Version));
    server.min_client_ver = None;
    server.max_client_ver = Some([26, 11, 255]);
    assert_eq!(server.open(&h, NOW).err(), Some(Error::Version));
}

#[test]
fn zero_time_diff_matches_go_and_still_requires_the_short_id() {
    let (_, mut server) = configs();
    let hello = go_sealed();
    let stale = NOW + Duration::from_secs(86_400);
    assert_eq!(server.max_time_diff, 0);
    assert!(server.open(&hello, stale).is_ok());
    server.short_ids = vec![[0; 8]];
    assert_eq!(server.open(&hello, stale).err(), Some(Error::ShortId));
}

#[test]
fn rejects_unknown_names_ids_keys_and_tampering() {
    let (client, mut server) = configs();
    let h = go_sealed();
    server.server_names = vec!["ENTRY.test".into()];
    assert_eq!(server.open(&h, NOW).err(), Some(Error::ServerName));
    server.server_names.push(client.server_name.clone());
    server.short_ids = vec![[0; 8]];
    assert_eq!(server.open(&h, NOW).err(), Some(Error::ShortId));
    server.short_ids.push(SHORT_ID);
    // Both ciphertext and tag, salt and nonce, and an extension covered by AD.
    for at in (39..71).chain([6, 25, 26, 37, h.len() - 1]) {
        let mut changed = h.clone();
        changed[at] ^= 1;
        assert_eq!(
            server.open(&changed, NOW).err(),
            Some(Error::Authentication)
        );
    }
    server.private_key = [20; 32].into();
    assert_eq!(server.open(&h, NOW).err(), Some(Error::Authentication));
}

#[test]
fn rejects_damaged_framing_and_invalid_or_misordered_offers() {
    let (_, server) = configs();
    let h = go_sealed();
    for n in 0..h.len() {
        assert!(server.open(&h[..n], NOW).is_err());
    }
    assert_eq!(
        server.open(&vec![0; MAX_HELLO_LEN + 10], NOW).err(),
        Some(Error::TooLarge)
    );
    assert_eq!(
        server.open(include_bytes!("go/edge85.bin"), NOW).err(),
        Some(Error::RealityOffer)
    );
    let hello = parse_client_hello(&h).unwrap();
    let offset = |data: &[u8]| h.windows(data.len()).position(|v| v == data).unwrap();
    let hybrid = offset(hello.key_share(X25519_MLKEM768).unwrap());
    let x = offset(hello.key_share(X25519).unwrap());
    let mut bad = h.clone();
    bad[hybrid - 4..x + 32].rotate_right(36);
    assert_eq!(server.open(&bad, NOW).err(), Some(Error::RealityOffer));
    let mut bad = h.clone();
    bad[x..x + 32].fill(0);
    assert_eq!(server.open(&bad, NOW).err(), Some(Error::KeyShare));
    let mut bad = h.clone();
    bad[x - 1] = 31;
    assert_eq!(server.open(&bad, NOW).err(), Some(Error::KeyShare));
    let mut bad = h.clone();
    bad[hybrid] ^= 1;
    assert_eq!(server.open(&bad, NOW).err(), Some(Error::Authentication));
    let mut bad = h.clone();
    bad[hybrid - 4..hybrid - 2].copy_from_slice(&0xaaaa_u16.to_be_bytes());
    assert_eq!(server.open(&bad, NOW).err(), Some(Error::RealityOffer));
    let mut bad = h.clone();
    bad[offset(hello.extension(43).unwrap()) + 4] = 3;
    assert_eq!(server.open(&bad, NOW).err(), Some(Error::RealityOffer));
    let mut bad = h.clone();
    let pos = offset(hello.extension(16).unwrap());
    bad[pos - 4..pos - 2].copy_from_slice(&23_u16.to_be_bytes()); // duplicate EMS
    assert!(matches!(server.open(&bad, NOW), Err(Error::Hello(_))));
}

#[test]
fn config_validation_fails_closed() {
    let (mut client, mut server) = configs();
    client.validate().unwrap();
    server.validate().unwrap();
    for &fp in SUPPORTED_FINGERPRINTS {
        client.fingerprint = fp.into();
        let spec = ClientHelloSpec::from_fingerprint(fp).unwrap();
        if fp.starts_with("hellorandomized") {
            let chosen = client.spec().unwrap();
            client.seal(params(chosen), NOW.as_secs() as u32).unwrap();
        } else if !spec.supports_reality() {
            assert!(client.spec().is_err(), "{fp}");
            assert!(client.validate().is_err(), "{fp}");
        } else {
            assert_eq!(client.spec(), Ok(spec), "{fp}");
            client.validate().unwrap();
        }
    }
    for fp in ["unsafe", "HelloGolang", "invented"] {
        client.fingerprint = fp.into();
        assert!(client.validate().is_err());
    }
    client.fingerprint.clear();
    client.mldsa65_verify = Some(vec![1; 1951]);
    assert!(client.validate().is_err());
    assert!(client.seal(params(Chrome155), 0).is_err());
    client.mldsa65_verify = None;
    client.public_key = [0; 32];
    assert_eq!(client.validate(), Err(Error::KeyShare));
    assert_eq!(
        client.seal(params(Chrome155), 0).err(),
        Some(Error::KeyShare)
    );
    server.mldsa65_seed = Some(server.private_key.clone());
    assert!(server.validate().is_err());
    server.mldsa65_seed = None;
    server.xver = 3;
    assert!(server.validate().is_err());
    server.xver = 2;
    server.min_client_ver = Some([26, 0, 0]);
    server.max_client_ver = Some([25, 255, 255]);
    assert!(server.validate().is_err());
    server.min_client_ver = None;
    server.short_ids.clear();
    assert!(server.validate().is_err());
}

#[test]
fn go_leaf_and_certificate_verify() {
    let (client, server) = configs();
    let h = go_sealed();
    let key = server.open(&h, NOW).unwrap().auth_key;
    let identity = RealityIdentity::from_seed(&server, [12; 32]).unwrap();
    let der = identity.certificate(&key, &h, SERVER_HELLO).unwrap();
    assert_eq!(der, GO_LEAF);
    let leaf = client
        .verify_certificate(&key, &h, SERVER_HELLO, GO_LEAF)
        .unwrap();
    assert_eq!(
        leaf.public_key(),
        &hex("0b513ad9b4924015ca0902ed079044d3ac5dbec2306f06948c10da8eb6e39f2d")
    );
    for hash in [&[0; 32][..], &[0; 48]] {
        let sig = identity.sign_certificate_verify(hash).unwrap();
        leaf.verify_certificate_verify(hash, &sig).unwrap();
        assert!(leaf.verify_certificate_verify(&[1; 32], &sig).is_err());
        assert!(leaf.verify_certificate_verify(hash, &sig[..63]).is_err());
    }
    assert!(identity.sign_certificate_verify(&[0; 1]).is_err());
    let mut bad = der.clone();
    bad[100] ^= 1; // public key
    assert!(
        client
            .verify_certificate(&key, &h, SERVER_HELLO, &bad)
            .is_err()
    );
    bad = der.clone();
    bad[177] ^= 1; // HMAC
    assert!(
        client
            .verify_certificate(&key, &h, SERVER_HELLO, &bad)
            .is_err()
    );
    assert!(
        client
            .verify_certificate(&key, &h, SERVER_HELLO, &der[..177])
            .is_err()
    );
    bad.push(0);
    assert!(
        client
            .verify_certificate(&key, &h, SERVER_HELLO, &bad)
            .is_err()
    );
    let other = client
        .seal(ClientHelloParams::new(Chrome155, "entry.test").unwrap(), 42)
        .unwrap();
    assert!(
        client
            .verify_certificate(&other.auth_key, &h, SERVER_HELLO, GO_LEAF)
            .is_err()
    );
}

#[test]
fn go_mldsa65_der_and_transcript_binding() {
    let (mut client, mut server) = configs();
    server.mldsa65_seed = Some([13; 32].into());
    let h = go_sealed();
    let key = server.open(&h, NOW).unwrap().auth_key;
    let identity = RealityIdentity::from_seed(&server, [12; 32]).unwrap();
    let der = identity.certificate(&key, &h, SERVER_HELLO).unwrap();
    assert_eq!(der, GO_PQ_LEAF);
    client
        .verify_certificate(&key, &h, SERVER_HELLO, GO_PQ_LEAF)
        .unwrap();
    client.mldsa65_verify = identity.mldsa65_public_key();
    assert_eq!(client.mldsa65_verify.as_ref().unwrap().len(), 1952);
    client.validate().unwrap();
    client
        .verify_certificate(&key, &h, SERVER_HELLO, GO_PQ_LEAF)
        .unwrap();
    assert_eq!(
        client
            .verify_certificate(&key, &h, SERVER_HELLO, GO_LEAF)
            .err(),
        Some(Error::MlDsa)
    );
    let mut ch = h.clone();
    ch[40] ^= 1;
    let mut sh = SERVER_HELLO.to_vec();
    sh[12] ^= 1;
    let mut damaged = der.clone();
    damaged[126] ^= 1;
    for (client_hello, server_hello, leaf) in [
        (&ch, SERVER_HELLO, &der),
        (&h, &sh, &der),
        (&h, SERVER_HELLO, &damaged),
    ] {
        assert_eq!(
            client
                .verify_certificate(&key, client_hello, server_hello, leaf)
                .err(),
            Some(Error::MlDsa)
        );
    }
    assert!(
        identity
            .certificate(&key, &record(&h).unwrap(), SERVER_HELLO)
            .is_err()
    );
    client.mldsa65_verify.as_mut().unwrap()[0] ^= 1;
    assert_eq!(
        client
            .verify_certificate(&key, &h, SERVER_HELLO, &der)
            .err(),
        Some(Error::MlDsa)
    );
}
