//! Golden bytes from the Go Chimera uTLS presets, route12Tag, companionProof
//! and HTTP handlers. Fixed synthetic inputs only.

use std::io;

use bytes::Bytes;
use http::{Method, Response, StatusCode as Status, header};
use ring::digest::{SHA256, digest};
use xrustcore_util::base64;

use super::{CancellationToken, Config, Route12, Route12Config, client, config, route, tls};
use crate::{
    chimera::{
        breaker::{Id, MAX_CHUNK, Operation},
        companion,
        connection::Outgoing,
        probe::{BodyRead, Observation, Probe, SIZE, probe_route12},
        route12::Offer,
        site,
    },
    tls::{TlsInfo, TlsVersion},
};

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for v in b {
        write!(&mut s, "{v:02x}").unwrap();
    }
    s
}

fn sha(b: &[u8]) -> String {
    hex(digest(&SHA256, b).as_ref())
}

#[test]
fn route12_go_custom_hellos_and_session_ids() {
    for (profile, share, expected, tag) in [
        (
            Route12 {
                offer: "no-1.3-offer".into(),
                ..route("")
            },
            None,
            concat!(
                "010000990303000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0004c02fc02b0100004c0000000f000d00000a656e7472792e7465737400170000ff01000100",
                "000a00060004001d0017000b00020100000d0008000608040401040300230000001000050003026832002b0003020303"
            ),
            "ec4670977bae125d576135a0ccdf63e80fce7320967e8c3b9652dab49fc8d554",
        ),
        (
            route("tls13-full"),
            Some(std::array::from_fn(|i| (32 + i) as u8)),
            concat!(
                "010000b90303000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "00061301130213030100006a0000000f000d00000a656e7472792e74657374000a00080006001d00170018000d",
                "001600140403050306030804080508060807040105010601002b0003020304003300260024001d0020",
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            ),
            "d1a4b9e4cbfee2384fb76a216b4c1d6fe7270fdff11f689f854bdc689c89ea2c",
        ),
    ] {
        let r = Route12Config::try_from(profile).unwrap();
        let mut b = r
            .custom_hello(std::array::from_fn(|i| i as u8), &[], share)
            .unwrap();
        assert_eq!(hex(&b), expected);
        b[39..71].fill(42);
        r.sign_client_hello(&mut b, 3000).unwrap();
        assert_eq!(hex(&b[39..71]), tag);
        assert_eq!(hex(&b[..39]), &expected[..78]);
        assert_eq!(hex(&b[71..]), &expected[142..]);
        for t in [2970, 3000, 3029, 3059] {
            assert!(r.verify_client_hello(&b, t));
        }
        for t in [2969, 3060] {
            assert!(!r.verify_client_hello(&b, t));
        }
        for index in 0..b.len() {
            b[index] ^= 1;
            assert!(!r.verify_client_hello(&b, 3000));
            b[index] ^= 1;
        }
    }
}

#[test]
fn hello_length_checks_and_ticket_extension() {
    let r = Route12Config::try_from(Route12 {
        offer: "no-1.3-offer".into(),
        ..route("resume-only")
    })
    .unwrap();
    let hello = r.custom_hello([0; 32], b"abc", None).unwrap();
    assert!(hello.windows(7).any(|s| s == b"\0\x23\0\x03abc"));
    for len in 0..hello.len() {
        let mut b = hello[..len].to_vec();
        assert!(r.sign_client_hello(&mut b, 0).is_err());
        assert!(!r.verify_client_hello(&b, 0));
    }
    for i in [0, 1, 2, 3, 38] {
        let mut b = hello.clone();
        b[i] ^= 1;
        assert!(r.sign_client_hello(&mut b, 0).is_err());
    }
    assert!(r.custom_hello([0; 32], &vec![0; 65535], None).is_err());
    let r = Route12Config::try_from(route("tls13-full")).unwrap();
    assert!(r.custom_hello([0; 32], &[], None).is_err());
    assert!(r.custom_hello([0; 32], b"x", Some([1; 32])).is_err());
    let r = Route12Config::try_from(route("")).unwrap();
    assert_eq!(r.offer, Offer::Browser);
    assert!(r.custom_hello([0; 32], &[], None).is_err());
}

#[test]
fn route12_dns_limits_and_key_encodings() {
    for sni in [
        "",
        "*.test",
        "-x.test",
        "x-.test",
        "entry.test.",
        "x..test",
        "127.0.0.1",
        "1.2",
        "::1",
        "x/y",
        "x y",
        "x:80",
        "_x.test",
        "я.test",
        &"a".repeat(64),
    ] {
        assert!(
            Route12Config::try_from(Route12 {
                sni: sni.into(),
                ..route("")
            })
            .is_err()
        );
    }
    for bad in [
        Route12 {
            version: 2,
            ..route("")
        },
        Route12 {
            key: "00".repeat(31),
            ..route("")
        },
        Route12 {
            spki_sha256: vec!["zz".repeat(32)],
            ..route("")
        },
        Route12 {
            offer: "browser".into(),
            ..route("tls13-full")
        },
        Route12 {
            offer: "unknown".into(),
            ..route("")
        },
        Route12 {
            ticket_max_uses: 1,
            ..route("")
        },
        Route12 {
            ticket_max_uses: 1_000_001,
            ..route("resume-only")
        },
        Route12 {
            ticket_max_age_seconds: 604801,
            ..route("resume-only")
        },
        Route12 {
            bootstrap_port: 65536,
            ..route("resume-only")
        },
        Route12 {
            bootstrap_port: 0,
            ..route("resume-only")
        },
        route("other"),
    ] {
        assert!(Route12Config::try_from(bad).is_err());
    }
    for engine in [
        &base64::STANDARD,
        &base64::STANDARD_NO_PAD,
        &base64::URL_SAFE,
        &base64::URL_SAFE_NO_PAD,
    ] {
        let key = engine.encode(&[255; 32]);
        let r = Route12Config::try_from(Route12 {
            spki_sha256: vec![key.clone(); 17],
            key,
            ..route("")
        })
        .unwrap();
        let mut b = [0; 71];
        b[0] = 1;
        b[3] = 67;
        b[38] = 32;
        r.sign_client_hello(&mut b, 3000).unwrap();
        let alt = Route12Config::try_from(Route12 {
            key: "FF".repeat(32),
            ..route("")
        })
        .unwrap();
        assert!(alt.verify_client_hello(&b, 3000));
    }
}

#[test]
fn verified_leaf_pins_ems_resumption_and_alpn() {
    let r = Route12Config::try_from(Route12 {
        spki_sha256: vec![sha(b"old"), sha(b"leaf")],
        ..route("resume-only")
    })
    .unwrap();
    let t = TlsInfo {
        version: TlsVersion::Tls12,
        alpn: Some(b"h2"),
        resumed: true,
        server_name: None,
        cipher_suite: None,
    };
    let leaf = Some(&b"leaf"[..]);
    r.verify_handshake(t, true, leaf, false).unwrap();
    assert!(r.verify_handshake(t, true, None, false).is_err());
    assert!(r.verify_handshake(t, true, Some(b"other"), false).is_err());
    assert!(r.verify_handshake(t, false, leaf, false).is_err());
    assert!(r.verify_handshake(t, true, leaf, true).is_err());
    assert!(
        r.verify_handshake(TlsInfo { alpn: None, ..t }, true, leaf, false)
            .is_err()
    );
    let full = TlsInfo {
        resumed: false,
        ..t
    };
    r.verify_handshake(full, true, leaf, true).unwrap();
    assert!(r.verify_handshake(full, true, leaf, false).is_err());
    let r = Route12Config::try_from(route("tls13-full")).unwrap();
    let t = TlsInfo {
        version: TlsVersion::Tls13,
        alpn: None,
        ..full
    };
    r.verify_handshake(t, false, leaf, false).unwrap();
    assert!(
        r.verify_handshake(TlsInfo { resumed: true, ..t }, false, leaf, false)
            .is_err()
    );
    assert!(
        r.verify_handshake(
            TlsInfo {
                alpn: Some(b"h2"),
                ..t
            },
            false,
            leaf,
            false
        )
        .is_err()
    );
}

#[test]
fn go_exporter_context_proof_and_receipt() {
    fn export(label: &[u8], context: &[u8]) -> io::Result<[u8; 26]> {
        Ok(digest(&SHA256, &[label, context].concat()).as_ref()[..26]
            .try_into()
            .unwrap())
    }
    let round = 0x0102030405060708;
    let (b, receipt) = companion::challenge("token", round, [2, 3, 4, 5, 6, 7, 8], export).unwrap();
    let reply = companion::answer("token", round, &b, export).unwrap();
    assert_eq!(hex(&b), "0102030405060708ceff76a9e74af831ee508d10a7cbf7c2");
    assert_eq!(hex(&reply), "1a9df366c56cac95ee99");
    receipt.verify(&reply).unwrap();
    assert!(companion::answer("token", round + 1, &b, export).is_err());
    assert!(companion::answer("other", round, &b, export).is_err());
    assert!(companion::answer("token", round, &b[1..], export).is_err());
    for i in 0..b.len() {
        let mut bad = b;
        bad[i] ^= 1;
        assert!(companion::answer("token", round, &bad, export).is_err());
    }
    let (_, receipt) = companion::challenge("token", 1, [0; 7], export).unwrap();
    assert!(receipt.verify(&reply).is_err());
}

fn fixed(response: Response<Outgoing>) -> Bytes {
    let Outgoing::Fixed(data) = response.into_body() else {
        panic!("expected fixed body")
    };
    data
}

#[test]
fn go_nginx_and_probe_body_hashes() {
    for (code, expected) in [
        (
            Status::FOUND,
            "753e0dd54f28c4f7009b9c0b18a68aed175416bd8b7d134858264586eaac56f0",
        ),
        (
            Status::METHOD_NOT_ALLOWED,
            "dace2a571c147da773724738bb0b80d39c430cce12f770210d8f270e958db773",
        ),
        (
            Status::BAD_REQUEST,
            "487ad0d2cf075f4328a1adf57ef428759ad4e2c873a8ebd2ad9653990829c9cf",
        ),
    ] {
        let data = fixed(site::nginx(code, false));
        assert_eq!(sha(&data), expected);
        let head = site::nginx(code, true);
        assert_eq!(head.headers()["content-length"], data.len().to_string());
        assert!(fixed(head).is_empty());
    }
    let data = fixed(Probe::Payload.respond(false));
    assert_eq!(data.len(), SIZE);
    assert_eq!(
        sha(&data),
        "b2797a7998e01b1d4c7e9c0a31a0e1d3982028655eaa53615f50e24ece188773"
    );
    assert!(fixed(Probe::Payload.respond(true)).is_empty());
    assert_eq!(Probe::Control.respond(false).status(), Status::NO_CONTENT);
}

#[tokio::test]
async fn cutoff_only_after_control_and_silent_deadline() {
    let plan = client(
        Config {
            route12: Some(route("")),
            ..config()
        },
        tls(),
    )
    .unwrap();
    let reply = |code, bytes, timed_out, encoding| {
        Observation::Response(
            Response::builder()
                .status(code)
                .header(header::CONTENT_LENGTH, SIZE)
                .header(header::CONTENT_ENCODING, encoding)
                .body(BodyRead { bytes, timed_out })
                .unwrap(),
        )
    };
    for (last, expected) in [
        (Observation::HeaderDeadline, true),
        (Observation::Failed, false),
        (reply(200, 25600, true, "identity"), true),
        (reply(200, 25601, true, ""), false),
        (reply(200, SIZE, false, ""), false),
        (reply(200, 1, false, ""), false),
        (reply(302, 0, true, ""), false),
        (reply(200, 1, true, "gzip"), false),
    ] {
        let mut script = [reply(204, 0, false, ""), last].into_iter();
        let result = probe_route12(&plan, &CancellationToken::new(), async |kind, req| {
            assert_eq!(req.headers()[header::ACCEPT_ENCODING], "identity");
            assert!(req.uri().query().is_none());
            let suffix = if script.len() == 2 {
                assert_eq!(kind, Probe::Control);
                "probe/204"
            } else {
                assert_eq!(kind, Probe::Payload);
                "probe/64k"
            };
            assert!(req.uri().path().ends_with(suffix));
            script.next().unwrap()
        })
        .await;
        assert_eq!(result, expected);
        assert_eq!(script.len(), 0);
    }
    let cancel = CancellationToken::new();
    assert!(!probe_route12(&plan, &cancel, async |_, _| Observation::HeaderDeadline).await);
    cancel.cancel();
    assert!(
        !probe_route12(&plan, &cancel, async |_, _| panic!(
            "cancelled probe dialed"
        ))
        .await
    );
}

#[test]
fn breaker_query_and_bounded_body() {
    let plan = client(
        Config {
            mode: "chimera-16kb".into(),
            ..config()
        },
        tls(),
    )
    .unwrap();
    let id = Id::parse("0123456789abcdef0123456789abcdef").unwrap();
    let op = Operation::Down {
        seq: 9,
        ack: 2,
        active: true,
    };
    let req = op.request(&plan, &id, Bytes::new()).unwrap();
    assert_eq!(req.uri().path(), "/api/stream/16kb/");
    let query = req.uri().query().unwrap();
    assert_eq!(
        query,
        "ack=2&active=1&hray16=0123456789abcdef0123456789abcdef&op=down&q=a+b&seq=9"
    );
    assert_eq!(
        Operation::parse(req.method(), query).unwrap().unwrap(),
        (id.clone(), op)
    );
    for bad in ["seq=10", "seq=1", "seq=-1", "seq=18446744073709551616"] {
        assert!(
            Operation::parse(&Method::GET, &query.replace("seq=9", bad))
                .unwrap()
                .is_err()
        );
    }
    assert!(Operation::parse(&Method::POST, query).unwrap().is_err());
    assert!(Operation::parse(&Method::GET, "op=down").is_none());
    assert!(Id::parse(&"z".repeat(32)).is_none());
    for n in [0, 1, MAX_CHUNK, MAX_CHUNK + 1] {
        assert_eq!(
            Operation::Up(3)
                .request(&plan, &id, vec![0; n].into())
                .is_ok(),
            (1..=MAX_CHUNK).contains(&n)
        );
    }
}
