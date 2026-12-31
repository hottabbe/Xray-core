mod common;

use std::{
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use xrustcore_route12d::{RouteConfig, parse_client_hello, read_client_hello};

#[tokio::test]
async fn guest_private_replay_and_fallback_routing() {
    let (target, target_seen) = spawn_echo().await;
    let (local, local_seen) = spawn_local_tls12(b"local").await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let bucket = now_bucket();

    // Ordinary guest branch: no valid SID-MAC goes to the public target echo.
    let guest_wire = test_hello("site.test", &[7u8; 32], true, None);
    let guest_payload = b"guest-payload";
    {
        let mut c = connect(srv.addr).await;
        let mut sent = guest_wire.clone();
        sent.extend_from_slice(guest_payload);
        c.write_all(&sent).await.unwrap();
        let got = read_exact_timeout(&mut c, sent.len()).await;
        assert_eq!(got, sent);
    }
    assert_eq!(local_seen.lock().unwrap().len(), 0);
    assert_eq!(
        target_seen.lock().unwrap()[0],
        [guest_wire.as_slice(), guest_payload].concat()
    );

    // Valid fresh SID-MAC goes to the private local branch through the gate.
    let signed = signed_test_hello("site.test", &KEY_ZERO, bucket, None, true);
    let sid = parse_client_hello(&signed[5..])
        .unwrap()
        .session_id
        .to_vec();
    let payload = b"private-payload";
    let expected_local = [
        server_hello_tls12(&sid, true),
        b"local".to_vec(),
        payload.to_vec(),
    ]
    .concat();
    {
        let mut c = connect(srv.addr).await;
        let mut sent = signed.clone();
        sent.extend_from_slice(payload);
        c.write_all(&sent).await.unwrap();
        let got = read_exact_timeout(&mut c, expected_local.len()).await;
        assert_eq!(got, expected_local);
    }
    {
        let captured = local_seen.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].prefix, signed);
        assert_eq!(captured[0].raw, signed[5..]);
        assert_eq!(captured[0].sni.as_deref(), Some("site.test"));
    }

    // Replaying the same ClientHello goes to the public target intact.
    {
        let mut c = connect(srv.addr).await;
        let mut sent = signed.clone();
        sent.extend_from_slice(payload);
        c.write_all(&sent).await.unwrap();
        let got = read_exact_timeout(&mut c, sent.len()).await;
        assert_eq!(got, sent);
    }
    assert_eq!(local_seen.lock().unwrap().len(), 1);

    // Wrong key / random SID: route target, not local.
    let wrong_key = signed_test_hello("site.test", &KEY_TWO, bucket, None, true);
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&wrong_key).await.unwrap();
        let got = read_exact_timeout(&mut c, wrong_key.len()).await;
        assert_eq!(got, wrong_key);
    }
    assert_eq!(local_seen.lock().unwrap().len(), 1);

    // Unknown and missing SNI use fallbackSni's public target.
    for wire in [
        test_hello("other.test", &[5u8; 32], true, None),
        test_hello("", &[6u8; 32], true, None),
    ] {
        let mut c = connect(srv.addr).await;
        let mut sent = wire.clone();
        sent.extend_from_slice(b"fallback");
        c.write_all(&sent).await.unwrap();
        let got = read_exact_timeout(&mut c, sent.len()).await;
        assert_eq!(got, sent);
    }
    assert_eq!(local_seen.lock().unwrap().len(), 1);
    assert!(target.hits.load(Ordering::SeqCst) >= 4);

    // Malformed complete ClientHello without fallbackMalformed closes before dial.
    let mut malformed = test_hello("site.test", &[3u8; 32], true, None);
    let mal_idx = malformed.len() - 5;
    malformed[mal_idx] = 1; // malformed supported_versions after parsed fields
    let before_target = target.hits.load(Ordering::SeqCst);
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&malformed).await.unwrap();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(got.is_empty());
    }
    assert_eq!(target.hits.load(Ordering::SeqCst), before_target);
    assert_eq!(local_seen.lock().unwrap().len(), 1);
    shutdown_server(srv).await;

    // fallbackMalformed=true forwards the exact malformed Hello to fallback target.
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.fallback_malformed = true;
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&malformed).await.unwrap();
        let got = read_exact_timeout(&mut c, malformed.len()).await;
        assert_eq!(got, malformed);
    }
    assert_eq!(local_seen.lock().unwrap().len(), 1);
    shutdown_server(srv).await;

    // Without fallbackSni, unknown/missing SNI and malformed traffic close.
    let cfg = base_config();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    for wire in [
        test_hello("other.test", &[5u8; 32], true, None),
        test_hello("", &[6u8; 32], true, None),
    ] {
        let mut c = connect(srv.addr).await;
        c.write_all(&wire).await.unwrap();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(got.is_empty());
    }
    // Known fresh signed hello still reaches local.
    let fresh = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"fresh"), true);
    let sid = parse_client_hello(&fresh[5..]).unwrap().session_id.to_vec();
    let expected = [server_hello_tls12(&sid, true), b"local".to_vec()].concat();
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&fresh).await.unwrap();
        let got = read_exact_timeout(&mut c, expected.len()).await;
        assert_eq!(got, expected);
    }
    shutdown_server(srv).await;
}

#[tokio::test]
async fn fallback_cert_zero_routes_unmatched_and_malformed() {
    fn direct_config(fallback_cert: Option<i32>, malformed: bool) -> xrustcore_route12d::Config {
        let mut cfg = base_config();
        cfg.fallback_sni = "site.test".into();
        cfg.fallback_cert = fallback_cert;
        cfg.fallback_malformed = malformed;
        cfg
    }
    let mut base_hello = test_hello("", &[0u8; 32], true, None);
    let mal_idx = base_hello.len() - 5;
    base_hello[mal_idx] = 1;

    // Helper runs one scenario against fresh marker endpoints.
    async fn run_case(
        name: &str,
        cert: Option<i32>,
        malformed_enabled: bool,
        wire: Vec<u8>,
        want: &'static str,
    ) {
        let (target, target_seen) = spawn_marker(b"target", wire.len()).await;
        let (local, local_seen) = spawn_marker(b"local", wire.len()).await;
        let cfg = direct_config(cert, malformed_enabled);
        let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
        let mut c = connect(srv.addr).await;
        c.write_all(&wire).await.unwrap();
        let mut marker = vec![0u8; want.len()];
        tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut marker))
            .await
            .unwrap_or_else(|_| panic!("{name}: marker read timed out"))
            .unwrap_or_else(|e| panic!("{name}: marker read failed: {e}"));
        assert_eq!(marker, want.as_bytes(), "{name}");
        if want == "local" {
            assert_eq!(local_seen.lock().unwrap()[0], wire);
            assert_eq!(target.hits.load(Ordering::SeqCst), 0);
        } else {
            assert_eq!(target_seen.lock().unwrap()[0], wire);
            assert_eq!(local.hits.load(Ordering::SeqCst), 0);
        }
        shutdown_server(srv).await;
    }

    run_case(
        "no-sni-direct-default",
        None,
        false,
        test_hello("", &[0; 32], true, None),
        "target",
    )
    .await;
    run_case(
        "unknown-sni-direct-one",
        Some(1),
        false,
        test_hello("other.test", &[0; 32], true, None),
        "target",
    )
    .await;
    run_case(
        "no-sni-nginx-zero",
        Some(0),
        false,
        test_hello("", &[0; 32], true, None),
        "local",
    )
    .await;
    run_case(
        "unknown-sni-nginx-zero",
        Some(0),
        false,
        test_hello("other.test", &[0; 32], true, None),
        "local",
    )
    .await;
    // Known SNI without valid tag still uses route.target, not fallback local.
    run_case(
        "known-sni-unauthorized",
        Some(0),
        false,
        test_hello("site.test", &[0; 32], true, None),
        "target",
    )
    .await;
    run_case(
        "malformed-nginx-zero",
        Some(0),
        true,
        base_hello.clone(),
        "local",
    )
    .await;
    run_case("malformed-direct-one", Some(1), true, base_hello, "target").await;

    // Malformed traffic is dropped when fallbackMalformed is off even with 0.
    let (target, _) = spawn_marker(b"target", 1).await;
    let (local, _) = spawn_marker(b"local", 1).await;
    let cfg = direct_config(Some(0), false);
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let wire = test_hello("", &[0; 32], true, None);
    let mut mal = wire;
    let idx = mal.len() - 5;
    mal[idx] = 1;
    let mut c = connect(srv.addr).await;
    c.write_all(&mal).await.unwrap();
    let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(got.is_empty());
    assert_eq!(target.hits.load(Ordering::SeqCst), 0);
    assert_eq!(local.hits.load(Ordering::SeqCst), 0);
    shutdown_server(srv).await;
}

#[tokio::test]
async fn fallback_cert_zero_rejects_tls13_full_route() {
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.fallback_cert = Some(0);
    cfg.routes[0].direct = "tls13-full".into();
    assert!(xrustcore_route12d::build_runtime_config(cfg).is_err());
}

#[tokio::test]
async fn fragmentation_replay_identity_and_multiple_sni() {
    let (target, _) = spawn_echo().await;
    let (local, local_seen) = spawn_local_tls12(b"local").await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.routes.push(RouteConfig {
        sni: "second.test".into(),
        target: target.addr.to_string(),
        local: local.addr.to_string(),
        key: KEY2_B64.into(),
        direct: String::new(),
    });
    let rc = runtime_config(cfg, target.addr, local.addr);
    let srv = start_server_with_config(rc).await;
    let bucket = now_bucket();

    let signed = signed_test_hello("site.test", &KEY_ZERO, bucket, None, true);
    let sid = parse_client_hello(&signed[5..])
        .unwrap()
        .session_id
        .to_vec();
    let msg = &signed[5..];
    let mut fragmented = record_of(22, &msg[..1]);
    fragmented.extend_from_slice(&record_of(22, &msg[1..3]));
    fragmented.extend_from_slice(&record_of(22, &msg[3..30]));
    let mut rest = msg[30..].to_vec();
    rest.extend_from_slice(&[9, 8, 7]); // read-ahead inside the last record
    fragmented.extend_from_slice(&record_of(22, &rest));

    // Fragmented signed ClientHello reaches local with exact bytes preserved.
    let expected = [server_hello_tls12(&sid, true), b"local".to_vec()].concat();
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&fragmented).await.unwrap();
        let got = read_exact_timeout(&mut c, expected.len()).await;
        assert_eq!(got, expected);
    }
    {
        let seen = local_seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].prefix, fragmented);
        assert_eq!(seen[0].raw, &signed[5..]);
    }

    // Replay identity is over the ClientHello message, independent of TLS
    // record boundaries: both original and fragmented wire go to target.
    for wire in [signed.clone(), fragmented.clone()] {
        let mut c = connect(srv.addr).await;
        c.write_all(&wire).await.unwrap();
        let got = read_exact_timeout(&mut c, wire.len()).await;
        assert_eq!(got, wire);
    }
    assert_eq!(local_seen.lock().unwrap().len(), 1);

    // Second route uses its own SNI/key; key of route 1 is unauthorized.
    let signed2 = signed_test_hello("second.test", &KEY_TWO, bucket, None, true);
    let sid2 = parse_client_hello(&signed2[5..])
        .unwrap()
        .session_id
        .to_vec();
    let expected2 = [server_hello_tls12(&sid2, true), b"local".to_vec()].concat();
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&signed2).await.unwrap();
        let got = read_exact_timeout(&mut c, expected2.len()).await;
        assert_eq!(got, expected2);
    }
    let wrong_for_second = signed_test_hello("second.test", &KEY_ZERO, bucket, Some(b"x"), true);
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&wrong_for_second).await.unwrap();
        let got = read_exact_timeout(&mut c, wrong_for_second.len()).await;
        assert_eq!(got, wrong_for_second);
    }

    // Concurrent distinct authenticated hellos for both SNI entries.
    let mut tasks = Vec::new();
    for i in 0..12u8 {
        let addr = srv.addr;
        let sni = if i % 2 == 0 {
            "site.test"
        } else {
            "second.test"
        };
        let key = if i % 2 == 0 { KEY_ZERO } else { KEY_TWO };
        let ticket = [i, 0xAA];
        let rec = signed_test_hello(sni, &key, bucket, Some(&ticket), true);
        let sid = parse_client_hello(&rec[5..]).unwrap().session_id.to_vec();
        tasks.push(tokio::spawn(async move {
            let mut c = connect(addr).await;
            c.write_all(&rec).await.unwrap();
            let expected = [server_hello_tls12(&sid, true), b"local".to_vec()].concat();
            let got = read_exact_timeout(&mut c, expected.len()).await;
            assert_eq!(got, expected);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(local_seen.lock().unwrap().len(), 14);
    shutdown_server(srv).await;
}

#[tokio::test]
async fn tls12_full_gate_valid_invalid_and_read_ahead() {
    let bucket = now_bucket();
    let wire = signed_test_hello("site.test", &KEY_ZERO, bucket, None, true);
    let sid = parse_client_hello(&wire[5..]).unwrap().session_id.to_vec();

    // Valid full ServerHello plus read-ahead tail is forwarded verbatim.
    let mut response = server_hello_tls12(&sid, true);
    response.extend_from_slice(b"TAIL");
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    let (target, _) = spawn_echo().await;
    let (local, local_seen) = spawn_local(move |_| Some(response.clone())).await;
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let mut expected = server_hello_tls12(&sid, true);
    expected.extend_from_slice(b"TAIL");
    let payload = b"echo";
    let mut c = connect(srv.addr).await;
    let mut sent = wire.clone();
    sent.extend_from_slice(payload);
    c.write_all(&sent).await.unwrap();
    let got = read_exact_timeout(&mut c, expected.len() + payload.len()).await;
    assert_eq!(got, [expected.clone(), payload.to_vec()].concat());
    assert_eq!(local_seen.lock().unwrap()[0].raw, wire[5..]);
    shutdown_server(srv).await;

    // Fragmented across TLS records inside ServerHello, with all bytes kept.
    let wire = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"frag"), true);
    let sid = parse_client_hello(&wire[5..]).unwrap().session_id.to_vec();
    let sh = server_hello_tls12(&sid, true);
    let msg = &sh[5..];
    let mut fragmented = record_of(22, &msg[..7]);
    fragmented.extend_from_slice(&record_of(22, &msg[7..]));
    fragmented.extend_from_slice(b"READAHEAD");
    let (target, _) = spawn_echo().await;
    let resp = fragmented.clone();
    let (local, _) = spawn_local(move |_| Some(resp.clone())).await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let mut c = connect(srv.addr).await;
    c.write_all(&wire).await.unwrap();
    let got = read_exact_timeout(&mut c, fragmented.len()).await;
    assert_eq!(got, fragmented);
    assert_eq!(local.hits.load(Ordering::SeqCst), 1);
    shutdown_server(srv).await;

    // Invalid ServerHello variants are withheld (client sees EOF, 0 bytes).
    let invalid_cases: Vec<(&str, Vec<u8>)> = vec![
        ("wrong-version", {
            let mut r = tls12_server_hello_custom(&sid, 0xc02f, 0, &tls12_valid_extensions(), &[]);
            r[9..11].copy_from_slice(&0x0301u16.to_be_bytes());
            r
        }),
        (
            "unoffered-suite",
            tls12_server_hello_custom(&sid, 0xc030, 0, &tls12_valid_extensions(), &[]),
        ),
        (
            "tls13-suite-on-12-route",
            tls12_server_hello_custom(&sid, 0x1301, 0, &tls12_valid_extensions(), &[]),
        ),
        (
            "missing-ems",
            tls12_server_hello_custom(&sid, 0xc02f, 0, &[0, 16, 0, 5, 0, 3, 2, b'h', b'2'], &[]),
        ),
        (
            "missing-alpn-h2",
            tls12_server_hello_custom(&sid, 0xc02f, 0, &[0, 23, 0, 0], &[]),
        ),
        (
            "alpn-http11",
            tls12_server_hello_custom(
                &sid,
                0xc02f,
                0,
                &[
                    0, 23, 0, 0, 0, 16, 0, 12, 0, 10, 8, b'h', b't', b't', b'p', b'/', b'1', b'.',
                    b'1',
                ],
                &[],
            ),
        ),
        (
            "supported-versions-in-sh",
            tls12_server_hello_custom(
                &sid,
                0xc02f,
                0,
                &[
                    0, 23, 0, 0, 0, 16, 0, 5, 0, 3, 2, b'h', b'2', 0, 43, 0, 2, 3, 3,
                ],
                &[],
            ),
        ),
        (
            "duplicate-extension",
            tls12_server_hello_custom(
                &sid,
                0xc02f,
                0,
                &[0, 23, 0, 0, 0, 23, 0, 0, 0, 16, 0, 5, 0, 3, 2, b'h', b'2'],
                &[],
            ),
        ),
        (
            "bad-compression",
            tls12_server_hello_custom(&sid, 0xc02f, 1, &tls12_valid_extensions(), &[]),
        ),
        ("ccs-before-hello", record_of(20, &[1])),
        ("zero-length-record", vec![22, 3, 3, 0, 0]),
        ("record-version", vec![22, 3, 0, 0, 1, 2]),
        (
            "truncated-serverhello",
            server_hello_tls12(&sid, true)[..12].to_vec(),
        ),
    ];
    for (i, (name, invalid)) in invalid_cases.into_iter().enumerate() {
        let wire = signed_test_hello(
            "site.test",
            &KEY_ZERO,
            bucket,
            Some(format!("bad{i}").as_bytes()),
            true,
        );
        let (target, _) = spawn_echo().await;
        let resp = invalid.clone();
        let (local, _) = spawn_local(move |_| Some(resp.clone())).await;
        let mut cfg = base_config();
        cfg.fallback_sni = "site.test".into();
        cfg.server_hello_timeout = "500ms".into();
        let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
        let mut c = connect(srv.addr).await;
        c.write_all(&wire).await.unwrap();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(got.is_empty(), "{name}: released {} bytes", got.len());
        assert_eq!(local.hits.load(Ordering::SeqCst), 1, "{name}");
        assert_eq!(target.hits.load(Ordering::SeqCst), 0, "{name}");
        shutdown_server(srv).await;
    }

    // Oversized local flight (>128 KiB) is rejected before any byte is sent.
    let wire = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"big"), true);
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local(move |_| {
        let mut big = Vec::new();
        let mut first = vec![2, 0x0C, 0, 0]; // ServerHello length 0x0C0000 (>128 KiB)
        first.extend_from_slice(&[0u8; 4]);
        big.extend_from_slice(&record_of(22, &first));
        for _ in 0..9 {
            big.extend_from_slice(&record_of(22, &[0u8; 16384]));
        }
        Some(big)
    })
    .await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.server_hello_timeout = "1s".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let mut c = connect(srv.addr).await;
    c.write_all(&wire).await.unwrap();
    let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(got.is_empty());
    assert_eq!(local.hits.load(Ordering::SeqCst), 1);
    shutdown_server(srv).await;
}

#[tokio::test]
async fn resume_only_requires_ticket_and_ccs_flight() {
    let bucket = now_bucket();
    let (target, _) = spawn_echo().await;
    let (local, local_seen) = spawn_local(move |hello| {
        let mut flight = server_hello_tls12(hello.session_id, true);
        flight.extend_from_slice(&new_session_ticket_record(&[1, 2, 3]));
        flight.extend_from_slice(&record_of(20, &[1]));
        flight.extend_from_slice(b"MARK");
        Some(flight)
    })
    .await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.routes[0].direct = "resume-only".into();
    cfg.server_hello_timeout = "500ms".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;

    // No ticket and empty ticket: closed before dialing local or target.
    for (i, ticket) in [(0u8, None), (1u8, Some(&b""[..]))].into_iter() {
        let wire = signed_test_hello("site.test", &KEY_ZERO, bucket, ticket, true);
        let mut c = connect(srv.addr).await;
        c.write_all(&wire).await.unwrap();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(got.is_empty(), "ticket case {i}");
    }
    assert_eq!(local.hits.load(Ordering::SeqCst), 0);
    assert_eq!(target.hits.load(Ordering::SeqCst), 0);

    // Non-empty ticket reaches local and waits through NST + CCS.
    let wire = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"ticket"), true);
    let sid = parse_client_hello(&wire[5..]).unwrap().session_id.to_vec();
    let mut expected = server_hello_tls12(&sid, true);
    expected.extend_from_slice(&new_session_ticket_record(&[1, 2, 3]));
    expected.extend_from_slice(&record_of(20, &[1]));
    expected.extend_from_slice(b"MARK");
    let payload = b"resumed";
    let mut c = connect(srv.addr).await;
    let mut sent = wire.clone();
    sent.extend_from_slice(payload);
    c.write_all(&sent).await.unwrap();
    let got = read_exact_timeout(&mut c, expected.len() + payload.len()).await;
    assert_eq!(got, [expected.clone(), payload.to_vec()].concat());
    assert_eq!(local_seen.lock().unwrap()[0].raw, wire[5..]);
    shutdown_server(srv).await;

    // Invalid resume-only flights are withheld completely.
    type FlightFactory = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;
    let bad_flights: Vec<(&str, FlightFactory)> = vec![
        (
            "wrong-sid",
            Box::new(|sid| {
                let mut other = sid.to_vec();
                other[0] ^= 1;
                server_hello_tls12(&other, true)
            }),
        ),
        (
            "full-hello-certificate",
            Box::new(|sid| {
                let mut w = server_hello_tls12(sid, true);
                w.extend_from_slice(&record_of(22, &[11, 0, 0, 3, 0, 0, 0]));
                w.extend_from_slice(&record_of(20, &[1]));
                w
            }),
        ),
        (
            "bad-ticket-length",
            Box::new(|sid| {
                let mut w = server_hello_tls12(sid, true);
                let mut bad = new_session_ticket_record(&[1, 2, 3]);
                // 5 record header + 4 handshake header + 4 lifetime hint = 13..15
                bad[14] = 2;
                w.extend_from_slice(&bad);
                w.extend_from_slice(&record_of(20, &[1]));
                w
            }),
        ),
        (
            "duplicate-ticket",
            Box::new(|sid| {
                let mut w = server_hello_tls12(sid, true);
                let ticket = new_session_ticket_record(&[1, 2, 3]);
                w.extend_from_slice(&ticket);
                w.extend_from_slice(&ticket);
                w.extend_from_slice(&record_of(20, &[1]));
                w
            }),
        ),
        (
            "no-ccs",
            Box::new(|sid| {
                let mut w = server_hello_tls12(sid, true);
                w.extend_from_slice(&new_session_ticket_record(&[1, 2, 3]));
                w
            }),
        ),
        (
            "truncated-before-ccs",
            Box::new(|sid| {
                let mut w = server_hello_tls12(sid, true);
                w.extend_from_slice(&new_session_ticket_record(&[1, 2, 3]));
                let ccs = record_of(20, &[1]);
                w.extend_from_slice(&ccs[..3]);
                w
            }),
        ),
    ];
    for (i, (name, make)) in bad_flights.into_iter().enumerate() {
        let (target, _) = spawn_echo().await;
        let make = Arc::new(make);
        let (local, _) = spawn_local(move |hello| Some(make(hello.session_id))).await;
        let mut cfg = base_config();
        cfg.fallback_sni = "site.test".into();
        cfg.routes[0].direct = "resume-only".into();
        cfg.server_hello_timeout = "300ms".into();
        let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
        let wire = signed_test_hello(
            "site.test",
            &KEY_ZERO,
            bucket,
            Some(format!("rt{i}").as_bytes()),
            true,
        );
        let mut c = connect(srv.addr).await;
        c.write_all(&wire).await.unwrap();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(got.is_empty(), "{name}: released {} bytes", got.len());
        assert_eq!(local.hits.load(Ordering::SeqCst), 1, "{name}");
        assert_eq!(target.hits.load(Ordering::SeqCst), 0, "{name}");
        shutdown_server(srv).await;
    }
}

#[tokio::test]
async fn tls13_full_route_offer_and_gate() {
    let bucket = now_bucket();

    // Incompatible offers are closed before dialing local (even with valid tag).
    let incompatible: Vec<(&str, Tls13OfferOpts)> = vec![
        (
            "alpn-h2",
            Tls13OfferOpts {
                alpn: vec![b"h2"],
                ..Tls13OfferOpts::default()
            },
        ),
        (
            "ticket",
            Tls13OfferOpts {
                ticket: Some(Vec::new()),
                ..Tls13OfferOpts::default()
            },
        ),
        (
            "early-data",
            Tls13OfferOpts {
                early_data: true,
                ..Tls13OfferOpts::default()
            },
        ),
        (
            "psk",
            Tls13OfferOpts {
                psk: true,
                ..Tls13OfferOpts::default()
            },
        ),
        (
            "offers-tls12-too",
            Tls13OfferOpts {
                versions: vec![0x0304, 0x0303],
                ..Tls13OfferOpts::default()
            },
        ),
        (
            "no-key-share",
            Tls13OfferOpts {
                key_share: false,
                ..Tls13OfferOpts::default()
            },
        ),
    ];
    for (name, opts) in incompatible {
        let (target, _) = spawn_echo().await;
        let (local, _) = spawn_local_tls12(b"local").await;
        let mut cfg = base_config();
        cfg.fallback_sni = "entry.test".into();
        cfg.routes[0].sni = "entry.test".into();
        cfg.routes[0].direct = "tls13-full".into();
        let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
        let wire = signed_tls13_offer(&opts, &KEY_ZERO, bucket);
        let mut c = connect(srv.addr).await;
        c.write_all(&wire).await.unwrap();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(got.is_empty(), "{name}");
        assert_eq!(local.hits.load(Ordering::SeqCst), 0, "{name}");
        assert_eq!(target.hits.load(Ordering::SeqCst), 0, "{name}");
        shutdown_server(srv).await;
    }

    // Valid offer reaches local; valid TLS 1.3 ServerHello + tail is forwarded.
    let opts = Tls13OfferOpts::default();
    let wire = signed_tls13_offer(&opts, &KEY_ZERO, bucket);
    let sid = parse_client_hello(&wire[5..]).unwrap().session_id.to_vec();
    let (target, _) = spawn_echo().await;
    let (local, local_seen) = spawn_local(move |hello| {
        let mut flight = tls13_server_hello(
            hello.session_id,
            0x1301,
            [0x22; 32],
            &tls13_valid_extensions(),
            &[],
        );
        flight.extend_from_slice(b"TAIL");
        Some(flight)
    })
    .await;
    let mut cfg = base_config();
    cfg.fallback_sni = "entry.test".into();
    cfg.routes[0].sni = "entry.test".into();
    cfg.routes[0].direct = "tls13-full".into();
    cfg.server_hello_timeout = "500ms".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let mut expected = tls13_server_hello(&sid, 0x1301, [0x22; 32], &tls13_valid_extensions(), &[]);
    expected.extend_from_slice(b"TAIL");
    let payload = b"tls13-payload";
    let mut c = connect(srv.addr).await;
    let mut sent = wire.clone();
    sent.extend_from_slice(payload);
    c.write_all(&sent).await.unwrap();
    let got = read_exact_timeout(&mut c, expected.len() + payload.len()).await;
    assert_eq!(got, [expected.clone(), payload.to_vec()].concat());
    {
        let seen = local_seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].prefix, wire);
        assert_eq!(seen[0].raw, wire[5..]);
        assert_eq!(seen[0].sni.as_deref(), Some("entry.test"));
    }
    // Replay goes to guest target echo.
    let mut c = connect(srv.addr).await;
    c.write_all(&wire).await.unwrap();
    let got = read_exact_timeout(&mut c, wire.len()).await;
    assert_eq!(got, wire);
    shutdown_server(srv).await;

    // Invalid TLS 1.3 selections are withheld.
    let valid_ext = tls13_valid_extensions();
    let mut malicious_ext = valid_ext.clone();
    malicious_ext.extend_from_slice(&[0, 16, 0, 0]);
    let mut psk_selected = valid_ext.clone();
    psk_selected.extend_from_slice(&[0, 41, 0, 2, 0, 0]);
    let mut missing_share = valid_ext[..6].to_vec();
    missing_share.extend_from_slice(&[0, 43, 0, 2, 3, 4]); // duplicate version, no share
    let wrong_group = {
        let mut e = [0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 23, 0, 32].to_vec();
        e.extend_from_slice(&[9u8; 32]);
        e
    };
    let wrong_version = [0, 43, 0, 2, 3, 3, 0, 51, 0, 36, 0, 29, 0, 32]
        .iter()
        .copied()
        .chain(std::iter::repeat_n(9u8, 32))
        .collect::<Vec<_>>();
    let invalid_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "hrr",
            tls13_server_hello(&sid, 0x1301, hrr_random(), &valid_ext, &[]),
        ),
        (
            "tls12-suite",
            tls13_server_hello(&sid, 0xc02f, [0x22; 32], &valid_ext, &[]),
        ),
        ("wrong-sid", {
            let mut s = sid.clone();
            s[0] ^= 1;
            tls13_server_hello(&s, 0x1301, [0x22; 32], &valid_ext, &[])
        }),
        (
            "missing-version-ext",
            tls13_server_hello(&sid, 0x1301, [0x22; 32], &valid_ext[6..], &[]),
        ),
        (
            "wrong-version-ext",
            tls13_server_hello(&sid, 0x1301, [0x22; 32], &wrong_version, &[]),
        ),
        (
            "missing-share",
            tls13_server_hello(&sid, 0x1301, [0x22; 32], &valid_ext[..6], &[]),
        ),
        (
            "wrong-group",
            tls13_server_hello(&sid, 0x1301, [0x22; 32], &wrong_group, &[]),
        ),
        (
            "duplicate-version",
            tls13_server_hello(&sid, 0x1301, [0x22; 32], &missing_share, &[]),
        ),
        (
            "extra-extension",
            tls13_server_hello(&sid, 0x1301, [0x22; 32], &malicious_ext, &[]),
        ),
        (
            "psk-selected",
            tls13_server_hello(&sid, 0x1301, [0x22; 32], &psk_selected, &[]),
        ),
        (
            "trailing-byte",
            tls13_server_hello(&sid, 0x1301, [0x22; 32], &valid_ext, &[11]),
        ),
    ];
    for (i, (name, invalid)) in invalid_cases.into_iter().enumerate() {
        let mut opts = Tls13OfferOpts::default();
        opts.random[0] = i as u8;
        let wire = signed_tls13_offer(&opts, &KEY_ZERO, bucket);
        let (target, _) = spawn_echo().await;
        let resp = invalid.clone();
        let (local, _) = spawn_local(move |_| Some(resp.clone())).await;
        let mut cfg = base_config();
        cfg.fallback_sni = "entry.test".into();
        cfg.routes[0].sni = "entry.test".into();
        cfg.routes[0].direct = "tls13-full".into();
        cfg.server_hello_timeout = "300ms".into();
        let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
        let mut c = connect(srv.addr).await;
        c.write_all(&wire).await.unwrap();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(got.is_empty(), "{name}: released {} bytes", got.len());
        assert_eq!(local.hits.load(Ordering::SeqCst), 1, "{name}");
        assert_eq!(target.hits.load(Ordering::SeqCst), 0, "{name}");
        shutdown_server(srv).await;
    }
}

#[tokio::test]
async fn server_hello_timeout_withholds_and_closes() {
    let bucket = now_bucket();
    let wire = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"slow"), true);
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local(|_| None).await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.server_hello_timeout = "150ms".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let mut c = connect(srv.addr).await;
    let start = Instant::now();
    c.write_all(&wire).await.unwrap();
    let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(got.is_empty());
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(local.hits.load(Ordering::SeqCst), 1);
    shutdown_server(srv).await;
}

#[tokio::test]
async fn half_close_and_large_backpressure_guest() {
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local_tls12(b"local").await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;

    // Guest large transfer (1 MiB + 77 bytes) preserved byte-for-byte with
    // writer half-close propagating a FIN through the relay.
    let payload = vec![0u8; 1_048_653];
    let mut payload = payload;
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i.wrapping_mul(31)) as u8;
    }
    let wire = test_hello("site.test", &[8u8; 32], true, None);
    let mut sent = wire.clone();
    sent.extend_from_slice(&payload);
    let c = connect(srv.addr).await;
    let (mut cr, mut cw) = tokio::io::split(c);
    let writer = tokio::spawn(async move {
        cw.write_all(&sent).await.unwrap();
        cw.shutdown().await.unwrap();
    });
    let mut got = vec![0u8; wire.len() + payload.len()];
    cr.read_exact(&mut got).await.unwrap();
    assert_eq!(got, [wire.clone(), payload.clone()].concat());
    writer.await.unwrap();
    drop(cr);
    shutdown_server(srv).await;

    // Half-close: target reads to EOF, then sends its response.
    let received = Arc::new(Mutex::new(Vec::new()));
    let received_task = received.clone();
    let target = spawn_mock(move |mut stream, _| {
        let received = received_task.clone();
        Box::pin(async move {
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf).await;
            *received.lock().unwrap() = buf;
            let _ = stream.write_all(b"after-eof").await;
            let _ = stream.shutdown().await;
        })
    })
    .await;
    let (_local, _) = spawn_local_tls12(b"local").await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let mut c = connect(srv.addr).await;
    let wire = test_hello("site.test", &[9u8; 32], true, None);
    let mut data = wire.clone();
    data.extend_from_slice(b"half-close-body");
    c.write_all(&data).await.unwrap();
    c.shutdown().await.unwrap(); // FIN to route12d -> target sees EOF
    let response = read_to_eof_timeout(&mut c, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(response, b"after-eof");
    assert_eq!(*received.lock().unwrap(), data);
    shutdown_server(srv).await;
}

#[tokio::test]
async fn limits_malformed_and_max_pending() {
    // maxRecords: three records exceed limit 2, no backend dial.
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local_tls12(b"local").await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.max_records = 2;
    let rc = runtime_config(cfg, target.addr, local.addr);
    let srv = start_server_with_config(rc).await;
    let full = test_hello("site.test", &[1u8; 32], true, None);
    let msg = &full[5..];
    let mut frag = record_of(22, &msg[..10]);
    frag.extend_from_slice(&record_of(22, &msg[10..20]));
    frag.extend_from_slice(&record_of(22, &msg[20..]));
    let mut c = connect(srv.addr).await;
    c.write_all(&frag).await.unwrap();
    // The dispatcher stops after maxRecords leaving the third record unread;
    // TCP may deliver either FIN or RST, but never forwards to a backend.
    match read_to_eof_timeout(&mut c, Duration::from_secs(2)).await {
        Ok(got) => assert!(got.is_empty()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("unexpected read error: {e}"),
    }
    assert_eq!(target.hits.load(Ordering::SeqCst), 0);
    assert_eq!(local.hits.load(Ordering::SeqCst), 0);
    shutdown_server(srv).await;

    // maxMessageBytes below message size rejects before dial.
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.max_message_bytes = 1024;
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    let big_ticket = vec![0x55u8; 2000];
    let wire = test_hello("site.test", &[1u8; 32], true, Some(&big_ticket));
    assert!(wire.len() > 1024);
    let mut c = connect(srv.addr).await;
    c.write_all(&wire).await.unwrap();
    let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(got.is_empty());
    assert_eq!(target.hits.load(Ordering::SeqCst), 0);
    assert_eq!(local.hits.load(Ordering::SeqCst), 0);
    shutdown_server(srv).await;

    // Malformed record headers and timeout.
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.handshake_timeout = "150ms".into();
    let srv = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    for bad in [
        vec![21, 3, 3, 0, 1, 0],
        vec![22, 3, 0, 0, 1, 0],
        vec![22, 3, 3, 0, 0],
        vec![22, 3, 3, 0x40, 1],
    ] {
        let mut c = connect(srv.addr).await;
        c.write_all(&bad).await.unwrap();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(got.is_empty());
    }
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&[22]).await.unwrap();
        let start = Instant::now();
        let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(got.is_empty());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    // Random untrusted bytes never take down the listener.
    let mut state = 0x1234_5678u32;
    for _ in 0..40 {
        let mut data = Vec::new();
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let len = (state as usize % 120) + 1;
        for _ in 0..len {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((state >> 24) as u8);
        }
        let mut c = connect(srv.addr).await;
        let _ = c.write_all(&data).await;
        let _ = read_to_eof_timeout(&mut c, Duration::from_secs(1)).await;
    }
    // Listener still serves valid guest traffic afterwards.
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    let srv2 = start_server_with_config(runtime_config(cfg, target.addr, local.addr)).await;
    shutdown_server(srv).await;
    let guest = test_hello("site.test", &[1u8; 32], true, None);
    let mut c = connect(srv2.addr).await;
    c.write_all(&guest).await.unwrap();
    let got = read_exact_timeout(&mut c, guest.len()).await;
    assert_eq!(got, guest);
    shutdown_server(srv2).await;

    // maxPending=1: second connection is dropped while first holds the slot.
    let (target2, _) = spawn_echo().await;
    let (local2, _) = spawn_local_tls12(b"local").await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.max_pending = 1;
    cfg.handshake_timeout = "300ms".into();
    let srv = start_server_with_config(runtime_config(cfg, target2.addr, local2.addr)).await;
    let holder = connect(srv.addr).await;
    // Give the first handler a moment to acquire the single permit.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut second = connect(srv.addr).await;
    let guest = test_hello("site.test", &[4u8; 32], true, None);
    let _ = second.write_all(&guest).await;
    let got = read_to_eof_timeout(&mut second, Duration::from_millis(500))
        .await
        .unwrap_or_default();
    assert!(got.is_empty());
    drop(holder);
    // After the holder closes/times out, a new connection succeeds.
    let mut ok = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut c = connect(srv.addr).await;
        if c.write_all(&guest).await.is_err() {
            continue;
        }
        if let Ok(Ok(buf)) = tokio::time::timeout(Duration::from_millis(300), async {
            let mut buf = vec![0u8; guest.len()];
            c.read_exact(&mut buf).await.map(|_| buf)
        })
        .await
            && buf == guest
        {
            ok = true;
            break;
        }
    }
    assert!(ok, "slot was not released after first connection closed");
    shutdown_server(srv).await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_local_backend_works() {
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("local.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let unix_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (prefix, raw) = read_client_hello(&mut stream, 16, 84 << 10, 65536)
            .await
            .unwrap();
        let hello = parse_client_hello(&raw).unwrap();
        let mut resp = server_hello_tls12(hello.session_id, true);
        resp.extend_from_slice(b"unix");
        stream.write_all(&resp).await.unwrap();
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
        assert_eq!(prefix, raw_record_first(&raw));
        let _ = stream.shutdown().await;
    });
    let (target, _) = spawn_echo().await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.routes[0].local = format!("unix:{}", sock.display());
    let rc = runtime_config_keep_local(cfg, target.addr);
    let srv = start_server_with_config(rc).await;
    let wire = signed_test_hello("site.test", &KEY_ZERO, now_bucket(), None, true);
    let sid = parse_client_hello(&wire[5..]).unwrap().session_id.to_vec();
    let mut expected = server_hello_tls12(&sid, true);
    expected.extend_from_slice(b"unix");
    expected.extend_from_slice(b"payload");
    let mut c = connect(srv.addr).await;
    let mut sent = wire.clone();
    sent.extend_from_slice(b"payload");
    c.write_all(&sent).await.unwrap();
    let got = read_exact_timeout(&mut c, expected.len()).await;
    assert_eq!(got, expected);
    unix_task.await.unwrap();
    shutdown_server(srv).await;
}

fn raw_record_first(raw: &[u8]) -> Vec<u8> {
    record_of(22, raw)
}

fn runtime_config_keep_local(
    mut cfg: xrustcore_route12d::Config,
    target: std::net::SocketAddr,
) -> xrustcore_route12d::RuntimeConfig {
    cfg.routes[0].target = target.to_string();
    xrustcore_route12d::build_runtime_config(cfg).unwrap()
}

#[tokio::test]
async fn graceful_shutdown_closes_active_connections() {
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local_tls12(b"local").await;
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    let rc = runtime_config(cfg, target.addr, local.addr);
    let dispatcher = Arc::new(xrustcore_route12d::Dispatcher::new(Arc::new(rc)));
    let srv = start_server(dispatcher).await;
    let addr = srv.addr;
    let mut idle = connect(addr).await;
    let mut active = connect(addr).await;
    let wire = test_hello("site.test", &[6u8; 32], true, None);
    active.write_all(&wire).await.unwrap();
    let got = read_exact_timeout(&mut active, wire.len()).await;
    assert_eq!(got, wire);
    let _ = srv.shutdown.send(true);
    tokio::time::timeout(Duration::from_secs(3), srv.task)
        .await
        .expect("serve did not drain")
        .unwrap()
        .unwrap();
    let idle_eof = read_to_eof_timeout(&mut idle, Duration::from_secs(1))
        .await
        .unwrap();
    assert!(idle_eof.is_empty());
    let active_eof = read_to_eof_timeout(&mut active, Duration::from_secs(1))
        .await
        .unwrap();
    assert!(active_eof.is_empty());
    // Listener is gone.
    assert!(TcpStream::connect(addr).await.is_err());
}
