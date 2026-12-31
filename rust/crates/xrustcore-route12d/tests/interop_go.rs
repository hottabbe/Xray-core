mod common;

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

use common::*;
use tokio::io::AsyncWriteExt;
use xrustcore_route12d::{Config, RouteConfig, parse_client_hello};

const RUST_BIN: &str = env!("CARGO_BIN_EXE_route12d");

fn go_bin() -> String {
    std::env::var("XRUSTCORE_GO_ROUTE12D")
        .expect("set XRUSTCORE_GO_ROUTE12D to the Go route12d binary")
}

fn run_cli(bin: &str, args: &[&str]) -> Output {
    Command::new(bin).args(args).output().unwrap()
}

fn write_cfg(dir: &Path, name: &str, cfg: &Config) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(cfg).unwrap()).unwrap();
    path
}

#[test]
#[ignore = "requires XRUSTCORE_GO_ROUTE12D"]
fn go_cli_check_parity() {
    let go = go_bin();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = base_config();
    cfg.routes.push(RouteConfig {
        sni: "second.test".into(),
        target: "192.0.2.11:443".into(),
        local: "127.0.0.1:18444".into(),
        key: KEY2_B64.into(),
        direct: "full-or-resume".into(),
    });
    cfg.listen = "127.0.0.1:443".into();
    let path = write_cfg(dir.path(), "valid.json", &cfg);
    let p = path.to_str().unwrap();

    let go_out = run_cli(&go, &["-config", p, "-check"]);
    let rs_out = run_cli(RUST_BIN, &["-config", p, "-check"]);
    assert!(go_out.status.success(), "{go_out:?}");
    assert_eq!(rs_out.status.code(), go_out.status.code());
    assert_eq!(rs_out.stdout, go_out.stdout);
    assert_eq!(
        String::from_utf8_lossy(&rs_out.stdout),
        "route12d config OK: 2 route(s), listen 127.0.0.1:443\n"
    );

    // Missing config: exact same usage and exit code 2.
    let go_out = run_cli(&go, &[]);
    let rs_out = run_cli(RUST_BIN, &[]);
    assert_eq!(rs_out.status.code(), Some(2));
    assert_eq!(rs_out.status.code(), go_out.status.code());
    assert_eq!(rs_out.stderr, go_out.stderr);

    // Unknown JSON field: both reject with exit 1 and route12d config:.
    let unknown = dir.path().join("unknown.json");
    std::fs::write(&unknown, r#"{"listen":"127.0.0.1:443","bogus":1}"#).unwrap();
    let go_out = run_cli(&go, &["-config", unknown.to_str().unwrap(), "-check"]);
    let rs_out = run_cli(RUST_BIN, &["-config", unknown.to_str().unwrap(), "-check"]);
    assert_eq!(rs_out.status.code(), Some(1));
    assert_eq!(rs_out.status.code(), go_out.status.code());
    assert!(String::from_utf8_lossy(&go_out.stderr).contains("route12d config:"));
    assert!(String::from_utf8_lossy(&rs_out.stderr).contains("route12d config:"));

    // Invalid fallback_cert and invalid route SNI rejected by both.
    for (name, raw) in [
        (
            "fallback-cert.json",
            r#"{"listen":"127.0.0.1:443","fallback_cert":7,"routes":[{"sni":"site.test","target":"192.0.2.1:443","local":"127.0.0.1:18443","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}"#,
        ),
        (
            "bad-sni.json",
            r#"{"listen":"127.0.0.1:443","routes":[{"sni":"127.0.0.1","target":"192.0.2.1:443","local":"127.0.0.1:18443","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}"#,
        ),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, raw).unwrap();
        let go_out = run_cli(&go, &["-config", path.to_str().unwrap(), "-check"]);
        let rs_out = run_cli(RUST_BIN, &["-config", path.to_str().unwrap(), "-check"]);
        assert_eq!(rs_out.status.code(), Some(1), "{name}: {rs_out:?}");
        assert_eq!(rs_out.status.code(), go_out.status.code(), "{name}");
    }
}

async fn exchange(
    addr: std::net::SocketAddr,
    wire: &[u8],
    payload: &[u8],
    expected_len: Option<usize>,
) -> Vec<u8> {
    let mut c = connect(addr).await;
    let mut sent = wire.to_vec();
    sent.extend_from_slice(payload);
    c.write_all(&sent).await.unwrap();
    match expected_len {
        Some(len) => {
            let got = read_exact_timeout(&mut c, len).await;
            let _ = c.shutdown().await;
            got
        }
        None => read_to_eof_timeout(&mut c, Duration::from_secs(2))
            .await
            .unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires XRUSTCORE_GO_ROUTE12D"]
async fn go_routing_parity_and_shared_journal() {
    let go = go_bin();
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local(move |hello| {
        let mut flight = if hello.sni == Some("entry.test") {
            tls13_server_hello(
                hello.session_id,
                0x1301,
                [0x22; 32],
                &tls13_valid_extensions(),
                &[],
            )
        } else {
            server_hello_tls12(hello.session_id, true)
        };
        flight.extend_from_slice(b"local");
        Some(flight)
    })
    .await;

    let mut base = Config {
        listen: "127.0.0.1:0".into(),
        fallback_sni: "site.test".into(),
        fallback_malformed: true,
        routes: vec![
            RouteConfig {
                sni: "site.test".into(),
                target: target.addr.to_string(),
                local: local.addr.to_string(),
                key: KEY_B64.into(),
                direct: String::new(),
            },
            RouteConfig {
                sni: "entry.test".into(),
                target: target.addr.to_string(),
                local: local.addr.to_string(),
                key: KEY2_B64.into(),
                direct: "tls13-full".into(),
            },
        ],
        ..Config::default()
    };

    // 1. Routing parity with independent journals per implementation.
    let dir_go = private_tempdir();
    let dir_rs = private_tempdir();
    let mut go_cfg = base.clone();
    go_cfg.replay_dir = dir_go.path().to_str().unwrap().into();
    let mut rs_cfg = base.clone();
    rs_cfg.replay_dir = dir_rs.path().to_str().unwrap().into();
    let go_cfg_path = write_cfg(dir_go.path(), "go.json", &go_cfg);
    let rs_cfg_path = write_cfg(dir_rs.path(), "rs.json", &rs_cfg);
    let mut go_proc = spawn_listening_binary(&go, &go_cfg_path);
    let mut rs_proc = spawn_listening_binary(RUST_BIN, &rs_cfg_path);
    let bucket = now_bucket();

    let guest = test_hello("site.test", &[7u8; 32], true, None);
    let payload = b"parity";
    let go_got = exchange(
        go_proc.addr,
        &guest,
        payload,
        Some(guest.len() + payload.len()),
    )
    .await;
    let rs_got = exchange(
        rs_proc.addr,
        &guest,
        payload,
        Some(guest.len() + payload.len()),
    )
    .await;
    assert_eq!(go_got, rs_got);
    assert_eq!(rs_got, [guest.as_slice(), payload].concat());

    let signed = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"parity"), true);
    let sid = parse_client_hello(&signed[5..])
        .unwrap()
        .session_id
        .to_vec();
    let mut expected_local = server_hello_tls12(&sid, true);
    expected_local.extend_from_slice(b"local");
    let local_len = expected_local.len() + payload.len();
    expected_local.extend_from_slice(payload);
    let go_got = exchange(go_proc.addr, &signed, payload, Some(local_len)).await;
    let rs_got = exchange(rs_proc.addr, &signed, payload, Some(local_len)).await;
    assert_eq!(go_got, expected_local, "Go local branch mismatch");
    assert_eq!(rs_got, expected_local, "Rust local branch mismatch");
    // Replay goes to the public target on both.
    let go_got = exchange(
        go_proc.addr,
        &signed,
        payload,
        Some(signed.len() + payload.len()),
    )
    .await;
    let rs_got = exchange(
        rs_proc.addr,
        &signed,
        payload,
        Some(signed.len() + payload.len()),
    )
    .await;
    assert_eq!(go_got, rs_got);
    assert_eq!(rs_got, [signed.as_slice(), payload].concat());

    // Unknown SNI and fallbackMalformed traffic reach target echo on both.
    for wire in [test_hello("unknown.test", &[5u8; 32], true, None), {
        let mut mal = test_hello("site.test", &[3u8; 32], true, None);
        let idx = mal.len() - 5;
        mal[idx] = 1;
        mal
    }] {
        let go_got = exchange(go_proc.addr, &wire, b"", Some(wire.len())).await;
        let rs_got = exchange(rs_proc.addr, &wire, b"", Some(wire.len())).await;
        assert_eq!(go_got, wire);
        assert_eq!(rs_got, wire);
    }

    // tls13-full valid route matches on both; incompatible offer closes on both.
    let opts = Tls13OfferOpts {
        sni: "entry.test".into(),
        ..Tls13OfferOpts::default()
    };
    let t13_wire = signed_tls13_offer(&opts, &KEY_TWO, bucket);
    let sid13 = parse_client_hello(&t13_wire[5..])
        .unwrap()
        .session_id
        .to_vec();
    let mut expected13 =
        tls13_server_hello(&sid13, 0x1301, [0x22; 32], &tls13_valid_extensions(), &[]);
    expected13.extend_from_slice(b"local");
    let go_got = exchange(go_proc.addr, &t13_wire, b"", Some(expected13.len())).await;
    let rs_got = exchange(rs_proc.addr, &t13_wire, b"", Some(expected13.len())).await;
    assert_eq!(go_got, expected13);
    assert_eq!(rs_got, expected13);

    let mut bad_opts = opts.clone();
    bad_opts.alpn = vec![b"h2"];
    bad_opts.random[0] = 9;
    let bad13 = signed_tls13_offer(&bad_opts, &KEY_TWO, bucket);
    let go_got = exchange(go_proc.addr, &bad13, b"", None).await;
    let rs_got = exchange(rs_proc.addr, &bad13, b"", None).await;
    assert!(go_got.is_empty());
    assert!(rs_got.is_empty());

    assert!(go_proc.terminate().success());
    assert!(rs_proc.terminate().success());

    // 2. One shared replayDir between Go and Rust processes: each digest
    // written by either implementation is seen by the other.
    let shared = private_tempdir();
    base.replay_dir = shared.path().to_str().unwrap().into();
    let go_cfg = write_cfg(shared.path(), "go-shared.json", &base);
    let rs_cfg = write_cfg(shared.path(), "rs-shared.json", &base);
    let mut go_proc = spawn_listening_binary(&go, &go_cfg);
    let mut rs_proc = spawn_listening_binary(RUST_BIN, &rs_cfg);
    let bucket = now_bucket();
    let first = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"shared-first"), true);
    let sid = parse_client_hello(&first[5..]).unwrap().session_id.to_vec();
    let mut first_local = server_hello_tls12(&sid, true);
    first_local.extend_from_slice(b"local");
    // Go accepts it.
    assert_eq!(
        exchange(go_proc.addr, &first, b"", Some(first_local.len())).await,
        first_local
    );
    // Rust sees Go's journal digest and sends replay to target.
    assert_eq!(
        exchange(rs_proc.addr, &first, b"", Some(first.len())).await,
        first
    );
    // Rust accepts a distinct hello and Go sees its digest.
    let second = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"shared-second"), true);
    let sid2 = parse_client_hello(&second[5..])
        .unwrap()
        .session_id
        .to_vec();
    let mut second_local = server_hello_tls12(&sid2, true);
    second_local.extend_from_slice(b"local");
    assert_eq!(
        exchange(rs_proc.addr, &second, b"", Some(second_local.len())).await,
        second_local
    );
    assert_eq!(
        exchange(go_proc.addr, &second, b"", Some(second.len())).await,
        second
    );
    // Shared tls13 route digest also crosses implementations.
    let third = signed_tls13_offer(&opts, &KEY_TWO, bucket);
    let sid3 = parse_client_hello(&third[5..]).unwrap().session_id.to_vec();
    let mut third_local =
        tls13_server_hello(&sid3, 0x1301, [0x22; 32], &tls13_valid_extensions(), &[]);
    third_local.extend_from_slice(b"local");
    assert_eq!(
        exchange(rs_proc.addr, &third, b"", Some(third_local.len())).await,
        third_local
    );
    assert_eq!(
        exchange(go_proc.addr, &third, b"", Some(third.len())).await,
        third
    );
    assert!(go_proc.terminate().success());
    assert!(rs_proc.terminate().success());
}
