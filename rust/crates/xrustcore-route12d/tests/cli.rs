mod common;

use std::{path::PathBuf, process::Command, time::Duration};

use common::*;
use tokio::io::AsyncWriteExt;
use xrustcore_route12d::{Config, RouteConfig, parse_client_hello};

const BIN: &str = env!("CARGO_BIN_EXE_route12d");

fn write_cfg(dir: &std::path::Path, name: &str, cfg: &Config) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(cfg).unwrap()).unwrap();
    path
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_check_errors_help_and_graceful_signal() {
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
    let path = write_cfg(dir.path(), "check.json", &cfg);
    let p = path.to_str().unwrap();

    let out = run_cli(&["-config", p, "-check"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "route12d config OK: 2 route(s), listen 127.0.0.1:443\n"
    );
    assert!(out.stderr.is_empty());
    // Go flag also accepts double dash and =value; Rust accepts -c too.
    let out = run_cli(&[&format!("--config={p}"), "--check"]);
    assert!(out.status.success());
    let out = run_cli(&["-c", p, "-check"]);
    assert!(out.status.success());

    let out = run_cli(&[]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "usage: route12d -config /path/to/config.json [-check]\n"
    );
    let out = run_cli(&["-bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("flag provided but not defined"));
    let out = run_cli(&["-h"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage: route12d"));

    // Invalid configs: exit 1 with route12d config: message.
    let mut bad = cfg.clone();
    bad.listen = "127.0.0.1".into();
    let bad_path = write_cfg(dir.path(), "bad.json", &bad);
    let out = run_cli(&["-config", bad_path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("route12d config:"));
    let unknown = dir.path().join("unknown.json");
    std::fs::write(&unknown, r#"{"listen":"127.0.0.1:443","extra":1}"#).unwrap();
    let out = run_cli(&["-config", unknown.to_str().unwrap(), "-check"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("route12d config:"));
    let out = run_cli(&["-config", dir.path().join("missing.json").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));

    // Start daemon on port 0, verify routing and SIGTERM graceful exit.
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local_tls12(b"local").await;
    let mut live = base_config();
    live.listen = "127.0.0.1:0".into();
    live.fallback_sni = "site.test".into();
    live.routes[0].target = target.addr.to_string();
    live.routes[0].local = local.addr.to_string();
    let live_path = write_cfg(dir.path(), "live.json", &live);
    let mut proc = spawn_listening_binary(BIN, &live_path);
    assert!(
        proc.lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("route12d listening on") && l.contains("with 1 route(s)"))
    );
    let guest = test_hello("site.test", &[2u8; 32], true, None);
    let mut payload = guest.clone();
    payload.extend_from_slice(b"cli-echo");
    {
        let mut c = connect(proc.addr).await;
        use tokio::io::AsyncReadExt;
        c.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }
    let signed = signed_test_hello("site.test", &KEY_ZERO, now_bucket(), None, true);
    let sid = parse_client_hello(&signed[5..])
        .unwrap()
        .session_id
        .to_vec();
    let expected = [server_hello_tls12(&sid, true), b"local".to_vec()].concat();
    {
        let mut c = connect(proc.addr).await;
        c.write_all(&signed).await.unwrap();
        let got = read_exact_timeout(&mut c, expected.len()).await;
        assert_eq!(got, expected);
    }
    let status = proc.terminate();
    assert!(status.success(), "expected graceful exit 0, got {status:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_processes_share_replay_journal() {
    let dir = private_tempdir();
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local_tls12(b"local").await;
    let mut cfg = base_config();
    cfg.listen = "127.0.0.1:0".into();
    cfg.fallback_sni = "site.test".into();
    cfg.replay_dir = dir.path().to_str().unwrap().into();
    cfg.routes[0].target = target.addr.to_string();
    cfg.routes[0].local = local.addr.to_string();
    let cfg_a = write_cfg(dir.path(), "a.json", &cfg);
    let cfg_b = write_cfg(dir.path(), "b.json", &cfg);
    let mut proc_a = spawn_listening_binary(BIN, &cfg_a);
    let mut proc_b = spawn_listening_binary(BIN, &cfg_b);

    let bucket = now_bucket();
    let first = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"first"), true);
    let sid = parse_client_hello(&first[5..]).unwrap().session_id.to_vec();
    let local_flight = [server_hello_tls12(&sid, true), b"local".to_vec()].concat();

    // Process A accepts the fresh tag and writes the digest to the journal.
    {
        let mut c = connect(proc_a.addr).await;
        c.write_all(&first).await.unwrap();
        assert_eq!(
            read_exact_timeout(&mut c, local_flight.len()).await,
            local_flight
        );
    }
    // Process B has a separate in-memory cache but sees the shared digest.
    {
        let mut c = connect(proc_b.addr).await;
        c.write_all(&first).await.unwrap();
        assert_eq!(read_exact_timeout(&mut c, first.len()).await, first);
    }
    // Opposite direction with another distinct ClientHello.
    let second = signed_test_hello("site.test", &KEY_ZERO, bucket, Some(b"second"), true);
    let sid2 = parse_client_hello(&second[5..])
        .unwrap()
        .session_id
        .to_vec();
    let local_flight2 = [server_hello_tls12(&sid2, true), b"local".to_vec()].concat();
    {
        let mut c = connect(proc_b.addr).await;
        c.write_all(&second).await.unwrap();
        assert_eq!(
            read_exact_timeout(&mut c, local_flight2.len()).await,
            local_flight2
        );
    }
    {
        let mut c = connect(proc_a.addr).await;
        c.write_all(&second).await.unwrap();
        assert_eq!(read_exact_timeout(&mut c, second.len()).await, second);
    }
    let files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("route12-v1-"))
        .collect();
    assert_eq!(files.len(), 1);
    let journal = std::fs::read(dir.path().join(&files[0])).unwrap();
    assert_eq!(journal.len(), 16 + 64);
    assert_eq!(&journal[8..16], &(bucket as u64).to_be_bytes());

    assert!(proc_a.terminate().success());
    assert!(proc_b.terminate().success());
    // Both processes exited promptly; SIGTERM was graceful.
    let _ = Duration::from_millis(10);
}
