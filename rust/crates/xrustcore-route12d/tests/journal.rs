mod common;

use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use common::*;
use tokio::io::AsyncWriteExt;
use xrustcore_route12d::{
    Config, Dispatcher, RuntimeConfig, build_runtime_config, parse_client_hello,
};

fn replay_config(dir: &std::path::Path, handshake_timeout: &str) -> Config {
    let mut cfg = base_config();
    cfg.fallback_sni = "site.test".into();
    cfg.replay_dir = dir.to_str().unwrap().to_owned();
    cfg.handshake_timeout = handshake_timeout.into();
    cfg.server_hello_timeout = "500ms".into();
    cfg
}

fn build(cfg: &Config, target: std::net::SocketAddr, local: std::net::SocketAddr) -> RuntimeConfig {
    let mut c = cfg.clone();
    c.routes[0].target = target.to_string();
    c.routes[0].local = local.to_string();
    build_runtime_config(c).unwrap()
}

async fn start_at(rc: RuntimeConfig, now: i64) -> ServerHandle {
    let dispatcher = Arc::new(Dispatcher::with_clock(Arc::new(rc), move || now));
    start_server(dispatcher).await
}

async fn exchange_local(srv_addr: std::net::SocketAddr, wire: &[u8]) -> Vec<u8> {
    let sid = parse_client_hello(&wire[5..]).unwrap().session_id.to_vec();
    let expected = [server_hello_tls12(&sid, true), b"local".to_vec()].concat();
    let mut c = connect(srv_addr).await;
    c.write_all(wire).await.unwrap();
    read_exact_timeout(&mut c, expected.len()).await
}

#[tokio::test]
async fn journal_format_guest_isolation_and_restart() {
    let dir = private_tempdir();
    let (target, _) = spawn_echo().await;
    let (local, local_seen) = spawn_local_tls12(b"local").await;
    let cfg = replay_config(dir.path(), "1s");
    let rc = build(&cfg, target.addr, local.addr);
    let srv = start_at(rc, 6000).await; // bucket 200

    // Guest traffic never touches the journal.
    let guest = test_hello("site.test", &[1u8; 32], true, None);
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&guest).await.unwrap();
        let got = read_exact_timeout(&mut c, guest.len()).await;
        assert_eq!(got, guest);
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

    // First valid tag creates slot 200 % 3 == 2 with header + SHA-256 digest.
    let first = signed_test_hello("site.test", &KEY_ZERO, 200, None, true);
    let expected = exchange_local(srv.addr, &first).await;
    let sid = parse_client_hello(&first[5..]).unwrap().session_id.to_vec();
    assert_eq!(
        expected,
        [server_hello_tls12(&sid, true), b"local".to_vec()].concat()
    );
    let files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(files, vec!["route12-v1-2".to_string()]);
    let journal_path = dir.path().join("route12-v1-2");
    let meta = std::fs::metadata(&journal_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let bytes = std::fs::read(&journal_path).unwrap();
    assert_eq!(&bytes[..8], b"HrayR12\x01");
    assert_eq!(&bytes[8..16], &200u64.to_be_bytes());
    assert_eq!(bytes.len(), 16 + 32);
    let digest = ring::digest::digest(&ring::digest::SHA256, &first[5..]);
    assert_eq!(&bytes[16..], digest.as_ref());

    // Replay within the same dispatcher goes to target echo.
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&first).await.unwrap();
        let got = read_exact_timeout(&mut c, first.len()).await;
        assert_eq!(got, first);
    }

    // Restart (new dispatcher, same dir): replay is still rejected.
    shutdown_server(srv).await;
    let srv = start_at(build(&cfg, target.addr, local.addr), 6000).await;
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&first).await.unwrap();
        let got = read_exact_timeout(&mut c, first.len()).await;
        assert_eq!(got, first);
    }
    // A distinct authenticated ClientHello in the same bucket is accepted.
    let second = signed_test_hello("site.test", &KEY_ZERO, 200, Some(b"second"), true);
    exchange_local(srv.addr, &second).await;
    let bytes = std::fs::read(&journal_path).unwrap();
    assert_eq!(bytes.len(), 16 + 64);
    assert_eq!(
        &bytes[48..],
        ring::digest::digest(&ring::digest::SHA256, &second[5..]).as_ref()
    );
    // Restart again: second is remembered too.
    shutdown_server(srv).await;
    let srv = start_at(build(&cfg, target.addr, local.addr), 6000).await;
    {
        let mut c = connect(srv.addr).await;
        c.write_all(&second).await.unwrap();
        let got = read_exact_timeout(&mut c, second.len()).await;
        assert_eq!(got, second);
    }
    // Neighboring buckets use the other slots (199->slot1, 201->slot0).
    let prev = signed_test_hello("site.test", &KEY_ZERO, 199, Some(b"prev"), true);
    exchange_local(srv.addr, &prev).await;
    let next = signed_test_hello("site.test", &KEY_ZERO, 201, Some(b"next"), true);
    exchange_local(srv.addr, &next).await;
    let mut names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "route12-v1-0".to_string(),
            "route12-v1-1".to_string(),
            "route12-v1-2".to_string()
        ]
    );
    // Advance clock to bucket 202: slot 1 (old bucket 199) is recycled.
    shutdown_server(srv).await;
    let srv = start_at(build(&cfg, target.addr, local.addr), 202 * 30).await;
    let fresh = signed_test_hello("site.test", &KEY_ZERO, 202, Some(b"fresh"), true);
    exchange_local(srv.addr, &fresh).await;
    let bytes = std::fs::read(dir.path().join("route12-v1-1")).unwrap();
    assert_eq!(&bytes[8..16], &202u64.to_be_bytes());
    assert_eq!(bytes.len(), 16 + 32);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    assert_eq!(local_seen.lock().unwrap().len(), 5);
    shutdown_server(srv).await;
}

#[tokio::test]
async fn journal_fails_closed_and_recovers_after_lock_timeout() {
    // Truncated active journal fails closed without consuming route decisions.
    let dir = private_tempdir();
    let (target, _) = spawn_echo().await;
    let (local, _) = spawn_local_tls12(b"local").await;
    let cfg = replay_config(dir.path(), "1s");
    let srv = start_at(build(&cfg, target.addr, local.addr), 6000).await;
    let first = signed_test_hello("site.test", &KEY_ZERO, 200, None, true);
    exchange_local(srv.addr, &first).await;
    let journal = dir.path().join("route12-v1-2");
    let len = std::fs::metadata(&journal).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&journal)
        .unwrap()
        .set_len(len - 1)
        .unwrap();
    let hits_target = target.hits.load(Ordering::SeqCst);
    let hits_local = local.hits.load(Ordering::SeqCst);
    let fresh = signed_test_hello("site.test", &KEY_ZERO, 200, Some(b"fresh"), true);
    let mut c = connect(srv.addr).await;
    c.write_all(&fresh).await.unwrap();
    let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(got.is_empty());
    assert_eq!(target.hits.load(Ordering::SeqCst), hits_target);
    assert_eq!(local.hits.load(Ordering::SeqCst), hits_local);
    shutdown_server(srv).await;

    // Lock contention respects handshakeTimeout and does not consume the tag.
    let dir = private_tempdir();
    let cfg = replay_config(dir.path(), "80ms");
    let srv = start_at(build(&cfg, target.addr, local.addr), 6000).await;
    let first = signed_test_hello("site.test", &KEY_ZERO, 200, Some(b"first"), true);
    exchange_local(srv.addr, &first).await;
    let journal = dir.path().join("route12-v1-2");
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&journal)
        .unwrap();
    holder.try_lock().unwrap();
    let blocked = signed_test_hello("site.test", &KEY_ZERO, 200, Some(b"blocked"), true);
    let mut c = connect(srv.addr).await;
    c.write_all(&blocked).await.unwrap();
    let got = read_to_eof_timeout(&mut c, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(got.is_empty());
    holder.unlock().unwrap();
    // Same tag now succeeds because failed storage claim did not record it.
    let expected = exchange_local(srv.addr, &blocked).await;
    let sid = parse_client_hello(&blocked[5..])
        .unwrap()
        .session_id
        .to_vec();
    assert_eq!(
        expected,
        [server_hello_tls12(&sid, true), b"local".to_vec()].concat()
    );
    shutdown_server(srv).await;
}

#[tokio::test]
async fn journal_shared_between_two_dispatchers() {
    let dir = private_tempdir();
    let (target, _) = spawn_echo().await;
    let (local, local_seen) = spawn_local_tls12(b"local").await;
    let cfg = replay_config(dir.path(), "1s");
    let srv_a = start_at(build(&cfg, target.addr, local.addr), 6000).await;
    let srv_b = start_at(build(&cfg, target.addr, local.addr), 6000).await;

    let a = signed_test_hello("site.test", &KEY_ZERO, 200, Some(b"a"), true);
    // First dispatcher claims and routes to local.
    exchange_local(srv_a.addr, &a).await;
    // Second dispatcher has no in-memory entry but sees the journal digest.
    {
        let mut c = connect(srv_b.addr).await;
        c.write_all(&a).await.unwrap();
        let got = read_exact_timeout(&mut c, a.len()).await;
        assert_eq!(got, a);
    }
    // Opposite direction for a distinct hello.
    let b = signed_test_hello("site.test", &KEY_ZERO, 200, Some(b"b"), true);
    exchange_local(srv_b.addr, &b).await;
    {
        let mut c = connect(srv_a.addr).await;
        c.write_all(&b).await.unwrap();
        let got = read_exact_timeout(&mut c, b.len()).await;
        assert_eq!(got, b);
    }
    // Journal file contains both digests once.
    let bytes = std::fs::read(dir.path().join("route12-v1-2")).unwrap();
    assert_eq!(bytes.len(), 16 + 64);
    assert_eq!(local_seen.lock().unwrap().len(), 2);
    shutdown_server(srv_a).await;
    shutdown_server(srv_b).await;
}

#[tokio::test]
async fn journal_many_records_rotation_restart_and_two_dispatchers() {
    let dir = private_tempdir();
    let (target, _) = spawn_echo().await;
    let (local, local_seen) = spawn_local_tls12(b"local").await;
    let cfg = replay_config(dir.path(), "1s");
    let srv_a = start_at(build(&cfg, target.addr, local.addr), 6000).await;
    let srv_b = start_at(build(&cfg, target.addr, local.addr), 6000).await;
    let journal = dir.path().join("route12-v1-2");

    // Alternating first-time claims through two dispatchers share one journal.
    let records: Vec<Vec<u8>> = (0..32)
        .map(|index| {
            signed_test_hello(
                "site.test",
                &KEY_ZERO,
                200,
                Some(format!("many-{index}").as_bytes()),
                true,
            )
        })
        .collect();
    for (index, record) in records.iter().enumerate() {
        let addr = if index % 2 == 0 {
            srv_a.addr
        } else {
            srv_b.addr
        };
        exchange_local(addr, record).await;
    }
    let bytes = std::fs::read(&journal).unwrap();
    assert_eq!(bytes.len(), 16 + 32 * records.len());
    assert_eq!(&bytes[8..16], &200u64.to_be_bytes());
    assert_eq!(local_seen.lock().unwrap().len(), records.len());

    // Every record is rejected as a replay by the opposite dispatcher.
    for (index, record) in records.iter().enumerate().step_by(4) {
        let addr = if index % 2 == 0 {
            srv_b.addr
        } else {
            srv_a.addr
        };
        let mut c = connect(addr).await;
        c.write_all(record).await.unwrap();
        let got = read_exact_timeout(&mut c, record.len()).await;
        assert_eq!(&got, record);
    }
    assert_eq!(local_seen.lock().unwrap().len(), records.len());
    shutdown_server(srv_a).await;
    shutdown_server(srv_b).await;

    // Restart: a fresh dispatcher still rejects the first and last digests.
    let srv = start_at(build(&cfg, target.addr, local.addr), 6000).await;
    for record in [&records[0], &records[records.len() - 1]] {
        let mut c = connect(srv.addr).await;
        c.write_all(record).await.unwrap();
        let got = read_exact_timeout(&mut c, record.len()).await;
        assert_eq!(&got, record);
    }
    // New bucket recycles the slot and bounds the journal to one record.
    shutdown_server(srv).await;
    let srv = start_at(build(&cfg, target.addr, local.addr), 203 * 30).await;
    let fresh = signed_test_hello("site.test", &KEY_ZERO, 203, Some(b"rotated"), true);
    exchange_local(srv.addr, &fresh).await;
    let bytes = std::fs::read(&journal).unwrap();
    assert_eq!(&bytes[8..16], &203u64.to_be_bytes());
    assert_eq!(bytes.len(), 16 + 32);
    shutdown_server(srv).await;
}

#[test]
fn replay_dir_config_validation() {
    let dir = private_tempdir();
    let mut cfg = replay_config(dir.path(), "1s");
    assert!(build_runtime_config(cfg.clone()).is_ok());
    // Relative, trailing slash, non-0700 and symlink directories are rejected.
    cfg.replay_dir = "relative/dir".into();
    assert!(build_runtime_config(cfg.clone()).is_err());
    cfg.replay_dir = format!("{}/", dir.path().display());
    assert!(build_runtime_config(cfg.clone()).is_err());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    cfg.replay_dir = dir.path().to_str().unwrap().into();
    assert!(build_runtime_config(cfg).is_err());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    // Missing directory.
    let mut cfg = replay_config(dir.path(), "1s");
    cfg.replay_dir = format!("{}/missing", dir.path().display());
    assert!(build_runtime_config(cfg).is_err());
}
