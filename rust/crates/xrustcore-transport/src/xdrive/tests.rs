use std::{io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use xrustcore_proto::{
    TypedMessage,
    xray::transport::internet::{TransportConfig, xdrive::Config},
};
use xrustcore_session::CancellationToken;

use crate::{
    BoxStream, DialContext, ListenContext, MemoryStreamConfig, SecurityType, StreamConfig,
    TransportError, TransportRegistry, TransportSettings,
};

pub(super) mod cloud;
mod h3;
mod s3;
mod template;

pub(super) const LIMIT: Duration = Duration::from_secs(15);

pub(super) fn memory(c: Config) -> MemoryStreamConfig {
    let settings = TypedMessage::pack(&c);
    assert_eq!(settings.r#type, "xray.transport.internet.xdrive.Config");
    MemoryStreamConfig::try_from(StreamConfig {
        protocol_name: "xdrive".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "xdrive".into(),
            settings: Some(settings),
        }],
        ..Default::default()
    })
    .unwrap()
}

pub(super) fn bind(config: &Arc<MemoryStreamConfig>) -> ListenContext {
    ListenContext::new(
        "127.0.0.1:0".parse().unwrap(),
        config.clone(),
        CancellationToken::new(),
    )
}

pub(super) fn dial(config: &Arc<MemoryStreamConfig>) -> DialContext {
    DialContext::new(
        "unused.invalid:443".parse().unwrap(),
        config.clone(),
        CancellationToken::new(),
    )
}

pub(super) async fn echo(client: BoxStream, server: BoxStream, size: usize) {
    let data: Vec<u8> = (0..251).cycle().take(size).collect();
    let (mut cr, mut cw) = client.split();
    let (mut sr, mut sw) = server.split();
    let mut result = Vec::new();
    tokio::join!(
        async {
            cw.write_all(&data).await.unwrap();
            cw.flush().await.unwrap();
            cw.shutdown().await.unwrap();
            cw.shutdown().await.unwrap();
            assert!(cw.write_u8(0).await.is_err());
        },
        async {
            assert_eq!(
                tokio::io::copy(&mut sr, &mut sw).await.unwrap(),
                size as u64
            );
            sw.write_all(b"tail").await.unwrap();
            sw.shutdown().await.unwrap();
        },
        async {
            cr.read_to_end(&mut result).await.unwrap();
        },
    );
    assert_eq!(result.len(), size + 4);
    assert_eq!(&result[..size], data);
    assert_eq!(&result[size..], b"tail");
}

#[test]
fn malformed_payloads_paths_and_missing_cloud_settings() {
    for service in ["s3", "google-drive", "Google Drive"] {
        let c = memory(Config {
            service: service.into(),
            ..Default::default()
        });
        assert!(matches!(
            c.validate_xdrive_settings(),
            Err(TransportError::InvalidConfig(_))
        ));
    }
    for folder in ["", "/", ".", "..", "tmp/../other", "x\0y"] {
        let c = memory(Config {
            service: "local".into(),
            remote_folder: folder.into(),
            ..Default::default()
        });
        assert!(matches!(
            c.validate_xdrive_settings(),
            Err(TransportError::InvalidConfig(_))
        ));
    }
    let mut c = memory(Config::default());
    assert!(c.validate_xdrive_settings().is_err());
    c.transport_settings = None;
    assert!(c.validate_xdrive_settings().is_err());
    c.transport_settings = Some(TransportSettings::Typed(TypedMessage::pack(
        &StreamConfig::default(),
    )));
    assert!(matches!(
        c.validate_xdrive_settings(),
        Err(TransportError::TypedMessage(_))
    ));
    let mut malformed = TypedMessage::pack(&Config::default());
    malformed.value = vec![0x0a, 255];
    c.transport_settings = Some(TransportSettings::Typed(malformed));
    assert!(matches!(
        c.validate_xdrive_settings(),
        Err(TransportError::TypedMessage(_))
    ));
    let mut local = memory(Config {
        service: "local".into(),
        remote_folder: "test".into(),
        ..Default::default()
    });
    local.security_type = SecurityType::Tls;
    assert!(local.validate_xdrive_settings().is_err());
}

#[cfg(any(unix, windows))]
mod local {
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::{TempDir, tempdir};
    use tokio::{task::JoinSet, time::sleep};

    use super::*;
    #[cfg(unix)]
    use crate::xdrive::{Storage, local::Local};
    use crate::{StreamAddr, xdrive::MAX_SEGMENT};

    fn config(root: &Path) -> Config {
        Config {
            service: "local".into(),
            remote_folder: root.to_str().unwrap().into(),
            segment_bytes: 4096,
            poll_interval_ms: 3,
            max_poll_interval_ms: 12,
            flush_interval_ms: 2,
            eager_window_ms: 30,
            concurrency: 4,
            ..Default::default()
        }
    }

    fn setup() -> (TempDir, Arc<MemoryStreamConfig>) {
        let root = tempdir().unwrap();
        let c = Arc::new(memory(config(root.path())));
        c.validate_xdrive_settings().unwrap();
        (root, c)
    }

    fn objects(path: &Path) -> Vec<PathBuf> {
        let mut files: Vec<_> = fs::read_dir(path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        files
    }

    fn assert_addr(addr: &StreamAddr) {
        assert!(matches!(addr, StreamAddr::Ip(a) if a.to_string() == "127.0.0.1:0"));
    }

    #[tokio::test]
    async fn local_registry_large_echo_half_close_and_reuse() {
        timeout(LIMIT, async {
            let (root, c) = setup();
            let registry = TransportRegistry::new();
            assert!(registry.get("xdrive").is_some());
            let mut l = registry.listen(bind(&c)).await.unwrap();
            assert_addr(l.local_addr());
            for n in [0, 3, 1_100_103] {
                let client = registry.dial(dial(&c)).await.unwrap();
                let server = l.accept().await.unwrap();
                for stream in [&client, &server] {
                    assert_addr(&stream.peer_addr().unwrap().unwrap());
                    assert_addr(&stream.local_addr().unwrap().unwrap());
                    assert!(stream.tls_info().is_none());
                }
                echo(client, server, n).await;
            }
            assert_eq!(objects(&root.path().join("streams")).len(), 3);
            l.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn independent_clients_and_timer_flush() {
        timeout(LIMIT, async {
            let (_root, c) = setup();
            let mut l = TransportRegistry::new().listen(bind(&c)).await.unwrap();
            let mut tasks = JoinSet::new();
            for i in 1..=8 {
                let ctx = dial(&c);
                tasks.spawn(async move {
                    let mut stream = TransportRegistry::new().dial(ctx).await.unwrap();
                    stream.write_u8(i).await.unwrap(); // No explicit flush.
                    assert_eq!(stream.read_u8().await.unwrap(), i + 10);
                    stream.shutdown().await.unwrap();
                });
            }
            for _ in 0..8 {
                let mut stream = l.accept().await.unwrap();
                tasks.spawn(async move {
                    let n = stream.read_u8().await.unwrap();
                    stream.write_u8(n + 10).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
            while let Some(t) = tasks.join_next().await {
                t.unwrap();
            }
            l.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn local_parallel_transfer_reclaims_every_wal() {
        timeout(LIMIT, async {
            let root = tempdir().unwrap();
            let mut cfg = config(root.path());
            cfg.segment_bytes = 64 << 10;
            cfg.session_ttl_seconds = 1;
            let c = Arc::new(memory(cfg));
            let registry = TransportRegistry::new();
            let mut listener = registry.listen(bind(&c)).await.unwrap();
            let clients =
                futures_util::future::join_all((0..16).map(|_| registry.dial(dial(&c)))).await;
            let mut transfers = JoinSet::new();
            for client in clients {
                let server = listener.accept().await.unwrap();
                transfers.spawn(echo(client.unwrap(), server, (512 << 10) + 71));
            }
            transfers.join_all().await;
            while !objects(&root.path().join("streams")).is_empty()
                || !objects(&root.path().join("sessions")).is_empty()
            {
                sleep(Duration::from_millis(25)).await;
            }
            listener.close().await;
            root.close().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn local_go_layout_atomic_permissions_and_drop() {
        timeout(LIMIT, async {
            let (root, c) = setup();
            let mut stream = TransportRegistry::new().dial(dial(&c)).await.unwrap();
            let entries = objects(&root.path().join("sessions"));
            assert_eq!(entries.len(), 1);
            assert_eq!(fs::metadata(&entries[0]).unwrap().len(), 0);
            let (stamp, id) = entries[0]
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .split_once('-')
                .unwrap();
            assert!(stamp.parse::<i64>().unwrap() > 0);
            assert_eq!(id.len(), 32);
            assert!(
                id.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            );
            let path = root.path().join("streams").join(id).join("c2s");
            stream.write_all(b"one").await.unwrap();
            stream.flush().await.unwrap();
            let seg = path.join("000000000.seg");
            assert_eq!(fs::read(&seg).unwrap(), b"one");
            #[cfg(unix)]
            {
                assert_eq!(
                    fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o700
                );
                assert_eq!(
                    fs::metadata(&seg).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            stream.write_all(b"two").await.unwrap();
            drop(stream);
            let end = path.join("000000002.end");
            while !end.exists() {
                sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(fs::read(path.join("000000001.seg")).unwrap(), b"two");
            assert_eq!(objects(&path).len(), 3);
        })
        .await
        .unwrap();
    }

    fn announce(root: &Path, id: &str) -> PathBuf {
        let sessions = root.join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        fs::write(sessions.join(format!("100-{id}")), []).unwrap();
        let path = root.join("streams").join(id).join("c2s");
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[tokio::test]
    async fn unordered_wal_duplicates_and_malformed_entries() {
        timeout(LIMIT, async {
            let (root, c) = setup();
            let dir = announce(root.path(), "abc");
            let sessions = root.path().join("sessions");
            for entry in [
                "101-abc",
                "102-CON",
                "103-.bad",
                "104-..",
                "105-any~key",
                "oops",
            ] {
                fs::write(sessions.join(entry), []).unwrap();
            }
            fs::write(dir.join("000000001.seg"), b"second").unwrap();
            fs::write(dir.join("000000002.end"), []).unwrap();
            fs::write(dir.join("000000000.seg"), []).unwrap();
            fs::write(dir.join(".xdrive-tmp-123"), b"temp").unwrap();
            fs::write(dir.join("9223372036854775808.err"), []).unwrap();
            let mut l = TransportRegistry::new().listen(bind(&c)).await.unwrap();
            let mut stream = l.accept().await.unwrap();
            assert!(
                timeout(Duration::from_millis(50), stream.read_u8())
                    .await
                    .is_err()
            );
            assert!(
                timeout(Duration::from_millis(50), l.accept())
                    .await
                    .is_err()
            );
            fs::write(dir.join("000000000.seg"), b"first").unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"firstsecond");
            stream.shutdown().await.unwrap();
            l.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn holes_peer_failures_and_oversized_objects() {
        timeout(LIMIT, async {
            for (file, kind) in [
                ("000000001.end", io::ErrorKind::TimedOut),
                ("000000000.err", io::ErrorKind::ConnectionReset),
                ("000000000.seg", io::ErrorKind::InvalidData),
            ] {
                let root = tempdir().unwrap();
                let path = announce(root.path(), "abc");
                let f = fs::File::create(path.join(file)).unwrap();
                if file.ends_with("seg") {
                    f.set_len(MAX_SEGMENT as u64 + 1).unwrap();
                } else if file.ends_with("err") {
                    fs::write(path.join("000000000.seg"), b"must not deliver").unwrap();
                }
                let mut cfg = config(root.path());
                cfg.hole_timeout_ms = 25;
                let c = Arc::new(memory(cfg));
                let mut l = TransportRegistry::new().listen(bind(&c)).await.unwrap();
                let mut s = l.accept().await.unwrap();
                assert_eq!(s.read_u8().await.unwrap_err().kind(), kind);
                l.close().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn listener_gc_preserves_live_sessions_and_deletes_idle_wals() {
        timeout(LIMIT, async {
            let root = tempdir().unwrap();
            let mut cfg = config(root.path());
            cfg.session_ttl_seconds = 1;
            let c = Arc::new(memory(cfg));
            let registry = TransportRegistry::new();
            let mut l = registry.listen(bind(&c)).await.unwrap();
            let mut live = registry.dial(dial(&c)).await.unwrap();
            let mut peer = l.accept().await.unwrap();
            live.write_u8(1).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 1);
            let streams = root.path().join("streams");
            let live_path = objects(&streams).pop().unwrap();
            let mut closing = registry.dial(dial(&c)).await.unwrap();
            let mut s = l.accept().await.unwrap();
            closing.shutdown().await.unwrap();
            assert_eq!(s.read(&mut [0]).await.unwrap(), 0);
            s.shutdown().await.unwrap();
            assert_eq!(closing.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(objects(&streams).len(), 2);
            while objects(&streams).len() > 1 {
                sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(objects(&streams), [live_path]);
            assert!(objects(&root.path().join("sessions")).is_empty());
            peer.write_u8(2).await.unwrap();
            assert_eq!(live.read_u8().await.unwrap(), 2);
            l.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_deadlines_and_listener_close_interrupt_sessions() {
        timeout(LIMIT, async {
            let (root, c) = setup();
            let registry = TransportRegistry::new();
            let mut ctx = dial(&c);
            ctx.timeout = Duration::ZERO;
            assert!(matches!(
                registry.dial(ctx.clone()).await,
                Err(TransportError::TimedOut(_))
            ));
            ctx.cancel.cancel();
            assert!(matches!(
                registry.dial(ctx).await,
                Err(TransportError::Cancelled)
            ));
            assert!(objects(root.path()).is_empty());
            let mut l = registry.listen(bind(&c)).await.unwrap();
            let ctx = dial(&c);
            let mut client = registry.dial(ctx.clone()).await.unwrap();
            let mut server = l.accept().await.unwrap();
            let cancel = async {
                tokio::task::yield_now().await;
                ctx.cancel.cancel();
            };
            let (result, ()) = tokio::join!(client.read_u8(), cancel);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
            l.close().await;
            assert!(server.read_u8().await.is_err());
            assert!(server.write_u8(1).await.is_err());
            let bind = bind(&c);
            let mut l = registry.listen(bind.clone()).await.unwrap();
            bind.cancel.cancel();
            assert!(matches!(l.accept().await, Err(TransportError::Cancelled)));
            assert!(matches!(
                registry.listen(bind).await,
                Err(TransportError::Cancelled)
            ));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn storage_errors_and_symlinks_stay_inside_root() {
        timeout(LIMIT, async {
            let (root, c) = setup();
            let outside = tempdir().unwrap();
            let file = outside.path().join("file");
            fs::write(&file, b"private").unwrap();
            let registry = TransportRegistry::new();
            assert!(matches!(
                registry.dial(dial(&Arc::new(memory(config(&file))))).await,
                Err(TransportError::Io(_))
            ));
            let sessions = root.path().join("sessions");
            symlink(outside.path(), &sessions).unwrap();
            assert!(matches!(
                registry.dial(dial(&c)).await,
                Err(TransportError::Io(_))
            ));
            let mut l = registry.listen(bind(&c)).await.unwrap();
            assert!(matches!(l.accept().await, Err(TransportError::Io(_))));
            l.close().await;
            fs::remove_file(sessions).unwrap();
            let mut client = registry.dial(dial(&c)).await.unwrap();
            symlink(outside.path(), root.path().join("streams")).unwrap();
            assert!(client.write_all(b"blocked").await.is_err() || client.flush().await.is_err());
            let store = Local::open(root.path().to_str().unwrap().into())
                .await
                .unwrap();
            for key in [
                "../file",
                "/file",
                "dir/../x",
                "dir/.xdrive-tmp-x",
                "streams/file",
                "CON/a",
                "a\\b/x",
            ] {
                assert!(store.put(key, b"bad".as_slice().into()).await.is_err());
                assert!(store.get(key, 128).await.is_err());
                assert!(store.delete(key).await.is_err());
            }
            symlink(&file, root.path().join("sessions").join("secret")).unwrap();
            assert!(store.get("sessions/secret", 128).await.is_err());
            assert_eq!(objects(outside.path()), std::slice::from_ref(&file));
            assert_eq!(fs::read(file).unwrap(), b"private");
        })
        .await
        .unwrap();
    }
}
