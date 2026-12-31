//! Dispatcher core: SID-MAC verification, replay tracking and connection
//! routing/splicing compatible with Go `tools/route12d/dispatch.go`.

use std::{
    collections::{BTreeMap, HashSet},
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, Once},
    task::{Context, Poll},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use ring::{digest, hmac};
use subtle::ConstantTimeEq;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::{Semaphore, watch},
};

use crate::{
    config::{Route, RuntimeConfig},
    gate::forward_hello,
    hello::{ClientHello, HelloError, parse_client_hello, read_client_hello},
    replay::{MAX_REPLAYS_PER_BUCKET, ReplayError, claim_replay},
};

pub const ROUTE12_LABEL: &[u8] = b"Hray/route12/v1\0";
pub const ROUTE12_BUCKET_WINDOW: i64 = 30;

#[derive(Debug, thiserror::Error)]
pub enum MacError {
    #[error("route12d: ClientHello has no 32-byte SessionID")]
    NoSessionId,
    #[error("route12d: invalid ClientHello layout: {0}")]
    Layout(&'static str),
}

fn system_now_seconds() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// Compute the Route12 SID-MAC for one 30-second bucket:
/// `HMAC-SHA256(key, "Hray/route12/v1\0" || uint64be(bucket) || CH with zeroed SID)`.
pub fn route12_mac(
    key: &[u8; 32],
    bucket: i64,
    raw: &[u8],
    sid_offset: usize,
    sid_len: usize,
) -> Result<[u8; 32], MacError> {
    if sid_len != 32 || sid_offset.checked_add(32).is_none_or(|end| end > raw.len()) {
        return Err(MacError::NoSessionId);
    }
    let hkey = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&hkey);
    ctx.update(ROUTE12_LABEL);
    ctx.update(&(bucket as u64).to_be_bytes());
    ctx.update(&raw[..sid_offset]);
    ctx.update(&[0u8; 32]);
    ctx.update(&raw[sid_offset + 32..]);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

/// Sign a complete ClientHello handshake message (with a 32-byte SessionID at
/// the standard offset 39) using `unix_seconds / 30`.
pub fn sign_client_hello(
    key: &[u8; 32],
    raw: &mut [u8],
    unix_seconds: i64,
) -> Result<(), MacError> {
    if raw.len() < 71
        || raw[0] != 1
        || raw[38] != 32
        || 4 + ((raw[1] as usize) << 16) + ((raw[2] as usize) << 8) + raw[3] as usize != raw.len()
    {
        return Err(MacError::Layout(
            "expected one ClientHello with a 32-byte SessionID",
        ));
    }
    let tag = route12_mac(key, unix_seconds / ROUTE12_BUCKET_WINDOW, raw, 39, 32)?;
    raw[39..71].copy_from_slice(&tag);
    Ok(())
}

/// Return the matched bucket if the SID-MAC verifies for current or adjacent
/// 30-second buckets, in order `[now-1, now, now+1]`.
pub fn route12_verified_bucket(key: &[u8; 32], raw: &[u8], unix_seconds: i64) -> Option<i64> {
    if raw.len() < 71 || raw[38] != 32 {
        return None;
    }
    let now = unix_seconds / ROUTE12_BUCKET_WINDOW;
    for bucket in [now - 1, now, now + 1] {
        let tag = route12_mac(key, bucket, raw, 39, 32).ok()?;
        if bool::from(tag.ct_eq(&raw[39..71])) {
            return Some(bucket);
        }
    }
    None
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

type SeenMap = BTreeMap<i64, HashSet<[u8; 32]>>;

/// Shared route12d dispatcher state. Holds the maxPending semaphore like the
/// Go `Dispatcher.slots` channel.
pub struct Dispatcher {
    cfg: Arc<RuntimeConfig>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    seen: Arc<Mutex<SeenMap>>,
    slots: Arc<Semaphore>,
    replay_error_logged: Once,
}

impl Dispatcher {
    pub fn new(cfg: Arc<RuntimeConfig>) -> Self {
        Self::with_clock(cfg, system_now_seconds)
    }

    /// Construct with an injectable Unix-seconds clock (tests, embedded use).
    pub fn with_clock<F>(cfg: Arc<RuntimeConfig>, clock: F) -> Self
    where
        F: Fn() -> i64 + Send + Sync + 'static,
    {
        let slots = Arc::new(Semaphore::new(cfg.max_pending()));
        Self {
            cfg,
            clock: Arc::new(clock),
            seen: Arc::new(Mutex::new(BTreeMap::new())),
            slots,
            replay_error_logged: Once::new(),
        }
    }

    pub fn config(&self) -> &RuntimeConfig {
        &self.cfg
    }

    /// Admit an authenticated SID-MAC once per acceptance window. Returns
    /// `Ok(false)` for missing/invalid tags, replays and expired buckets;
    /// `Err` only for journal/storage failures (fail closed).
    pub async fn admit(&self, route: &Route, hello: &ClientHello<'_>) -> Result<bool, ReplayError> {
        if hello.session_id.len() != 32 {
            return Ok(false);
        }
        let current = (self.clock)() / ROUTE12_BUCKET_WINDOW;
        let mut matched = None;
        for bucket in current - 1..=current + 1 {
            let tag = route12_mac(
                route.key(),
                bucket,
                hello.raw,
                hello.session_id_offset,
                hello.session_id.len(),
            )
            .map_err(|_| ReplayError::Internal)?;
            if bool::from(tag.ct_eq(hello.session_id)) {
                matched = Some(bucket);
                break;
            }
        }
        let Some(matched) = matched else {
            return Ok(false);
        };
        let sum = sha256(hello.raw);
        let Some(dir) = self.cfg.replay_dir() else {
            let mut seen = lock_unpoisoned(&self.seen);
            return Ok(admit_in_memory(&*self.clock, &mut seen, matched, sum));
        };
        // Count time queued behind this process's other claims as well.
        let deadline = Instant::now().checked_add(self.cfg.handshake_timeout());
        let dir = dir.to_path_buf();
        let seen = self.seen.clone();
        let clock = self.clock.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<bool, ReplayError> {
            let mut seen = lock_unpoisoned(&seen);
            let current = (clock)() / ROUTE12_BUCKET_WINDOW;
            if matched < current - 1 || matched > current + 1 {
                return Ok(false);
            }
            seen.retain(|&bucket, _| bucket >= current - 1);
            let replays = seen.entry(matched).or_default();
            if replays.len() >= MAX_REPLAYS_PER_BUCKET || replays.contains(&sum) {
                return Ok(false);
            }
            let ok = claim_replay(&dir, matched, replays, sum, deadline)?;
            if !ok {
                return Ok(false);
            }
            // The shared journal lock may have been held across a boundary.
            let current = (clock)() / ROUTE12_BUCKET_WINDOW;
            replays.insert(sum);
            Ok(matched >= current - 1 && matched <= current + 1)
        })
        .await;
        match result {
            Ok(Ok(admitted)) => Ok(admitted),
            Ok(Err(e)) => {
                self.replay_error_logged
                    .call_once(|| eprintln!("route12d: replay journal unavailable: {e}"));
                Err(e)
            }
            Err(_) => {
                let e = ReplayError::Internal;
                self.replay_error_logged
                    .call_once(|| eprintln!("route12d: replay journal unavailable: {e}"));
                Err(e)
            }
        }
    }

    /// Handle one accepted TCP client connection. Acquires a non-blocking
    /// `maxPending` slot first; if all slots are busy the client is closed.
    pub async fn handle_conn(&self, mut client: TcpStream, mut cancel: watch::Receiver<bool>) {
        let _permit = match self.slots.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return,
        };
        let _ = client.set_nodelay(true);
        let read_fut = tokio::time::timeout(
            self.cfg.handshake_timeout(),
            read_client_hello(
                &mut client,
                self.cfg.max_records(),
                self.cfg.max_client_hello_bytes(),
                self.cfg.max_message_bytes(),
            ),
        );
        let (prefix, raw) = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel) => return,
            r = read_fut => match r {
                Ok(Ok(v)) => v,
                _ => return,
            },
        };
        let parsed = parse_client_hello(&raw);
        let mut gate: Option<(&ClientHello<'_>, bool, bool)> = None;
        let backend: String = match &parsed {
            Ok(hello) => {
                let route = hello.sni.and_then(|s| self.cfg.route(s));
                if let Some(rt) = route {
                    let mut target = rt.target().to_string();
                    let admitted = match self.admit(rt, hello).await {
                        Ok(v) => v,
                        Err(_) => return,
                    };
                    if admitted {
                        let has_ticket = hello.ticket.is_some_and(|t| !t.is_empty());
                        if rt.resume_only() && !has_ticket {
                            return;
                        }
                        if rt.tls13_full() && !hello.full_tls13_offer() {
                            return;
                        }
                        target = rt.local().to_string();
                        gate = Some((hello, rt.resume_only(), rt.tls13_full()));
                    }
                    target
                } else {
                    let Some(fallback) = self.cfg.fallback_target() else {
                        return;
                    };
                    fallback.to_string()
                }
            }
            Err(HelloError::Invalid | HelloError::TooManyRecords | HelloError::Io(_)) => {
                if !self.cfg.fallback_malformed() {
                    return;
                }
                let Some(fallback) = self.cfg.fallback_target() else {
                    return;
                };
                fallback.to_string()
            }
        };
        let upstream = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel) => return,
            r = tokio::time::timeout(self.cfg.dial_timeout(), connect_backend(&backend)) => match r {
                Ok(Ok(u)) => u,
                _ => return,
            },
        };
        let gate_deadline =
            gate.map(|_| tokio::time::Instant::now() + self.cfg.server_hello_timeout());
        let mut upstream = upstream;
        if !prefix.is_empty() {
            let write = tokio::time::timeout(self.cfg.dial_timeout(), upstream.write_all(&prefix));
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel) => return,
                r = write => match r {
                    Ok(Ok(())) => {}
                    _ => return,
                },
            }
        }
        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut ur, mut uw) = tokio::io::split(upstream);
        let (abort_tx, mut abort_rx) = watch::channel(false);
        let mut c2u_cancel = cancel.clone();
        let mut c2u = tokio::spawn(async move {
            let res = tokio::select! {
                biased;
                _ = wait_cancelled(&mut c2u_cancel) => return,
                r = tokio::io::copy(&mut cr, &mut uw) => r,
            };
            match res {
                Ok(_) => {
                    let _ = uw.shutdown().await;
                }
                Err(_) => {
                    let _ = abort_tx.send(true);
                }
            }
        });
        if let Some((hello, resume_only, tls13_full)) = gate {
            let forward = forward_hello(hello, resume_only, tls13_full, &mut ur, &mut cw);
            let done = tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel) => false,
                _ = wait_abort(&mut abort_rx) => false,
                r = async {
                    match gate_deadline {
                        Some(deadline) => {
                            matches!(tokio::time::timeout_at(deadline, forward).await, Ok(Ok(())))
                        }
                        None => forward.await.is_ok(),
                    }
                } => r,
            };
            if !done {
                c2u.abort();
                let _ = c2u.await;
                return;
            }
        }
        let eof = {
            let copy = tokio::io::copy(&mut ur, &mut cw);
            tokio::pin!(copy);
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel) => false,
                _ = wait_abort(&mut abort_rx) => false,
                r = &mut copy => r.is_ok(),
            }
        };
        if eof {
            let _ = cw.shutdown().await;
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel) => {
                    c2u.abort();
                    let _ = c2u.await;
                }
                _ = &mut c2u => {}
            }
        } else {
            c2u.abort();
            let _ = c2u.await;
        }
    }
}

fn admit_in_memory(
    clock: &(dyn Fn() -> i64 + Send + Sync),
    seen: &mut SeenMap,
    matched: i64,
    sum: [u8; 32],
) -> bool {
    let current = clock() / ROUTE12_BUCKET_WINDOW;
    if matched < current - 1 || matched > current + 1 {
        return false;
    }
    seen.retain(|&bucket, _| bucket >= current - 1);
    let replays = seen.entry(matched).or_default();
    if replays.len() >= MAX_REPLAYS_PER_BUCKET
        || replays.contains(&sum)
        || replays.try_reserve(1).is_err()
    {
        return false;
    }
    replays.insert(sum);
    matched >= current - 1 && matched <= current + 1
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        if *rx.borrow() {
            return;
        }
    }
}

/// Peer copy failed and closed both sockets in Go; complete only when the
/// sender explicitly signals an error. A normally dropped sender (clean EOF)
/// leaves this future pending forever.
async fn wait_abort(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *rx.borrow() {
            return;
        }
    }
}

enum Upstream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl AsyncRead for Upstream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn connect_backend(addr: &str) -> io::Result<Upstream> {
    #[cfg(unix)]
    if let Some(path) = addr.strip_prefix("unix:") {
        return Ok(Upstream::Unix(UnixStream::connect(path).await?));
    }
    #[cfg(not(unix))]
    if addr.starts_with("unix:") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unix sockets are not supported on this platform",
        ));
    }
    let stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    Ok(Upstream::Tcp(stream))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;
    use crate::config::{Config, RouteConfig, build_runtime_config};
    use crate::hello::test_support::test_hello;

    const KEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn test_cfg(replay_dir: Option<&str>) -> Arc<RuntimeConfig> {
        let cfg = Config {
            listen: "127.0.0.1:443".into(),
            replay_dir: replay_dir.unwrap_or("").into(),
            routes: vec![RouteConfig {
                sni: "site.test".into(),
                target: "127.0.0.1:1".into(),
                local: "127.0.0.1:2".into(),
                key: KEY_B64.into(),
                direct: String::new(),
            }],
            ..Config::default()
        };
        Arc::new(build_runtime_config(cfg).unwrap())
    }

    fn key_for(cfg: &RuntimeConfig) -> [u8; 32] {
        *cfg.route("site.test").unwrap().key()
    }

    fn signed_record(
        cfg: &RuntimeConfig,
        sni: &str,
        bucket: i64,
        ticket: Option<&[u8]>,
        include_tls13: bool,
    ) -> Vec<u8> {
        let mut rec = test_hello(sni, &[0u8; 32], include_tls13, ticket);
        let tag = {
            let hello = parse_client_hello(&rec[5..]).unwrap();
            route12_mac(
                &key_for(cfg),
                bucket,
                hello.raw,
                hello.session_id_offset,
                hello.session_id.len(),
            )
            .unwrap()
        };
        let off = 5 + 39;
        rec[off..off + 32].copy_from_slice(&tag);
        rec
    }

    #[tokio::test]
    async fn route12_mac_admission_replay_and_staleness() {
        let cfg = test_cfg(None);
        let rt = cfg.route("site.test").unwrap();
        let now = 6000i64 / 30 * 30; // bucket 200
        let clock_now = Arc::new(AtomicI64::new(now));
        let clock_ref = clock_now.clone();
        let d = Dispatcher::with_clock(cfg.clone(), move || clock_ref.load(Ordering::SeqCst));
        let rec = signed_record(&cfg, "max.ru", 200, None, true);
        // SNI max.ru has no route, but route12_mac only depends on key.
        let hello = parse_client_hello(&rec[5..]).unwrap();
        let key = key_for(&cfg);
        let _ = key;
        assert!(d.admit(rt, &hello).await.unwrap());
        assert!(!d.admit(rt, &hello).await.unwrap());
        // Stale bucket (100) is rejected.
        let stale = signed_record(&cfg, "max.ru", 100, None, true);
        let stale_hello = parse_client_hello(&stale[5..]).unwrap();
        assert!(!d.admit(rt, &stale_hello).await.unwrap());
        // Signed with the wrong SNI route key fails when key differs? Same key
        // here, so instead test a random SID.
        let plain = test_hello("max.ru", &[2u8; 32], true, None);
        let plain_hello = parse_client_hello(&plain[5..]).unwrap();
        assert!(!d.admit(rt, &plain_hello).await.unwrap());
    }

    #[tokio::test]
    async fn replay_bucket_boundaries() {
        let cfg = test_cfg(None);
        let rt = cfg.route("site.test").unwrap();
        let clock = Arc::new(AtomicI64::new(200 * 30));
        let clock_ref = clock.clone();
        let d = Arc::new(Dispatcher::with_clock(cfg.clone(), move || {
            clock_ref.load(Ordering::SeqCst)
        }));
        let signed = |bucket: i64| signed_record(&cfg, "site.test", bucket, None, true);
        let future_rec = signed(201);
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let d = d.clone();
            let cfg = cfg.clone();
            let rec = future_rec.clone();
            tasks.push(tokio::spawn(async move {
                let rt = cfg.route("site.test").unwrap();
                let hello = parse_client_hello(&rec[5..]).unwrap();
                d.admit(rt, &hello).await.unwrap()
            }));
        }
        let mut accepted = 0;
        for t in tasks {
            if t.await.unwrap() {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 1);
        for bucket in [199, 200] {
            let rec = signed(bucket);
            let hello = parse_client_hello(&rec[5..]).unwrap();
            assert!(d.admit(rt, &hello).await.unwrap());
        }
        clock.store(202 * 30 + 29, Ordering::SeqCst);
        let rec = signed(202);
        assert!(
            d.admit(rt, &parse_client_hello(&rec[5..]).unwrap())
                .await
                .unwrap()
        );
        assert!(
            !d.admit(rt, &parse_client_hello(&future_rec[5..]).unwrap())
                .await
                .unwrap()
        );
        let rec200 = signed(200);
        assert!(
            !d.admit(rt, &parse_client_hello(&rec200[5..]).unwrap())
                .await
                .unwrap()
        );
        assert_eq!(d.seen.lock().unwrap().len(), 2);
        clock.store(203 * 30, Ordering::SeqCst);
        let rec203 = signed(203);
        assert!(
            d.admit(rt, &parse_client_hello(&rec203[5..]).unwrap())
                .await
                .unwrap()
        );
        assert!(
            !d.admit(rt, &parse_client_hello(&future_rec[5..]).unwrap())
                .await
                .unwrap()
        );
        assert!(d.seen.lock().unwrap().get(&201).is_none());
    }

    #[test]
    fn in_memory_bucket_cap_is_bounded_and_rotates() {
        let now = Arc::new(AtomicI64::new(200 * 30));
        let clock = {
            let now = now.clone();
            move || now.load(Ordering::SeqCst)
        };
        let mut seen = SeenMap::new();
        for index in 0..MAX_REPLAYS_PER_BUCKET {
            let mut sum = [0u8; 32];
            sum[..8].copy_from_slice(&(index as u64).to_be_bytes());
            assert!(admit_in_memory(&clock, &mut seen, 200, sum));
        }
        assert_eq!(
            seen.get(&200).map(HashSet::len),
            Some(MAX_REPLAYS_PER_BUCKET)
        );
        let extra = [0xff; 32];
        assert!(!admit_in_memory(&clock, &mut seen, 200, extra));
        assert!(!seen.get(&200).unwrap().contains(&extra));
        assert!(!admit_in_memory(&clock, &mut seen, 200, [0u8; 32]));
        assert_eq!(seen.get(&200).unwrap().len(), MAX_REPLAYS_PER_BUCKET);
        // The bucket stays active through `matched + 1` and is retired after.
        now.store(201 * 30, Ordering::SeqCst);
        assert!(!admit_in_memory(&clock, &mut seen, 200, extra));
        now.store(202 * 30, Ordering::SeqCst);
        assert!(!admit_in_memory(&clock, &mut seen, 200, extra));
        now.store(203 * 30, Ordering::SeqCst);
        let fresh = [0x77; 32];
        assert!(admit_in_memory(&clock, &mut seen, 203, fresh));
        assert!(!seen.contains_key(&200));
        assert!(!admit_in_memory(&clock, &mut seen, 203, fresh));
    }

    #[test]
    fn go_route12_mac_vectors() {
        fn hex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        const HELLO_RAW: &str = "0100007d030311111111111111111111111111111111111111111111111111111111111111112002020202020202020202020202020202020202020202020202020202020202020002c02f010000320000000e000c000009736974652e7465737400100005000302683200170000002300067469636b6574002b00050403040303";
        let mut rec = test_hello("site.test", &[2u8; 32], true, Some(b"ticket"));
        assert_eq!(&rec[5..], hex(HELLO_RAW).as_slice());
        let key = [5u8; 32];
        for (bucket, expected) in [
            (
                200i64,
                "93042942b42ec0b491457e12d5fb002e1f6b5046a4307f974e9bb8d5385e5b28",
            ),
            (
                201,
                "a3379ef1060bfe62a8a041f7f68f234d90c5567f5564c2dfc5097af77fb7a4f6",
            ),
            (
                1,
                "c7af43783f2e3bc1f55e02601cf7fe0ee1e9faa15deaaf8d5fff8b06c62b046d",
            ),
        ] {
            let tag = {
                let hello = parse_client_hello(&rec[5..]).unwrap();
                route12_mac(
                    &key,
                    bucket,
                    hello.raw,
                    hello.session_id_offset,
                    hello.session_id.len(),
                )
                .unwrap()
            };
            assert_eq!(tag.as_slice(), hex(expected).as_slice(), "bucket {bucket}");
        }
        sign_client_hello(&key, &mut rec[5..], 200 * 30).unwrap();
        assert_eq!(
            &rec[5 + 39..5 + 71],
            hex("93042942b42ec0b491457e12d5fb002e1f6b5046a4307f974e9bb8d5385e5b28").as_slice()
        );
        assert_eq!(
            route12_verified_bucket(&key, &rec[5..], 200 * 30),
            Some(200)
        );
        // Wrong key and flipped tag bytes are rejected.
        rec[5 + 40] ^= 1;
        assert_eq!(route12_verified_bucket(&key, &rec[5..], 200 * 30), None);
    }

    #[test]
    fn signing_and_verification_helpers() {
        let key = [5u8; 32];
        let mut rec = test_hello("site.test", &[2u8; 32], true, None);
        let raw = &mut rec[5..];
        sign_client_hello(&key, raw, 6000).unwrap();
        assert_eq!(route12_verified_bucket(&key, raw, 6000), Some(200));
        assert_eq!(route12_verified_bucket(&key, raw, 6030), Some(200)); // now 201, bucket 200 = now-1
        assert_eq!(route12_verified_bucket(&key, raw, 6060), None); // now 202, bucket 200 expired
    }
}
