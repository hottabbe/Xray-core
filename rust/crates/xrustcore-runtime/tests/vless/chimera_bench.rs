//! Dev-only Chimera benchmark harness.
//!
//! Loopback SOCKS -> VLESS/Chimera (TLS + HTTP/2 stream-one) -> freedom ->
//! local echo. This is deliberately an ignored integration test so CI stays
//! fast; run it explicitly:
//!
//! ```text
//! CARGO_TARGET_DIR=/root/tmp/xrc-bench-target CARGO_INCREMENTAL=0 \
//!   cargo test --release --locked -p xrustcore-runtime --test vless \
//!   chimera_bench -- --ignored --nocapture
//! ```
//!
//! Parameters come from `CHIMERA_BENCH_*` environment variables; see the
//! printed header and the `parse_config` function below. The harness also
//! performs a separate debug-logged connection to prove the dial really went
//! through the Chimera transport (`stage=chimera status=ok` and
//! `stage=transport ... protocol=chimera`) rather than a raw fallback.
//!
//! Notes/limitations:
//! - Server, client, SOCKS, VLESS and echo server all run in one process, so
//!   the RSS/CPU numbers cover the whole test process, not just one side.
//! - CPU time is parsed from `/proc/self/stat` and converted with the usual
//!   Linux USER_HZ of 100 ticks/s.
//! - Latency is measured from just before the loopback TCP connect to the
//!   SOCKS inbound until the first echoed byte arrives; the connection is a
//!   fresh SOCKS/VLESS/Chimera stream per request, while the warmed HTTP/2
//!   client pool is shared.
//! - Bulk throughput uses one bidirectional echo stream; reported MiB/s is
//!   per direction (bytes sent == bytes echoed back).
use std::time::Instant;

use super::*;
use tokio::sync::Barrier;

const TIMEOUT_DEFAULT_MS: u64 = 30_000;
const WORKER_THREADS: usize = 4;

struct BenchConfig {
    mode: String,
    profile: String,
    ns: Vec<usize>,
    repeats: usize,
    payload_len: usize,
    bulk_mib: usize,
    bulk_repeats: usize,
    warmup: usize,
    seed: u64,
    timeout: Duration,
    out_path: Option<String>,
}

fn env_usize(name: &str, default: usize) -> usize {
    match std::env::var(name) {
        Ok(value) => value.parse::<usize>().unwrap_or_else(|error| {
            panic!("{name} must be a positive integer, got {value:?}: {error}")
        }),
        Err(_) => default,
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(value) => value
            .parse::<u64>()
            .unwrap_or_else(|error| panic!("{name} must be an integer, got {value:?}: {error}")),
        Err(_) => default,
    }
}

fn env_list(name: &str, default: &[usize]) -> Vec<usize> {
    let Ok(value) = std::env::var(name) else {
        return default.to_vec();
    };
    let list: Vec<usize> = value
        .split(',')
        .map(|part| {
            part.trim()
                .parse::<usize>()
                .unwrap_or_else(|error| panic!("{name}: invalid integer {part:?}: {error}"))
        })
        .collect();
    assert!(!list.is_empty(), "{name} must not be empty");
    assert!(list.iter().all(|&n| n > 0), "{name}: counts must be > 0");
    list
}

fn parse_config() -> BenchConfig {
    let mode = std::env::var("CHIMERA_BENCH_MODE").unwrap_or_else(|_| "https13".into());
    assert!(
        matches!(mode.as_str(), "https12" | "https13" | "tls13-full"),
        "CHIMERA_BENCH_MODE must be https12, https13 or tls13-full"
    );
    let profile = std::env::var("CHIMERA_BENCH_PROFILE").unwrap_or_else(|_| "max-chat".into());
    assert!(
        matches!(profile.as_str(), "standard" | "max-chat" | "max-feed"),
        "CHIMERA_BENCH_PROFILE must be standard, max-chat or max-feed"
    );
    let ns = env_list("CHIMERA_BENCH_NS", &[1, 8, 64, 256]);
    let repeats = env_usize("CHIMERA_BENCH_REPEATS", 5);
    let payload_len = env_usize("CHIMERA_BENCH_PAYLOAD", 64);
    let bulk_mib = env_usize("CHIMERA_BENCH_BULK_MIB", 32);
    let bulk_repeats = env_usize("CHIMERA_BENCH_BULK_REPEATS", 3);
    let warmup = env_usize("CHIMERA_BENCH_WARMUP", 3);
    let seed = env_u64("CHIMERA_BENCH_SEED", 1);
    let timeout_ms = env_u64("CHIMERA_BENCH_TIMEOUT_MS", TIMEOUT_DEFAULT_MS);
    let out_path = std::env::var("CHIMERA_BENCH_OUT")
        .ok()
        .filter(|s| !s.is_empty());
    assert!(repeats > 0, "CHIMERA_BENCH_REPEATS must be > 0");
    assert!(payload_len > 0, "CHIMERA_BENCH_PAYLOAD must be > 0");
    assert!(bulk_mib > 0, "CHIMERA_BENCH_BULK_MIB must be > 0");
    assert!(bulk_repeats > 0, "CHIMERA_BENCH_BULK_REPEATS must be > 0");
    assert!(timeout_ms > 0, "CHIMERA_BENCH_TIMEOUT_MS must be > 0");
    BenchConfig {
        mode,
        profile,
        ns,
        repeats,
        payload_len,
        bulk_mib,
        bulk_repeats,
        warmup,
        seed,
        timeout: Duration::from_millis(timeout_ms),
        out_path,
    }
}

fn bench_pair(mode: &str, profile: &str) -> (Value, Value) {
    // Same handshake shape as `pair("https13", false)` in chimera.rs, but
    // without Route12 or the breaker so this measures TLS + HTTP/2 stream-one.
    let signing_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![NAME.into()])
        .unwrap()
        .self_signed(&signing_key)
        .unwrap();
    let cert = CertifiedKey { cert, signing_key };
    let tunnel = mode == "tls13-full";
    let version = if tunnel || mode == "https13" {
        "1.3"
    } else {
        "1.2"
    };
    let mut server = tls_server(&cert);
    server["network"] = json!("chimera");
    server["chimeraSettings"] = json!({
        "host": NAME, "path": "/stream/", "token": "test", "tls13Tunnel": tunnel
    });
    server["tlsSettings"]["minVersion"] = json!(version);
    server["tlsSettings"]["maxVersion"] = json!(version);
    server["tlsSettings"]["enableSessionResumption"] = json!(version == "1.2");
    let mut client = json!({
        "network": "chimera",
        "security": "tls",
        "tlsSettings": {
            "minVersion": version,
            "maxVersion": version,
            "serverName": NAME,
            "enableSessionResumption": version == "1.2",
            "disableSystemRoot": true,
            "certificates": [{
                "usage": "verify",
                "certificate": cert.cert.pem().lines().collect::<Vec<_>>()
            }]
        },
        "chimeraSettings": {
            "host": NAME,
            "path": "/stream/",
            "token": "test",
            "trafficProfile": profile,
            "mode": "stream-one"
        }
    });
    if !tunnel {
        server["tlsSettings"]["alpn"] = json!(["h2"]);
        client["tlsSettings"]["alpn"] = json!(["h2"]);
        client["tlsSettings"]["fingerprint"] = json!("yandex");
    }
    (server, client)
}

fn server_config(stream: Value, port: u16) -> Value {
    let mut handler = inbound("remote", "vless");
    handler["listen"] = json!("127.0.0.1");
    handler["port"] = json!(port);
    handler["streamSettings"] = stream;
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [handler],
        "outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
    })
}

fn client_config(stream: Value, port: u16, server: SocketAddr) -> Value {
    let mut handler = outbound(server);
    handler["streamSettings"] = stream;
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": port}],
        "outbounds": [handler]
    })
}

async fn start(cfg: Value) -> (Runtime, SocketAddr) {
    let rt = runtime(cfg);
    rt.start().await.unwrap();
    let addr = rt.local_addrs()[0].addr;
    (rt, addr)
}

async fn echo_loop(echo: TcpListener) {
    loop {
        let Ok((socket, _)) = echo.accept().await else {
            break;
        };
        tokio::spawn(async move {
            let (mut read, mut write) = socket.into_split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
    }
}

async fn socks_connect(proxy: SocketAddr, target: Destination) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect(proxy)
        .await
        .map_err(|e| format!("tcp connect: {e}"))?;
    stream
        .write_all(&[5, 1, 0])
        .await
        .map_err(|e| format!("socks greeting write: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("socks greeting flush: {e}"))?;
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .map_err(|e| format!("socks greeting read: {e}"))?;
    if greeting != [5, 0] {
        return Err(format!("socks greeting rejected: {greeting:?}"));
    }
    let mut request = Vec::new();
    encode_request(
        &SocksRequest {
            command: SocksCommand::Connect,
            destination: target,
        },
        &mut request,
    )
    .map_err(|e| format!("socks encode: {e}"))?;
    stream
        .write_all(&request)
        .await
        .map_err(|e| format!("socks request write: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("socks request flush: {e}"))?;
    // The test target is IPv4, so the fixed-size reply is 10 bytes.
    let mut reply = [0u8; 10];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|e| format!("socks reply read: {e}"))?;
    let (reply, _) = decode_reply(&reply).map_err(|e| format!("socks reply decode: {e}"))?;
    if reply.code != Socks5ReplyCode::Success {
        return Err(format!("socks reply code: {:?}", reply.code));
    }
    Ok(stream)
}

async fn short_request(
    proxy: SocketAddr,
    target: Destination,
    payload: Arc<Vec<u8>>,
    limit: Duration,
) -> Result<(Duration, Duration), String> {
    let start = Instant::now();
    timeout(limit, async move {
        let mut stream = socks_connect(proxy, target).await?;
        stream
            .write_all(&payload)
            .await
            .map_err(|e| format!("payload write: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("payload flush: {e}"))?;
        let mut first = [0u8; 1];
        stream
            .read_exact(&mut first)
            .await
            .map_err(|e| format!("first byte: {e}"))?;
        let ttfb = start.elapsed();
        if first[0] != payload[0] {
            return Err("first byte mismatch".into());
        }
        let mut rest = vec![0u8; payload.len() - 1];
        stream
            .read_exact(&mut rest)
            .await
            .map_err(|e| format!("response read: {e}"))?;
        if rest != payload[1..] {
            return Err("response payload mismatch".into());
        }
        let _ = stream.shutdown().await;
        Ok((ttfb, start.elapsed()))
    })
    .await
    .map_err(|_| format!("timeout after {limit:?}"))?
}

fn percentile(sorted: &[Duration], q: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let index = ((sorted.len() as f64 * q).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[index]
}

fn stats(samples: &[Duration]) -> (Duration, Duration, Duration) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    (
        percentile(&sorted, 0.50),
        percentile(&sorted, 0.95),
        percentile(&sorted, 0.99),
    )
}

fn median_duration(values: &[Duration]) -> Duration {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    assert!(!sorted.is_empty());
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        Duration::from_secs_f64((sorted[mid - 1].as_secs_f64() + sorted[mid].as_secs_f64()) / 2.0)
    } else {
        sorted[mid]
    }
}

fn median_f64(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    assert!(!sorted.is_empty());
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    } else {
        sorted[mid]
    }
}

fn ms(value: Duration) -> String {
    format!("{:.3}", value.as_secs_f64() * 1000.0)
}

struct Series {
    wall: Duration,
    ttfb: Vec<Duration>,
    total: Vec<Duration>,
    errors: Vec<String>,
}

async fn run_series(
    proxy: SocketAddr,
    target: Destination,
    payload: Arc<Vec<u8>>,
    n: usize,
    limit: Duration,
) -> Series {
    let barrier = Arc::new(Barrier::new(n + 1));
    let mut tasks = JoinSet::new();
    for _ in 0..n {
        let barrier = barrier.clone();
        let payload = payload.clone();
        let target = target.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            short_request(proxy, target, payload, limit).await
        });
    }
    // Start the series wall clock before releasing the barrier so it can
    // never be shorter than an individual task's TTFB measurement.
    let wall_start = Instant::now();
    barrier.wait().await;
    let mut ttfb = Vec::with_capacity(n);
    let mut total = Vec::with_capacity(n);
    let mut errors = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok((first, all))) => {
                ttfb.push(first);
                total.push(all);
            }
            Ok(Err(error)) => errors.push(error),
            Err(error) => errors.push(format!("task join: {error}")),
        }
    }
    Series {
        wall: wall_start.elapsed(),
        ttfb,
        total,
        errors,
    }
}

async fn bulk_once(
    proxy: SocketAddr,
    target: Destination,
    payload: Arc<Vec<u8>>,
    limit: Duration,
) -> Result<Duration, String> {
    timeout(limit, async move {
        let stream = socks_connect(proxy, target).await?;
        let (mut read, mut write) = stream.into_split();
        let start = Instant::now();
        let writer_payload = payload.clone();
        let writer = async move {
            write
                .write_all(&writer_payload)
                .await
                .map_err(|e| format!("bulk write: {e}"))?;
            write
                .shutdown()
                .await
                .map_err(|e| format!("bulk shutdown: {e}"))?;
            Ok::<(), String>(())
        };
        let reader = async move {
            let mut buf = vec![0u8; 64 * 1024];
            let mut offset = 0usize;
            while offset < payload.len() {
                let want = (payload.len() - offset).min(buf.len());
                let n = read
                    .read(&mut buf[..want])
                    .await
                    .map_err(|e| format!("bulk read: {e}"))?;
                if n == 0 {
                    return Err(format!("bulk eof at {offset}/{}", payload.len()));
                }
                if buf[..n] != payload[offset..offset + n] {
                    return Err(format!("bulk data mismatch at {offset}"));
                }
                offset += n;
            }
            Ok::<(), String>(())
        };
        let (w, r) = tokio::join!(writer, reader);
        w?;
        r?;
        Ok(start.elapsed())
    })
    .await
    .map_err(|_| format!("timeout after {limit:?}"))?
}

#[derive(Clone, Copy)]
struct ProcSample {
    rss_kib: u64,
    hwm_kib: u64,
    cpu_ticks: u64,
}

fn read_proc_sample() -> ProcSample {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss_kib = 0;
    let mut hwm_kib = 0;
    for line in status.lines() {
        let parse = |rest: &str| -> u64 {
            rest.split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kib = parse(rest);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm_kib = parse(rest);
        }
    }
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let cpu_ticks = stat
        .rfind(')')
        .and_then(|end| stat.get(end + 2..))
        .and_then(|rest| {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            // fields[0] is field 3 (state); utime=14 -> index 11, stime=15 -> 12.
            let utime = fields.get(11)?.parse::<u64>().ok()?;
            let stime = fields.get(12)?.parse::<u64>().ok()?;
            Some(utime + stime)
        })
        .unwrap_or(0);
    ProcSample {
        rss_kib,
        hwm_kib,
        cpu_ticks,
    }
}

fn cpu_seconds(ticks: u64) -> f64 {
    ticks as f64 / 100.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "dev-only Chimera benchmark; run with --ignored --nocapture"]
async fn chimera_bench() {
    let cfg = parse_config();
    let mut output = Vec::<String>::new();
    macro_rules! out {
        ($($arg:tt)*) => {{
            let line = format!($($arg)*);
            println!("{line}");
            output.push(line);
        }};
    }

    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|v| v.trim().to_owned())
        .unwrap_or_else(|_| "unknown".into());
    let parallel = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(0);
    out!("=== Chimera dev-only benchmark ===");
    out!(
        "build: release={} debug_assertions={}",
        !cfg!(debug_assertions),
        cfg!(debug_assertions)
    );
    out!(
        "host: arch={} kernel={} available_parallelism={} tokio_workers={}",
        std::env::consts::ARCH,
        kernel,
        parallel,
        WORKER_THREADS
    );
    out!(
        "transport: network=chimera mode=stream-one tls={} traffic_profile={} alpn={}",
        cfg.mode,
        cfg.profile,
        if cfg.mode == "tls13-full" {
            "none"
        } else {
            "h2"
        }
    );
    out!(
        "params: ns={:?} repeats={} payload={}B bulk_mib={} bulk_repeats={} warmup={} seed={} timeout_ms={}",
        cfg.ns,
        cfg.repeats,
        cfg.payload_len,
        cfg.bulk_mib,
        cfg.bulk_repeats,
        cfg.warmup,
        cfg.seed,
        cfg.timeout.as_millis()
    );
    out!(
        "env: CHIMERA_BENCH_NS CHIMERA_BENCH_REPEATS CHIMERA_BENCH_PAYLOAD CHIMERA_BENCH_BULK_MIB CHIMERA_BENCH_BULK_REPEATS CHIMERA_BENCH_WARMUP CHIMERA_BENCH_SEED CHIMERA_BENCH_MODE CHIMERA_BENCH_PROFILE CHIMERA_BENCH_TIMEOUT_MS CHIMERA_BENCH_OUT"
    );

    let (server_stream, client_stream) = bench_pair(&cfg.mode, &cfg.profile);
    assert_eq!(client_stream["chimeraSettings"]["mode"], "stream-one");
    assert_eq!(client_stream["network"], "chimera");
    let target_payload: Arc<Vec<u8>> = Arc::new(
        (0..cfg.payload_len)
            .map(|i| {
                (i as u64)
                    .wrapping_mul(31)
                    .wrapping_add(cfg.seed.wrapping_mul(17)) as u8
            })
            .collect(),
    );

    // Echo target.
    let echo = listener().await;
    let target: Destination = echo.local_addr().unwrap().to_string().parse().unwrap();
    let echo_task = tokio::spawn(echo_loop(echo));

    // Phase 0: prove the connection goes through Chimera stream-one by
    // running a separate, debug-logged runtime and checking its dial trace.
    let verify_remote_cfg = server_config(server_stream.clone(), 0);
    let (verify_remote, verify_remote_addr) = start(verify_remote_cfg).await;
    let verify_dir = tempfile::tempdir().unwrap();
    let verify_log = verify_dir.path().join("chimera-debug.log");
    let mut verify_local_cfg = client_config(client_stream.clone(), 0, verify_remote_addr);
    verify_local_cfg["log"] = json!({
        "loglevel": "debug",
        "access": "none",
        "error": verify_log.to_string_lossy()
    });
    let (verify_local, verify_proxy) = start(verify_local_cfg).await;
    timeout(
        cfg.timeout,
        short_request(
            verify_proxy,
            target.clone(),
            target_payload.clone(),
            cfg.timeout,
        ),
    )
    .await
    .expect("verify timed out")
    .expect("verify request failed");
    verify_local.shutdown().await.unwrap();
    verify_remote.shutdown().await.unwrap();
    let log_text = std::fs::read_to_string(&verify_log).unwrap_or_default();
    assert!(
        log_text
            .lines()
            .any(|line| line.contains("stage=chimera status=ok")),
        "debug log has no successful Chimera stage:\n{log_text}"
    );
    assert!(
        log_text
            .lines()
            .any(|line| line.contains("stage=transport status=ok")
                && line.contains("protocol=chimera")),
        "debug log has no successful Chimera transport dial:\n{log_text}"
    );
    assert!(
        !log_text
            .lines()
            .any(|line| line.contains("stage=chimera status=failed")),
        "debug log reported a failed Chimera stage:\n{log_text}"
    );
    out!(
        "verify: chimera transport confirmed by debug log (stage=chimera status=ok, protocol=chimera, mode=stream-one)"
    );

    // Phase 1: fresh measurement runtimes and cold-start request.
    let remote_cfg = server_config(server_stream.clone(), 0);
    let (remote, remote_addr) = start(remote_cfg).await;
    let local_cfg = client_config(client_stream.clone(), 0, remote_addr);
    let (local, proxy) = start(local_cfg).await;

    let proc_idle = read_proc_sample();
    let cold = timeout(
        cfg.timeout,
        short_request(proxy, target.clone(), target_payload.clone(), cfg.timeout),
    )
    .await
    .expect("cold start timed out")
    .expect("cold start failed");
    out!("cold_start: ttfb_ms={} total_ms={}", ms(cold.0), ms(cold.1));

    for _ in 0..cfg.warmup {
        timeout(
            cfg.timeout,
            short_request(proxy, target.clone(), target_payload.clone(), cfg.timeout),
        )
        .await
        .expect("warmup timed out")
        .expect("warmup failed");
    }
    let proc_warm = read_proc_sample();
    out!(
        "rss_cpu: start rss_kib={} hwm_kib={} cpu_ticks={} cpu_s={:.3}",
        proc_idle.rss_kib,
        proc_idle.hwm_kib,
        proc_idle.cpu_ticks,
        cpu_seconds(proc_idle.cpu_ticks)
    );
    out!(
        "rss_cpu: after_warmup rss_kib={} hwm_kib={} cpu_ticks={} cpu_s={:.3}",
        proc_warm.rss_kib,
        proc_warm.hwm_kib,
        proc_warm.cpu_ticks,
        cpu_seconds(proc_warm.cpu_ticks)
    );

    // Phase 2: concurrent short request latency matrix.
    out!(
        "--- concurrent short requests (fresh SOCKS+VLESS+Chimera stream per request, warmed h2 pool) ---"
    );
    let mut latency_phase_wall = Duration::ZERO;
    for &n in &cfg.ns {
        let mut per_series = Vec::new();
        for repeat in 0..cfg.repeats {
            let series = run_series(
                proxy,
                target.clone(),
                target_payload.clone(),
                n,
                cfg.timeout,
            )
            .await;
            latency_phase_wall += series.wall;
            let (p50, p95, p99) = stats(&series.ttfb);
            let (tp50, tp95, tp99) = stats(&series.total);
            out!(
                "series n={} run={} ok={} err={} p50_ms={} p95_ms={} p99_ms={} total_p50_ms={} total_p95_ms={} total_p99_ms={} wall_ms={}",
                n,
                repeat + 1,
                series.ttfb.len(),
                series.errors.len(),
                ms(p50),
                ms(p95),
                ms(p99),
                ms(tp50),
                ms(tp95),
                ms(tp99),
                ms(series.wall)
            );
            if !series.errors.is_empty() {
                out!(
                    "series_errors n={} run={}: {:?}",
                    n,
                    repeat + 1,
                    series.errors
                );
            }
            per_series.push((
                p50,
                p95,
                p99,
                series.wall,
                series.ttfb.len(),
                series.errors.len(),
            ));
        }
        let p50s: Vec<Duration> = per_series.iter().map(|v| v.0).collect();
        let p95s: Vec<Duration> = per_series.iter().map(|v| v.1).collect();
        let p99s: Vec<Duration> = per_series.iter().map(|v| v.2).collect();
        let walls: Vec<Duration> = per_series.iter().map(|v| v.3).collect();
        let ok: usize = per_series.iter().map(|v| v.4).sum();
        let err: usize = per_series.iter().map(|v| v.5).sum();
        let spread = |values: &[Duration]| -> (Duration, Duration) {
            let mut sorted = values.to_vec();
            sorted.sort_unstable();
            (sorted[0], *sorted.last().unwrap())
        };
        let (p50_min, p50_max) = spread(&p50s);
        let (p95_min, p95_max) = spread(&p95s);
        let (p99_min, p99_max) = spread(&p99s);
        let (wall_min, wall_max) = spread(&walls);
        out!(
            "summary n={} p50_med_ms={} [{},{}] p95_med_ms={} [{},{}] p99_med_ms={} [{},{}] wall_med_ms={} [{},{}] ok={} errors={}",
            n,
            ms(median_duration(&p50s)),
            ms(p50_min),
            ms(p50_max),
            ms(median_duration(&p95s)),
            ms(p95_min),
            ms(p95_max),
            ms(median_duration(&p99s)),
            ms(p99_min),
            ms(p99_max),
            ms(median_duration(&walls)),
            ms(wall_min),
            ms(wall_max),
            ok,
            err
        );
    }
    let proc_latency = read_proc_sample();
    out!(
        "rss_cpu: after_latency rss_kib={} hwm_kib={} cpu_ticks={} cpu_s={:.3}",
        proc_latency.rss_kib,
        proc_latency.hwm_kib,
        proc_latency.cpu_ticks,
        cpu_seconds(proc_latency.cpu_ticks)
    );

    // Phase 3: single-stream bidirectional bulk throughput.
    out!("--- bulk echo throughput (single stream, both directions) ---");
    let bulk_bytes = cfg.bulk_mib * 1024 * 1024;
    let bulk_payload: Arc<Vec<u8>> = Arc::new(
        (0..bulk_bytes)
            .map(|i| {
                ((i as u64)
                    .wrapping_mul(31)
                    .wrapping_add(cfg.seed.wrapping_mul(17))) as u8
            })
            .collect(),
    );
    // Small warmup transfer, not reported.
    bulk_once(
        proxy,
        target.clone(),
        Arc::new(bulk_payload[..(1024 * 1024).min(bulk_bytes)].to_vec()),
        cfg.timeout,
    )
    .await
    .expect("bulk warmup failed");
    let mut bulk_rates = Vec::new();
    let mut bulk_phase_wall = Duration::ZERO;
    for repeat in 0..cfg.bulk_repeats {
        let elapsed = bulk_once(proxy, target.clone(), bulk_payload.clone(), cfg.timeout)
            .await
            .expect("bulk transfer failed");
        bulk_phase_wall += elapsed;
        let mib_s = cfg.bulk_mib as f64 / elapsed.as_secs_f64();
        bulk_rates.push(mib_s);
        out!(
            "bulk run={} bytes_each_way={} time_s={:.4} mib_per_s_each_way={:.2}",
            repeat + 1,
            bulk_bytes,
            elapsed.as_secs_f64(),
            mib_s
        );
    }
    let bulk_median = median_f64(&bulk_rates);
    let bulk_min = bulk_rates.iter().copied().fold(f64::INFINITY, f64::min);
    let bulk_max = bulk_rates.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    out!(
        "bulk_summary: mib_per_s_each_way_med={:.2} [{}..{}]",
        bulk_median,
        bulk_min,
        bulk_max
    );
    let proc_bulk = read_proc_sample();
    out!(
        "rss_cpu: after_bulk rss_kib={} hwm_kib={} cpu_ticks={} cpu_s={:.3}",
        proc_bulk.rss_kib,
        proc_bulk.hwm_kib,
        proc_bulk.cpu_ticks,
        cpu_seconds(proc_bulk.cpu_ticks)
    );

    // Process-level deltas (whole test process: both runtimes + echo).
    let cpu_total_delta = cpu_seconds(proc_bulk.cpu_ticks.saturating_sub(proc_idle.cpu_ticks));
    let cpu_latency_delta = cpu_seconds(proc_latency.cpu_ticks.saturating_sub(proc_warm.cpu_ticks));
    let cpu_bulk_delta = cpu_seconds(proc_bulk.cpu_ticks.saturating_sub(proc_latency.cpu_ticks));
    out!(
        "process: rss_start_kib={} rss_peak_hwm_kib={} rss_after_bulk_kib={} rss_delta_kib={}",
        proc_idle.rss_kib,
        proc_bulk.hwm_kib,
        proc_bulk.rss_kib,
        proc_bulk.rss_kib as i64 - proc_idle.rss_kib as i64
    );
    out!(
        "process_cpu: total_cpu_s={:.3} latency_phase_cpu_s={:.3} latency_phase_wall_s={:.3} latency_cpu_util_pct={:.1} bulk_phase_cpu_s={:.3} bulk_phase_wall_s={:.3} bulk_cpu_util_pct={:.1}",
        cpu_total_delta,
        cpu_latency_delta,
        latency_phase_wall.as_secs_f64(),
        if latency_phase_wall.as_secs_f64() > 0.0 {
            100.0 * cpu_latency_delta / latency_phase_wall.as_secs_f64()
        } else {
            0.0
        },
        cpu_bulk_delta,
        bulk_phase_wall.as_secs_f64(),
        if bulk_phase_wall.as_secs_f64() > 0.0 {
            100.0 * cpu_bulk_delta / bulk_phase_wall.as_secs_f64()
        } else {
            0.0
        }
    );
    out!(
        "limits: whole-process RSS/CPU includes local+remote runtimes and echo; CPU assumes USER_HZ=100; single-process loopback; no UDP/mux/Route12/breaker coverage"
    );

    local.shutdown().await.unwrap();
    remote.shutdown().await.unwrap();
    echo_task.abort();

    if let Some(path) = &cfg.out_path {
        std::fs::write(path, format!("{}\n", output.join("\n"))).unwrap();
        println!("report written to {path}");
    }
}
