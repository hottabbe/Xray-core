# xrustcore-bench — M10 benchmarks, fuzz/property and stress

Dev-only crate. It contains no production code.

## Binaries

- `xrustcore-bench` — release microbenchmarks with warmup, repeated samples,
  median/mean ns/op, MB/s, RSS from `/proc/self/status`, JSON + table output.
  - `--filter SUBSTR`, `--samples N`, `--target-ms N`, `--scale F`,
    `--json PATH`, `--text PATH`.
  - Designed to mirror `tools/bench` Go benchmarks where APIs overlap
    (buffers, config, VLESS, VMess/AEAD, matcher).
- `xrustcore-bench-runtime` — minimal `run -config <json>` runtime process
  waiting for SIGTERM/SIGINT. Used by `scripts/bench-runtime.sh` with the
  existing Go `tools/bench/cmd/loadgen` so Go and Rust e2e numbers use the same
  client, pinning and payloads.

## Tests

```sh
cd rust
CARGO_TARGET_DIR=/root/tmp/m10-bench-target CARGO_INCREMENTAL=0 \
  cargo test --release --locked -p xrustcore-bench --tests -- --nocapture
CARGO_TARGET_DIR=/root/tmp/m10-bench-target CARGO_INCREMENTAL=0 cargo test \
  -p xrustcore-bench --tests -- --nocapture
```

`tests/fuzz_property.rs` exercises 19 deterministic fuzz targets plus one round-trip property test (VLESS, VMess,
Trojan, SOCKS/HTTP, Shadowsocks legacy/SS2022, mux/XUDP, Hysteria, DNS wire,
geodata protobuf, config formats + Build, protobuf/TypedMessage, uTLS/Route12/
Chimera front door, FinalMask/XDNS, TUN packet parsers, WireGuard wire/device,
Vision padding/TLS filter, util/base64/UUID/ECH, VLESS Encryption config).
`tests/fuzz_property_extra.rs` adds 11 targets for Route12d hello/config/key
helpers, TUN virtio/GSO/GRO/Engine frames, XHTTP downloadSettings/h2Params,
VMess replay cache/auth helpers, CONNECT-IP capsules/IP/ICMP, MASQUE/WARP
config and users, WireGuard config/prefixes/LPM, ECH/REALITY server keys/open,
encrypted DNS endpoint parsing, FinalMask chains/XICMP/REALM, and XUDP
GlobalID/payload round-trips. Own xorshift PRNG + fixed seeds + bounded
mutations; no external fuzz crates. Override iterations with
`XRUSTCORE_FUZZ_ITERS=N` (defaults 1000–2500 per target).

`tests/stress.rs` runs loopback TCP (SOCKS5→freedom), a two-runtime
SOCKS→VLESS→freedom chain, UDP dokodemo-door echo, repeated shutdown/rebind,
plus TUN virtio GRO/multi-queue echo, Route12d shared-journal rotation/restart,
XHTTP downloadSettings flow/rollback, WireGuard live peers/packets and MASQUE
XMUX pool churn, and checks RSS/fd/thread bounds after all tasks stop.

Because Chimera's H2/HPACK parser is private, an independent deterministic
fuzz test lives in `xrustcore-transport/src/chimera/h2/fuzz_tests.rs` and runs
with `cargo test -p xrustcore-transport --lib fuzz_tests`.

## Chimera benchmarks

Два dev-only ignored-бенчмарка для Chimera (в обычный CI не входят):

```sh
cd rust
# Транспортный парный стенд: TLS 1.2, Unix socket,
# burst/standard/max-chat/max-feed, upload/download/upload-8k, lane contention.
cargo test --release --locked -p xrustcore-transport --lib chimera_bench \
  -- --ignored --nocapture --test-threads=1
# Опционально: CHIMERA_BENCH_ONLY=bulk|burst.

# Runtime-harness: SOCKS → VLESS/Chimera TLS 1.3 stream-one → freedom → echo;
# TTFB 1/8/64/256, bulk throughput, RSS/CPU. Параметры — CHIMERA_BENCH_*.
cargo test --release --locked -p xrustcore-runtime --test vless chimera_bench \
  -- --ignored --nocapture
```

Baseline runtime-harness сохранён в
`xrustcore-runtime/tests/testdata/chimera_bench_baseline.txt`. В runtime-harness
наблюдаются редкие обрывы на повторных 32 MiB bulk-потоках
(`Broken pipe`/reset), в том числе без Chimera zero-copy изменений; для
измерений следует использовать успешный полный прогон и парные серии.

## Scripts

- `scripts/bench-rust.sh` builds/release-runs `xrustcore-bench`, optionally
  reruns the Go microbenchmarks (`RUN_GO=1`), then writes
  `testdata/bench/{go-baseline-m10.txt,rust-bench.json,rust-bench.txt,rust-vs-go.json,rust-vs-go.txt}`.
- `scripts/bench-runtime.sh` builds/release-runs `xrustcore-bench-runtime` and
  the Go loadgen and writes `testdata/bench/rust-e2e.{json,txt}` plus summary.

All temporary artifacts live under `TMPDIR` (default `/root/tmp`); nothing
network-facing is needed except normal Cargo dependency cache.
