#!/usr/bin/env bash
# Loopback SOCKS5 -> freedom -> TCP echo benchmark for the Rust runtime binary.
# Mirrors tools/bench/scripts/run-baseline.sh: same Go loadgen, same pinning,
# same lifecycle/1s idle RSS/64 MiB echo throughput/64 B RTT methodology.
#
# Outputs (default testdata/bench):
#   rust-e2e.txt          raw lifecycle TSV + loadgen JSON lines
#   rust-e2e.json         structured metrics + environment
#   rust-e2e-summary.txt  concise text summary
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export TMPDIR="${TMPDIR:-/root/tmp}"
export GOTMPDIR="${GOTMPDIR:-$TMPDIR/go}"
export GOPROXY="${GOPROXY:-off}"
mkdir -p "$TMPDIR" "$GOTMPDIR"

OUT_DIR="${OUT_DIR:-$ROOT/testdata/bench}"
mkdir -p "$OUT_DIR"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$TMPDIR/m10-bench-target}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"

RUST_CPUSET="${RUST_CPUSET:-0,1}"
LOADGEN_CPUSET="${LOADGEN_CPUSET:-2,3}"
LOADGEN_GOMAXPROCS="${LOADGEN_GOMAXPROCS:-2}"
LIFECYCLE_REPEATS="${LIFECYCLE_REPEATS:-5}"
THROUGHPUT_REPEATS="${THROUGHPUT_REPEATS:-5}"
LATENCY_REPEATS="${LATENCY_REPEATS:-5}"
IDLE_WAIT_MS="${IDLE_WAIT_MS:-1000}"
THROUGHPUT_BYTES="${THROUGHPUT_BYTES:-67108864}"
WARMUP_BYTES="${WARMUP_BYTES:-4194304}"
LATENCY_REQUESTS="${LATENCY_REQUESTS:-300}"
LATENCY_PAYLOAD="${LATENCY_PAYLOAD:-64}"
CONNECT_SAMPLES="${CONNECT_SAMPLES:-50}"

HAVE_TASKSET=0
if command -v taskset >/dev/null 2>&1; then
  HAVE_TASKSET=1
fi

run_loadgen() {
  if [[ "$HAVE_TASKSET" == 1 ]]; then
    GOMAXPROCS="$LOADGEN_GOMAXPROCS" taskset -c "$LOADGEN_CPUSET" "$LOADGEN" "$@"
  else
    GOMAXPROCS="$LOADGEN_GOMAXPROCS" "$LOADGEN" "$@"
  fi
}

die() {
  echo "[bench-runtime] ERROR: $*" >&2
  exit 1
}

WORK="$(mktemp -d "$TMPDIR/bench-runtime.XXXXXX")"
RUST_PID=""
cleanup() {
  if [[ -n "${RUST_PID:-}" ]] && kill -0 "$RUST_PID" 2>/dev/null; then
    kill -TERM "$RUST_PID" 2>/dev/null || true
    sleep 0.2
    kill -KILL "$RUST_PID" 2>/dev/null || true
    wait "$RUST_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "[bench-runtime] building Rust runtime bench binary and Go loadgen..." >&2
(
  cd "$ROOT/rust"
  cargo build --locked --release -p xrustcore-bench --bin xrustcore-bench-runtime
)
RUST_BIN="${RUST_BIN:-$CARGO_TARGET_DIR/release/xrustcore-bench-runtime}"
[[ -x "$RUST_BIN" ]] || die "missing $RUST_BIN"
(
  cd "$ROOT/tools/bench"
  TMPDIR="$TMPDIR" GOTMPDIR="$GOTMPDIR" \
    go build -trimpath -buildvcs=false -o "$WORK/loadgen" ./cmd/loadgen
)
LOADGEN="$WORK/loadgen"

ORIG_SIZE="$(stat -c %s "$RUST_BIN")"
cp -- "$RUST_BIN" "$WORK/rust.stripped"
chmod u+w "$WORK/rust.stripped"
if command -v strip >/dev/null 2>&1; then
  strip "$WORK/rust.stripped" >/dev/null 2>&1 || true
fi
STRIPPED_SIZE="$(stat -c %s "$WORK/rust.stripped")"
RUST_SHA256="$(sha256sum "$RUST_BIN" | awk '{print $1}')"
RUSTC_VERSION="$(rustc --version 2>&1 | head -n 1 || true)"

write_config() {
  local port="$1"
  local path="$2"
  cat >"$path" <<EOF
{
  "log": {"loglevel": "warning", "access": "none"},
  "inbounds": [
    {
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "port": ${port},
      "protocol": "socks",
      "settings": {"auth": "noauth", "udp": false}
    }
  ],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom", "settings": {}}
  ]
}
EOF
}

start_rust() {
  local cfg="$1"
  local log="$2"
  if [[ "$HAVE_TASKSET" == 1 ]]; then
    taskset -c "$RUST_CPUSET" "$RUST_BIN" "$cfg" >"$log" 2>&1 &
  else
    "$RUST_BIN" "$cfg" >"$log" 2>&1 &
  fi
  RUST_PID=$!
}

stop_rust() {
  local pid="$1"
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}

echo "[bench-runtime] startup/stop/idle RSS (${LIFECYCLE_REPEATS} runs)..." >&2
printf 'sample\tstartup_ns\tstop_ns\trss_kb\tvmhwm_kb\tthreads\n' >"$WORK/lifecycle.tsv"
for ((i = 1; i <= LIFECYCLE_REPEATS; i++)); do
  port="$("$LOADGEN" -mode freeport)"
  cfg="$WORK/config-lifecycle-$i.json"
  log="$WORK/rust-lifecycle-$i.log"
  write_config "$port" "$cfg"

  t0="$(date +%s%N)"
  start_rust "$cfg" "$log"
  if ! ready="$(run_loadgen -mode wait -addr "127.0.0.1:$port" -timeout 10s)"; then
    cat "$log" >&2 || true
    die "runtime failed to become ready (lifecycle run $i)"
  fi
  if ! kill -0 "$RUST_PID" 2>/dev/null; then
    cat "$log" >&2 || true
    die "runtime exited during startup (lifecycle run $i)"
  fi
  sleep "$(awk -v ms="$IDLE_WAIT_MS" 'BEGIN { printf "%.3f", ms / 1000.0 }')"
  if [[ ! -r "/proc/$RUST_PID/status" ]]; then
    cat "$log" >&2 || true
    die "runtime died before RSS sampling (lifecycle run $i)"
  fi
  rss_kb="$(awk '/^VmRSS:/ {print $2}' "/proc/$RUST_PID/status")"
  vmhwm_kb="$(awk '/^VmHWM:/ {print $2}' "/proc/$RUST_PID/status")"
  threads="$(awk '/^Threads:/ {print $2}' "/proc/$RUST_PID/status")"

  tk="$(date +%s%N)"
  kill -TERM "$RUST_PID"
  wait "$RUST_PID" || true
  ts="$(date +%s%N)"
  RUST_PID=""
  printf '%d\t%d\t%d\t%s\t%s\t%s\n' "$i" "$((ready - t0))" "$((ts - tk))" \
    "$rss_kb" "$vmhwm_kb" "$threads" >>"$WORK/lifecycle.tsv"
done

echo "[bench-runtime] loopback traffic smoke (SOCKS5 -> freedom)..." >&2
traffic_port="$("$LOADGEN" -mode freeport)"
cfg="$WORK/config-traffic.json"
log="$WORK/rust-traffic.log"
write_config "$traffic_port" "$cfg"
start_rust "$cfg" "$log"
if ! run_loadgen -mode wait -addr "127.0.0.1:$traffic_port" -timeout 10s >/dev/null; then
  cat "$log" >&2 || true
  die "runtime failed to become ready (traffic smoke)"
fi

: >"$WORK/latency.jsonl"
for ((i = 1; i <= LATENCY_REPEATS; i++)); do
  run_loadgen -mode latency -socks "127.0.0.1:$traffic_port" \
    -payload "$LATENCY_PAYLOAD" -requests "$LATENCY_REQUESTS" \
    -connect-samples "$CONNECT_SAMPLES" >>"$WORK/latency.jsonl"
done

: >"$WORK/throughput.jsonl"
for ((i = 1; i <= THROUGHPUT_REPEATS; i++)); do
  run_loadgen -mode throughput -socks "127.0.0.1:$traffic_port" \
    -bytes "$THROUGHPUT_BYTES" -warmup-bytes "$WARMUP_BYTES" \
    >>"$WORK/throughput.jsonl"
done

stop_rust "$RUST_PID"
RUST_PID=""

python3 "$ROOT/scripts/summarize-e2e.py" \
  --prefix rust \
  --work-dir "$WORK" \
  --out-dir "$OUT_DIR" \
  --repo-root "$ROOT" \
  --bin "$RUST_BIN" \
  --orig-size "$ORIG_SIZE" \
  --stripped-size "$STRIPPED_SIZE" \
  --sha256 "$RUST_SHA256" \
  --version "$RUSTC_VERSION" \
  --cpuset-runtime "$RUST_CPUSET" \
  --cpuset-loadgen "$LOADGEN_CPUSET" \
  --lifecycle-repeats "$LIFECYCLE_REPEATS" \
  --throughput-repeats "$THROUGHPUT_REPEATS" \
  --latency-repeats "$LATENCY_REPEATS" \
  --idle-wait-ms "$IDLE_WAIT_MS" \
  --throughput-bytes "$THROUGHPUT_BYTES" \
  --warmup-bytes "$WARMUP_BYTES" \
  --latency-requests "$LATENCY_REQUESTS" \
  --latency-payload "$LATENCY_PAYLOAD" \
  --connect-samples "$CONNECT_SAMPLES"
