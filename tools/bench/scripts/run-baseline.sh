#!/usr/bin/env bash
# Reproducible M0 baseline for the Go Xray-core (Hray) reference.
#
# Outputs (default OUT_DIR=testdata/bench):
#   go-baseline.txt      raw `go test -bench . -benchmem` output
#   go-baseline.json     structured metrics + environment + methodology
#   baseline-e2e.txt     raw e2e log (lifecycle TSV + loadgen JSON lines)
#
# All temporary files (configs, logs, stripped binary copy, loadgen binary,
# helper TSV/JSONL files) live in a mktemp directory under TMPDIR and are
# removed on exit. The original Xray binary is never modified.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$BENCH_DIR/../.." && pwd)"

export TMPDIR="${TMPDIR:-/root/tmp}"
export GOTMPDIR="${GOTMPDIR:-$TMPDIR/go}"
mkdir -p "$TMPDIR" "$GOTMPDIR"

OUT_DIR="${OUT_DIR:-$REPO_ROOT/testdata/bench}"
mkdir -p "$OUT_DIR"

REPO_ROOT="$REPO_ROOT" OUT_DIR="$OUT_DIR"
RUN_MICROBENCH="${RUN_MICROBENCH:-1}"
BENCH_COUNT="${BENCH_COUNT:-1}"
BENCH_TIME="${BENCH_TIME:-}"

MICRO_CPUSET="${MICRO_CPUSET:-0}"
MICRO_GOMAXPROCS="${MICRO_GOMAXPROCS:-1}"
XRAY_CPUSET="${XRAY_CPUSET:-0,1}"
XRAY_GOMAXPROCS="${XRAY_GOMAXPROCS:-2}"
LOADGEN_CPUSET="${LOADGEN_CPUSET:-2,3}"
LOADGEN_GOMAXPROCS="${LOADGEN_GOMAXPROCS:-2}"

LIFECYCLE_REPEATS="${LIFECYCLE_REPEATS:-5}"
THROUGHPUT_REPEATS="${THROUGHPUT_REPEATS:-5}"
LATENCY_REPEATS="${LATENCY_REPEATS:-5}"
DIRECT_REPEATS="${DIRECT_REPEATS:-3}"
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

run_pinned() {
  local cpuset="$1"
  local procs="$2"
  shift 2
  if [[ "$HAVE_TASKSET" == 1 ]]; then
    GOMAXPROCS="$procs" taskset -c "$cpuset" "$@"
  else
    GOMAXPROCS="$procs" "$@"
  fi
}

die() {
  echo "[baseline] ERROR: $*" >&2
  exit 1
}

WORK="$(mktemp -d "$TMPDIR/bench-baseline.XXXXXX")"
XRAY_PID=""
cleanup() {
  if [[ -n "${XRAY_PID:-}" ]] && kill -0 "$XRAY_PID" 2>/dev/null; then
    kill -TERM "$XRAY_PID" 2>/dev/null || true
    sleep 0.2
    kill -KILL "$XRAY_PID" 2>/dev/null || true
    wait "$XRAY_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# Resolve/build the Go reference binary.
if [[ -z "${XRAY_BIN:-}" ]]; then
  if [[ -x /root/tmp/xray-hray ]]; then
    XRAY_BIN=/root/tmp/xray-hray
  else
    XRAY_BIN=/root/tmp/xray-hray-bench
  fi
fi
if [[ ! -x "$XRAY_BIN" ]]; then
  echo "[baseline] XRAY_BIN=$XRAY_BIN not executable; building from $REPO_ROOT" >&2
  mkdir -p "$(dirname "$XRAY_BIN")"
  (
    cd "$REPO_ROOT"
    CGO_ENABLED=0 TMPDIR="$TMPDIR" GOTMPDIR="$GOTMPDIR" \
      go build -trimpath -buildvcs=false -o "$XRAY_BIN" ./main
  )
fi

echo "[baseline] building loadgen..." >&2
(
  cd "$BENCH_DIR"
  TMPDIR="$TMPDIR" GOTMPDIR="$GOTMPDIR" \
    go build -trimpath -buildvcs=false -o "$WORK/loadgen" ./cmd/loadgen
)
LOADGEN="$WORK/loadgen"

# Binary size: strip a copy in the temp work dir, never touch the original.
ORIG_SIZE="$(stat -c %s "$XRAY_BIN")"
cp -- "$XRAY_BIN" "$WORK/xray.stripped"
chmod u+w "$WORK/xray.stripped"
strip "$WORK/xray.stripped" >/dev/null 2>&1 || die "strip failed on temp copy"
STRIPPED_SIZE="$(stat -c %s "$WORK/xray.stripped")"
XRAY_SHA256="$(sha256sum "$XRAY_BIN" | awk '{print $1}')"
XRAY_VERSION="$("$XRAY_BIN" version 2>&1 | head -n 1 || true)"

if [[ "$RUN_MICROBENCH" == 1 ]]; then
  echo "[baseline] running Go microbenchmarks..." >&2
  BENCH_ARGS=(-run '^$' -bench . -benchmem -count "$BENCH_COUNT")
  if [[ -n "$BENCH_TIME" ]]; then
    BENCH_ARGS+=(-benchtime "$BENCH_TIME")
  fi
  (
    cd "$BENCH_DIR"
    run_pinned "$MICRO_CPUSET" "$MICRO_GOMAXPROCS" go test "${BENCH_ARGS[@]}" ./...
  ) >"$WORK/go-baseline.txt" 2>&1
  cp "$WORK/go-baseline.txt" "$OUT_DIR/go-baseline.txt"
fi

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

start_xray() {
  local cfg="$1"
  local log="$2"
  if [[ "$HAVE_TASKSET" == 1 ]]; then
    (
      exec env GOMAXPROCS="$XRAY_GOMAXPROCS" \
        taskset -c "$XRAY_CPUSET" "$XRAY_BIN" run -config "$cfg"
    ) >"$log" 2>&1 &
  else
    (
      exec env GOMAXPROCS="$XRAY_GOMAXPROCS" "$XRAY_BIN" run -config "$cfg"
    ) >"$log" 2>&1 &
  fi
  XRAY_PID=$!
}

stop_xray() {
  local pid="$1"
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}

echo "[baseline] measuring startup/stop latency and idle RSS (${LIFECYCLE_REPEATS} runs)..." >&2
printf 'sample\tstartup_ns\tstop_ns\trss_kb\tvmhwm_kb\tthreads\n' >"$WORK/lifecycle.tsv"
for ((i = 1; i <= LIFECYCLE_REPEATS; i++)); do
  port="$("$LOADGEN" -mode freeport)"
  cfg="$WORK/config-lifecycle-$i.json"
  log="$WORK/xray-lifecycle-$i.log"
  write_config "$port" "$cfg"

  t0="$(date +%s%N)"
  start_xray "$cfg" "$log"
  if ! ready="$(run_pinned "$LOADGEN_CPUSET" "$LOADGEN_GOMAXPROCS" "$LOADGEN" \
      -mode wait -addr "127.0.0.1:$port" -timeout 10s)"; then
    cat "$log" >&2 || true
    die "xray failed to become ready (lifecycle run $i)"
  fi
  if ! kill -0 "$XRAY_PID" 2>/dev/null; then
    cat "$log" >&2 || true
    die "xray exited during startup (lifecycle run $i)"
  fi

  sleep_sec="$(awk -v ms="$IDLE_WAIT_MS" 'BEGIN { printf "%.3f", ms / 1000.0 }')"
  sleep "$sleep_sec"
  if [[ ! -r "/proc/$XRAY_PID/status" ]]; then
    cat "$log" >&2 || true
    die "xray died before RSS sampling (lifecycle run $i)"
  fi
  rss_kb="$(awk '/^VmRSS:/ {print $2}' "/proc/$XRAY_PID/status")"
  vmhwm_kb="$(awk '/^VmHWM:/ {print $2}' "/proc/$XRAY_PID/status")"
  threads="$(awk '/^Threads:/ {print $2}' "/proc/$XRAY_PID/status")"

  tk="$(date +%s%N)"
  kill -TERM "$XRAY_PID"
  wait "$XRAY_PID" || true
  ts="$(date +%s%N)"
  XRAY_PID=""

  startup_ns=$((ready - t0))
  stop_ns=$((ts - tk))
  printf '%d\t%d\t%d\t%s\t%s\t%s\n' "$i" "$startup_ns" "$stop_ns" \
    "$rss_kb" "$vmhwm_kb" "$threads" >>"$WORK/lifecycle.tsv"
done

echo "[baseline] running loopback traffic smoke through SOCKS5 -> freedom..." >&2
traffic_port="$("$LOADGEN" -mode freeport)"
traffic_cfg="$WORK/config-traffic.json"
traffic_log="$WORK/xray-traffic.log"
write_config "$traffic_port" "$traffic_cfg"
start_xray "$traffic_cfg" "$traffic_log"
if ! run_pinned "$LOADGEN_CPUSET" "$LOADGEN_GOMAXPROCS" "$LOADGEN" \
    -mode wait -addr "127.0.0.1:$traffic_port" -timeout 10s >/dev/null; then
  cat "$traffic_log" >&2 || true
  die "xray failed to become ready (traffic smoke)"
fi

# Run latency before throughput so GC/allocator state from the bulk transfer
# does not contaminate the small-request latency smoke.
: >"$WORK/latency.jsonl"
for ((i = 1; i <= LATENCY_REPEATS; i++)); do
  run_pinned "$LOADGEN_CPUSET" "$LOADGEN_GOMAXPROCS" "$LOADGEN" \
    -mode latency -socks "127.0.0.1:$traffic_port" \
    -payload "$LATENCY_PAYLOAD" -requests "$LATENCY_REQUESTS" \
    -connect-samples "$CONNECT_SAMPLES" \
    >>"$WORK/latency.jsonl"
done

: >"$WORK/throughput.jsonl"
for ((i = 1; i <= THROUGHPUT_REPEATS; i++)); do
  run_pinned "$LOADGEN_CPUSET" "$LOADGEN_GOMAXPROCS" "$LOADGEN" \
    -mode throughput -socks "127.0.0.1:$traffic_port" \
    -bytes "$THROUGHPUT_BYTES" -warmup-bytes "$WARMUP_BYTES" \
    >>"$WORK/throughput.jsonl"
done

stop_xray "$XRAY_PID"
XRAY_PID=""

if ((DIRECT_REPEATS > 0)); then
  echo "[baseline] running direct in-process baseline for reference..." >&2
  : >"$WORK/direct-throughput.jsonl"
  for ((i = 1; i <= DIRECT_REPEATS; i++)); do
    run_pinned "$LOADGEN_CPUSET" "$LOADGEN_GOMAXPROCS" "$LOADGEN" \
      -mode throughput -bytes "$THROUGHPUT_BYTES" -warmup-bytes "$WARMUP_BYTES" \
      >>"$WORK/direct-throughput.jsonl"
  done
  : >"$WORK/direct-latency.jsonl"
  for ((i = 1; i <= DIRECT_REPEATS; i++)); do
    run_pinned "$LOADGEN_CPUSET" "$LOADGEN_GOMAXPROCS" "$LOADGEN" \
      -mode latency -payload "$LATENCY_PAYLOAD" -requests "$LATENCY_REQUESTS" \
      -connect-samples "$CONNECT_SAMPLES" \
      >>"$WORK/direct-latency.jsonl"
  done
fi

python3 "$SCRIPT_DIR/summarize.py" \
  --out-dir "$OUT_DIR" \
  --work-dir "$WORK" \
  --repo-root "$REPO_ROOT" \
  --xray-bin "$XRAY_BIN" \
  --orig-size "$ORIG_SIZE" \
  --stripped-size "$STRIPPED_SIZE" \
  --xray-sha256 "$XRAY_SHA256" \
  --xray-version "$XRAY_VERSION" \
  --cpuset-micro "$MICRO_CPUSET" \
  --cpuset-xray "$XRAY_CPUSET" \
  --cpuset-loadgen "$LOADGEN_CPUSET" \
  --gomaxprocs-micro "$MICRO_GOMAXPROCS" \
  --gomaxprocs-xray "$XRAY_GOMAXPROCS" \
  --gomaxprocs-loadgen "$LOADGEN_GOMAXPROCS" \
  --lifecycle-repeats "$LIFECYCLE_REPEATS" \
  --throughput-repeats "$THROUGHPUT_REPEATS" \
  --latency-repeats "$LATENCY_REPEATS" \
  --direct-repeats "$DIRECT_REPEATS" \
  --idle-wait-ms "$IDLE_WAIT_MS" \
  --throughput-bytes "$THROUGHPUT_BYTES" \
  --warmup-bytes "$WARMUP_BYTES" \
  --latency-requests "$LATENCY_REQUESTS" \
  --latency-payload "$LATENCY_PAYLOAD" \
  --connect-samples "$CONNECT_SAMPLES" \
  --microbench-ran "$RUN_MICROBENCH"
