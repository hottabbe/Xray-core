#!/usr/bin/env bash
# M10 Rust microbenchmarks (release) + optional Go microbenchmark rerun and diff.
#
# Outputs in OUT_DIR (default testdata/bench):
#   rust-bench.json   structured results (samples, medians, RSS, environment)
#   rust-bench.txt    tab-separated table
#   rust-vs-go.json / rust-vs-go.txt   comparison against go-baseline-m10.txt
#
# Loopback only; no external network. Temporary build target stays outside the
# repository unless CARGO_TARGET_DIR is overridden.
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
SAMPLES="${BENCH_SAMPLES:-5}"
TARGET_MS="${BENCH_TARGET_MS:-25}"
SCALE="${BENCH_SCALE:-1}"
CPUSET="${BENCH_CPUSET:-0}"

if [[ "${RUN_GO:-0}" == 1 ]]; then
  echo "[bench-rust] running Go microbenchmarks..." >&2
  (
    cd "$ROOT/tools/bench"
    if command -v taskset >/dev/null 2>&1 && [[ -n "$CPUSET" ]]; then
      GOMAXPROCS=1 taskset -c "$CPUSET" go test -run '^$' -bench . -benchmem -count=1 ./...
    else
      GOMAXPROCS=1 go test -run '^$' -bench . -benchmem -count=1 ./...
    fi
  ) >"$OUT_DIR/go-baseline-m10.txt" 2>&1
fi

echo "[bench-rust] building release xrustcore-bench..." >&2
(
  cd "$ROOT/rust"
  cargo build --locked --release -p xrustcore-bench --bin xrustcore-bench
)
BIN="$CARGO_TARGET_DIR/release/xrustcore-bench"

echo "[bench-rust] measuring (samples=$SAMPLES target_ms=$TARGET_MS scale=$SCALE)..." >&2
if command -v taskset >/dev/null 2>&1 && [[ -n "$CPUSET" ]]; then
  taskset -c "$CPUSET" "$BIN" \
    --samples "$SAMPLES" --target-ms "$TARGET_MS" --scale "$SCALE" \
    --json "$OUT_DIR/rust-bench.json" --text "$OUT_DIR/rust-bench.txt"
else
  "$BIN" \
    --samples "$SAMPLES" --target-ms "$TARGET_MS" --scale "$SCALE" \
    --json "$OUT_DIR/rust-bench.json" --text "$OUT_DIR/rust-bench.txt"
fi

if [[ -f "$OUT_DIR/go-baseline-m10.txt" ]]; then
  python3 "$ROOT/scripts/compare-bench.py" \
    "$OUT_DIR/go-baseline-m10.txt" \
    "$OUT_DIR/rust-bench.json" \
    "$OUT_DIR/rust-vs-go.json" \
    "$OUT_DIR/rust-vs-go.txt"
fi
