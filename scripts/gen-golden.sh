#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export TMPDIR=${TMPDIR:-/root/tmp}
export GOTMPDIR=${GOTMPDIR:-$TMPDIR/go}
mkdir -p "$GOTMPDIR"

if [ -n "${XRAY_BIN:-}" ]; then
    binary=$(command -v -- "$XRAY_BIN") || { printf 'unsupported XRAY_BIN: %s\n' "$XRAY_BIN" >&2; exit 2; }
    case "$binary" in
        /*) ;;
        *) binary="$PWD/$binary" ;;
    esac
elif [ -x /root/tmp/xray-hray ]; then
    binary=/root/tmp/xray-hray
else
    scratch=$(mktemp -d "$TMPDIR/xray-oracle.XXXXXXXX")
    trap 'rm -f -- "$scratch/xray"; rmdir -- "$scratch"' EXIT
    binary=$scratch/xray
    CGO_ENABLED=0 go -C "$root" build -trimpath -buildvcs=false -o "$binary" ./main
fi

go -C "$root/tools/oracle" run ./cmd/xray-oracle generate -root "$root" -xray "$binary"
