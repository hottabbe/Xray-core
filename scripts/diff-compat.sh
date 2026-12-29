#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    printf 'usage: %s <go-bin> <candidate-bin>\n' "$0" >&2
    exit 2
fi

resolve() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        */*) printf '%s/%s\n' "$PWD" "$1" ;;
        *)
            if [ -e "$1" ]; then
                printf '%s/%s\n' "$PWD" "$1"
            else
                resolved=$(command -v -- "$1") || return 1
                case "$resolved" in
                    /*) printf '%s\n' "$resolved" ;;
                    *) printf '%s/%s\n' "$PWD" "$resolved" ;;
                esac
            fi ;;
    esac
}

reference=$(resolve "$1") || { printf 'unsupported Go executable: %s\n' "$1" >&2; exit 2; }
candidate=$(resolve "$2") || { printf 'unsupported candidate executable: %s\n' "$2" >&2; exit 2; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export TMPDIR=${TMPDIR:-/root/tmp}
export GOTMPDIR=${GOTMPDIR:-$TMPDIR/go}
mkdir -p "$GOTMPDIR"

exec go -C "$root/tools/oracle" run ./cmd/xray-oracle diff -root "$root" -- "$reference" "$candidate"
