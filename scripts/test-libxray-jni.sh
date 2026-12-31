#!/usr/bin/env bash
# Build the host JNI library and run the Java smoke test against it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_DIR="$ROOT/rust"
FFI_DIR="$RUST_DIR/crates/xrustcore-libxray-ffi"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$RUST_DIR/target}"
TMPDIR="${TMPDIR:-/tmp}"
export CARGO_TARGET_DIR CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 TMPDIR
WORK="$(mktemp -d "$TMPDIR/libxray-jni.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

cargo build --locked --manifest-path "$RUST_DIR/Cargo.toml" -p xrustcore-libxray-ffi
mkdir -p "$WORK/classes"
javac --release 8 -Xlint:-options -d "$WORK/classes" \
    "$FFI_DIR/java/libXray/DialerController.java" \
    "$FFI_DIR/java/libXray/ProcessFinder.java" \
    "$FFI_DIR/java/libXray/LibXray.java" \
    "$FFI_DIR/tests/LibXraySmoke.java"
java -Djava.library.path="$CARGO_TARGET_DIR/debug" -cp "$WORK/classes" LibXraySmoke
