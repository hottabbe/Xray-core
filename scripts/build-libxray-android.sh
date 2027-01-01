#!/usr/bin/env bash
# Build the XRustCore libXray Android AAR (Java API + Rust JNI libraries).
#
# Usage:
#   scripts/build-libxray-android.sh [output.aar]
#
# Environment:
#   LIBXRAY_ABIS="arm64-v8a armeabi-v7a x86 x86_64"  (default: all four)
#   LIBXRAY_ANDROID_API=21                             (NDK API and AAR minSdk)
#   ANDROID_NDK_HOME / ANDROID_NDK_ROOT                 (auto-detected if unset)
#   CARGO_TARGET_DIR                                    (default: rust/target)
#
# The AAR intentionally contains no Go runtime: only the small Java API
# classes and jni/<abi>/libxrustcore_libxray.so built from the Rust crate.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_DIR="$ROOT/rust"
MANIFEST="$ROOT/rust/crates/xrustcore-libxray-ffi/AndroidManifest.xml"
JAVA_SRC="$ROOT/rust/crates/xrustcore-libxray-ffi/java"
OUT="${1:-${LIBXRAY_AAR:-$RUST_DIR/target/libxray-android/libXray.aar}}"
case "$OUT" in
    /*) ;;
    *) OUT="$PWD/$OUT" ;;
esac
ABIS="${LIBXRAY_ABIS:-arm64-v8a armeabi-v7a x86 x86_64}"
API_LEVEL="${LIBXRAY_ANDROID_API:-21}"
if [[ ! "$API_LEVEL" =~ ^[1-9][0-9]{1,2}$ ]] || (( API_LEVEL < 21 )); then
    echo "LIBXRAY_ANDROID_API must be an Android API level of at least 21" >&2
    exit 1
fi

if ! command -v cargo >/dev/null || ! command -v rustc >/dev/null; then
    echo "cargo/rustc are required" >&2
    exit 1
fi
if ! command -v javac >/dev/null || ! command -v jar >/dev/null; then
    echo "javac/jar are required" >&2
    exit 1
fi
if ! command -v python3 >/dev/null; then
    echo "python3 is required" >&2
    exit 1
fi

find_ndk() {
    local candidate sdk newest
    for candidate in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}"; do
        [ -n "$candidate" ] || continue
        if [ -d "$candidate/toolchains/llvm/prebuilt" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    for sdk in "${ANDROID_SDK_ROOT:-}" "${ANDROID_HOME:-}" /opt/android-sdk; do
        [ -n "$sdk" ] || continue
        newest="$(
            for candidate in "$sdk/ndk/"*; do
                if [ -d "$candidate/toolchains/llvm/prebuilt" ]; then
                    printf '%s\n' "$candidate"
                fi
            done | sort -V | tail -n 1
        )"
        if [ -n "$newest" ]; then
            printf '%s\n' "$newest"
            return 0
        fi
    done
    return 1
}
NDK="$(find_ndk || true)"
if [ -z "$NDK" ]; then
    echo "Android NDK not found; set ANDROID_NDK_HOME" >&2
    exit 1
fi
PREBUILT=""
for candidate in "$NDK"/toolchains/llvm/prebuilt/*; do
    [ -d "$candidate/bin" ] || continue
    PREBUILT="$candidate"
    break
done
if [ -z "$PREBUILT" ]; then
    echo "NDK LLVM prebuilt toolchain not found under $NDK" >&2
    exit 1
fi
TOOLCHAIN="$PREBUILT/bin"
AR="$TOOLCHAIN/llvm-ar"
if [ ! -x "$AR" ]; then
    AR="$(command -v llvm-ar || true)"
fi
if [ -z "$AR" ] || [ ! -x "$AR" ]; then
    echo "llvm-ar not found in NDK toolchain $TOOLCHAIN" >&2
    exit 1
fi

CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$RUST_DIR/target}"
export CARGO_TARGET_DIR CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
TMPDIR="${TMPDIR:-/tmp}"
export TMPDIR
WORK="$(mktemp -d "$TMPDIR/libxray-aar.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

build_abi() {
    local abi="$1" target="" clang_prefix="" env_target=""
    case "$abi" in
        arm64-v8a)
            target="aarch64-linux-android"
            clang_prefix="aarch64-linux-android${API_LEVEL}-clang"
            ;;
        armeabi-v7a)
            target="armv7-linux-androideabi"
            clang_prefix="armv7a-linux-androideabi${API_LEVEL}-clang"
            ;;
        x86)
            target="i686-linux-android"
            clang_prefix="i686-linux-android${API_LEVEL}-clang"
            ;;
        x86_64)
            target="x86_64-linux-android"
            clang_prefix="x86_64-linux-android${API_LEVEL}-clang"
            ;;
        *)
            echo "unsupported ABI: $abi (expected arm64-v8a armeabi-v7a x86 x86_64)" >&2
            return 1
            ;;
    esac
    local cc="$TOOLCHAIN/$clang_prefix"
    if [ ! -x "$cc" ]; then
        echo "NDK compiler not found: $cc" >&2
        return 1
    fi
    if command -v rustup >/dev/null 2>&1 &&
        ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
        echo "Rust target $target is not installed; run: rustup target add $target" >&2
        return 1
    fi
    env_target="$(printf '%s' "$target" | tr '.-' '__')"
    local upper
    upper="$(printf '%s' "$env_target" | tr '[:lower:]' '[:upper:]')"
    echo "[libxray-aar] building $abi ($target)"
    env \
        "CC_${target}=$cc" \
        "CC_${env_target}=$cc" \
        "AR_${target}=$AR" \
        "AR_${env_target}=$AR" \
        "CARGO_TARGET_${upper}_LINKER=$cc" \
        "CARGO_TARGET_${upper}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
        cargo build --locked --release --manifest-path "$RUST_DIR/Cargo.toml" \
        -p xrustcore-libxray-ffi --target "$target"
    local lib="$CARGO_TARGET_DIR/$target/release/libxrustcore_libxray.so"
    if [ ! -f "$lib" ]; then
        echo "built library not found: $lib" >&2
        return 1
    fi
    mkdir -p "$WORK/jni/$abi"
    cp "$lib" "$WORK/jni/$abi/libxrustcore_libxray.so"
}

for abi in $ABIS; do
    build_abi "$abi"
done

# Compile Java API classes (Java 8 bytecode works on Android API 21+).
mkdir -p "$WORK/classes" "$WORK/res"
javac --release 8 -Xlint:-options -d "$WORK/classes" \
    "$JAVA_SRC/libXray/DialerController.java" \
    "$JAVA_SRC/libXray/ProcessFinder.java" \
    "$JAVA_SRC/libXray/LibXray.java"
jar cf "$WORK/classes.jar" -C "$WORK/classes" .
rm -rf "$WORK/classes"
sed "s/android:minSdkVersion=\"21\"/android:minSdkVersion=\"$API_LEVEL\"/" \
    "$MANIFEST" > "$WORK/AndroidManifest.xml"
# Keep the JNI entry points and callback interfaces intact under R8/ProGuard.
cat > "$WORK/proguard.txt" <<'EOF'
-keep class libXray.** { *; }
EOF
: > "$WORK/R.txt"

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
python3 - "$OUT" "$WORK" <<'PY'
import os, sys, zipfile
out, work = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(work):
        dirs.sort()
        files.sort()
        for name in files:
            path = os.path.join(root, name)
            arc = os.path.relpath(path, work)
            if arc == "classes.jar":
                zf.write(path, arc, compress_type=zipfile.ZIP_STORED)
            else:
                zf.write(path, arc)
    zf.writestr("res/", b"")
PY
SHA="$(sha256sum "$OUT" | awk '{print $1}')"
SIZE="$(stat -c %s "$OUT")"
echo "[libxray-aar] $OUT"
echo "[libxray-aar] size=$SIZE sha256=$SHA"
