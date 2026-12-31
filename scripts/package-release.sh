#!/usr/bin/env bash
# Build and package the XRustCore CLI for one Linux target.
set -euo pipefail

usage() {
    echo "Usage: $0 <linux-target> <new-output-directory>"
    echo "Targets: {x86_64,aarch64}-unknown-linux-{gnu,musl}"
}

if [[ $# == 1 && $1 == --help ]]; then
    usage
    exit 0
fi
if [[ $# != 2 ]]; then
    usage >&2
    exit 2
fi

target=$1
case "$target" in
    x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu|\
    x86_64-unknown-linux-musl|aarch64-unknown-linux-musl) ;;
    *)
        usage >&2
        exit 2
        ;;
esac

die() {
    echo "package-release: $*" >&2
    exit 1
}

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="$(realpath -m -- "$2")"
[[ ! -e "$out_dir" ]] || die "output directory already exists: $out_dir"
revision="$(git -C "$root" rev-parse HEAD)"
source_status="$(git -C "$root" status --porcelain --untracked-files=normal)"
mkdir -p -- "$(dirname "$out_dir")"
scratch="$(mktemp -d "$(dirname "$out_dir")/.xrustcore.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT

export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
cd "$root/rust"
host="$(rustc -vV | sed -n 's/^host: //p')"
if [[ "$target" == "${host%-*}-musl" ]]; then
    # cc-rs (ring) and rustc need the target compiler, not glibc headers.
    target_env="${target//-/_}"
    cc_var="CC_$target_env"
    linker_var="CARGO_TARGET_${target_env^^}_LINKER"
    export "$cc_var=${!cc_var:-musl-gcc}"
    export "$linker_var=${!linker_var:-musl-gcc}"
fi

cargo build --locked --release --target "$target" -p xrustcore-cli --bin xrustcore \
    --message-format=json-render-diagnostics >"$scratch/build.jsonl"
cargo metadata --locked --format-version 1 --filter-platform "$host" \
    --filter-platform "$target" >"$scratch/metadata.json"

package="$scratch/package"
mkdir -p "$package" "$scratch/output"
python3 "$root/scripts/release-notices.py" "$scratch/metadata.json" "$scratch/build.jsonl" \
    "$package" >"$scratch/cli"
mapfile -t cli <"$scratch/cli"
version="${cli[0]}"
binary="${cli[1]}"

elf_header="$(LC_ALL=C readelf -hW "$binary")"
case "$target" in
    x86_64-*) [[ "$elf_header" == *"Advanced Micro Devices X86-64"* ]] ;;
    aarch64-*) [[ "$elf_header" == *"AArch64"* ]] ;;
esac || die "binary architecture does not match $target"
program_headers="$(LC_ALL=C readelf -lW "$binary")"
dynamic="$(LC_ALL=C readelf -dW "$binary")"
case "$target" in
    *-musl)
        [[ "$program_headers" != *INTERP* && "$dynamic" != *'(NEEDED)'* ]] \
            || die "expected a static musl executable"
        ;;
    *-gnu)
        [[ "$program_headers" == *INTERP* && "$dynamic" == *'Shared library: [libc.so.6]'* ]] \
            || die "expected a dynamically linked glibc executable"
        ;;
esac

install -m 755 -- "$binary" "$package/xrustcore"
install -m 644 -- "$root/LICENSE" "$root/rust/README.md" "$package/"
mkdir -p "$package/licenses"
install -m 644 -- "$root/rust/LICENSE-Go" "$root/rust/LICENSE-Crates" "$package/licenses/"
rust_docs="$(rustc --print sysroot)/share/doc/rust"
mkdir -p "$package/licenses/rust-toolchain"
install -m 644 -- "$rust_docs/COPYRIGHT-library.html" "$package/licenses/rust-toolchain/"
cp -R -- "$rust_docs/licenses" "$package/licenses/rust-toolchain/"

{
    echo "Target: $target"
    rustc -vV
    echo "Source commit: $revision"
    if [[ -n "$source_status" ]]; then
        echo "Source tree: dirty (commit alone may not reproduce this build)"
    fi
} >"$package/BUILD-INFO.txt"

name="xrustcore-$version-$target"
mv -- "$package" "$scratch/$name"
(
    cd "$scratch/output"
    tar -czf "$name.tar.gz" -C "$scratch" "$name"
    sha256sum "$name.tar.gz" >SHA256SUMS
)
# Both files become visible together. A concurrent build cannot overwrite them.
mv -T --no-clobber -- "$scratch/output" "$out_dir"
[[ ! -e "$scratch/output" ]] || die "output directory already exists: $out_dir"
echo "$out_dir/$name.tar.gz"
