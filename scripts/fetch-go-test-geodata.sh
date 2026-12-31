#!/usr/bin/env bash
# Fetch the same geodata variants as the upstream Go asset workflow.
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: $0 <asset-directory>" >&2
    exit 2
fi

base=https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT

fetch() {
    local remote=$1 name=$2 checksum digest
    checksum="$(curl -fsSL --retry 3 --max-time 120 "$base/$remote.dat.sha256sum")"
    read -r digest _ <<<"$checksum"
    if [[ ! "$digest" =~ ^[[:xdigit:]]{64}$ ]]; then
        echo "Invalid upstream SHA-256 for $remote.dat" >&2
        return 1
    fi
    curl -fsSL --retry 3 --max-time 120 "$base/$remote.dat" -o "$scratch/$name.dat"
    (
        cd "$scratch"
        printf '%s  %s\n' "$digest" "$name.dat" | sha256sum --check
    )
}

fetch geoip/geoip-lite geoip
fetch geosite/geosite geosite
mkdir -p -- "$1"
install -m 644 -- "$scratch/geoip.dat" "$scratch/geosite.dat" "$1/"
