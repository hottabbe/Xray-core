#!/usr/bin/env python3
"""Compare Go tools/bench microbenchmarks with xrustcore-bench JSON.

Only overlapping scenarios are compared; Go-only and Rust-only entries are
listed separately so non-comparable measurements stay visible.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Go benchmark name -> Rust benchmark name.
DIRECT = {
    "BenchmarkBufferWriteRead/8192B": "BufferWriteRead/8192B",
    "BenchmarkBufferWriteRead/65536B": "BufferWriteRead/65536B",
    "BenchmarkMultiBufferCopy/8192B": "MultiBufferCopy/8192B",
    "BenchmarkMultiBufferCopy/65536B": "MultiBufferCopy/65536B",
    "BenchmarkMultiBufferLifecycle/8192B": "MultiBufferLifecycle/8192B",
    "BenchmarkMultiBufferLifecycle/65536B": "MultiBufferLifecycle/65536B",
    "BenchmarkBufCopy/8192B": "BufCopy/8192B",
    "BenchmarkBufCopy/65536B": "BufCopy/65536B",
    "BenchmarkConfigLoadJSON": "ConfigLoadJSON",
    "BenchmarkConfigDecodeJSON": "ConfigDecodeJSON",
    "BenchmarkVMessRequestHeaderRoundTrip": "VMess/RequestHeaderRoundTrip",
    "BenchmarkVMessAEADChunkWrite/AES128GCM/8192B": "VMess/AEADChunkWrite/AES128GCM/8192B",
    "BenchmarkVMessAEADChunkWrite/AES128GCM/65536B": "VMess/AEADChunkWrite/AES128GCM/65536B",
    "BenchmarkVMessAEADChunkWrite/ChaCha20Poly1305/8192B": "VMess/AEADChunkWrite/ChaCha20Poly1305/8192B",
    "BenchmarkVMessAEADChunkWrite/ChaCha20Poly1305/65536B": "VMess/AEADChunkWrite/ChaCha20Poly1305/65536B",
    "BenchmarkVMessAuthHelpers/Authenticate64B": "VMess/AuthHelpers/Authenticate64B",
    "BenchmarkVMessAuthHelpers/GenerateChacha20Poly1305Key": "VMess/AuthHelpers/GenerateChacha20Poly1305Key",
    "BenchmarkVMessAuthHelpers/ShakeSizeParserRoundTrip": "VMess/AuthHelpers/ShakeSizeParserRoundTrip",
    "BenchmarkVLESSRequestHeader/TCPDomain/Encode": "VLESS/RequestHeader/TCPDomain/Encode",
    "BenchmarkVLESSRequestHeader/TCPDomain/Decode": "VLESS/RequestHeader/TCPDomain/Decode",
    "BenchmarkVLESSRequestHeader/TCPIPv4/Encode": "VLESS/RequestHeader/TCPIPv4/Encode",
    "BenchmarkVLESSRequestHeader/TCPIPv4/Decode": "VLESS/RequestHeader/TCPIPv4/Decode",
    "BenchmarkVLESSRequestHeader/UDPDomain/Encode": "VLESS/RequestHeader/UDPDomain/Encode",
    "BenchmarkVLESSRequestHeader/UDPDomain/Decode": "VLESS/RequestHeader/UDPDomain/Decode",
    "BenchmarkVLESSRequestHeader/TCPDomainVision/Encode": "VLESS/RequestHeader/TCPDomainVision/Encode",
    "BenchmarkVLESSRequestHeader/TCPDomainVision/Decode": "VLESS/RequestHeader/TCPDomainVision/Decode",
    "BenchmarkVLESSResponseHeader/Encode": "VLESS/ResponseHeader/Encode",
    "BenchmarkVLESSResponseHeader/Decode": "VLESS/ResponseHeader/Decode",
    "BenchmarkVLESSUUID/ParseString": "VLESS/UUID/ParseString",
    "BenchmarkVLESSUUID/String": "VLESS/UUID/String",
    "BenchmarkVLESSUDPFraming/LengthPacketWriter/1200B": "VLESS/UDPFraming/Encode/1200B",
    "BenchmarkVLESSUDPFraming/LengthPacketWriter/8190B": "VLESS/UDPFraming/Encode/8190B",
    "BenchmarkVLESSUDPFraming/LengthPacketReader/1200B": "VLESS/UDPFraming/Decode/1200B",
    "BenchmarkVLESSUDPFraming/LengthPacketReader/8190B": "VLESS/UDPFraming/Decode/8190B",
    # Rust has one geodata matcher; compare with Go's MPH MatchAny path and
    # mark the name clearly in the table.
    "BenchmarkStrMatcherMatch/MPH/MatchAny/DomainHit": "StrMatcher/GeoSite/Contains/DomainHit",
    "BenchmarkStrMatcherMatch/MPH/MatchAny/FullHit": "StrMatcher/GeoSite/Contains/FullHit",
    "BenchmarkStrMatcherMatch/MPH/MatchAny/SubstrHit": "StrMatcher/GeoSite/Contains/SubstrHit",
    "BenchmarkStrMatcherMatch/MPH/MatchAny/Miss": "StrMatcher/GeoSite/Contains/Miss",
}

LABELS = {
    "StrMatcher/GeoSite/Contains/DomainHit": "StrMatcher MatchAny DomainHit (Go MPH)",
    "StrMatcher/GeoSite/Contains/FullHit": "StrMatcher MatchAny FullHit (Go MPH)",
    "StrMatcher/GeoSite/Contains/SubstrHit": "StrMatcher MatchAny SubstrHit (Go MPH)",
    "StrMatcher/GeoSite/Contains/Miss": "StrMatcher MatchAny Miss (Go MPH)",
}


def parse_go(path: Path) -> dict[str, dict]:
    entries: dict[str, dict] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line.startswith("Benchmark"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[0]
        entry: dict = {}
        index = 2
        while index + 1 < len(parts):
            try:
                value = float(parts[index].replace(",", ""))
            except ValueError:
                break
            unit = parts[index + 1]
            if unit == "ns/op":
                entry["ns_per_op"] = value
            elif unit == "MB/s":
                entry["mb_per_sec"] = value
            elif unit == "B/op":
                entry["bytes_per_op"] = value
            elif unit == "allocs/op":
                entry["allocs_per_op"] = value
            index += 2
        entries[name] = entry
    return entries


def main() -> int:
    if len(sys.argv) != 5:
        print(
            "usage: compare-bench.py GO_TXT RUST_JSON OUT_JSON OUT_TXT",
            file=sys.stderr,
        )
        return 2
    go_path, rust_path, out_json, out_txt = (Path(arg) for arg in sys.argv[1:])
    go = parse_go(go_path)
    rust_doc = json.loads(rust_path.read_text(encoding="utf-8"))
    rust = {entry["name"]: entry for entry in rust_doc["benchmarks"]}

    rows = []
    matched_go = set()
    matched_rust = set()
    for go_name, rust_name in DIRECT.items():
        go_entry = go.get(go_name)
        rust_entry = rust.get(rust_name)
        if not go_entry or not rust_entry:
            continue
        matched_go.add(go_name)
        matched_rust.add(rust_name)
        go_ns = go_entry.get("ns_per_op")
        rust_ns = rust_entry.get("ns_per_op", {}).get("median")
        if go_ns is None or rust_ns is None or rust_ns <= 0:
            continue
        row = {
            "go_benchmark": go_name,
            "rust_benchmark": rust_name,
            "label": LABELS.get(rust_name, rust_name),
            "go_ns_per_op": go_ns,
            "rust_ns_per_op": rust_ns,
            "rust_mean_ns_per_op": rust_entry["ns_per_op"].get("mean"),
            "speedup_go_over_rust": round(go_ns / rust_ns, 3),
            "go_mb_per_sec": go_entry.get("mb_per_sec"),
            "rust_mb_per_sec": rust_entry.get("mb_per_sec"),
            "go_bytes_per_op": go_entry.get("bytes_per_op"),
            "go_allocs_per_op": go_entry.get("allocs_per_op"),
            "rust_iterations": rust_entry.get("iterations"),
            "rust_samples": rust_entry.get("samples"),
        }
        rows.append(row)

    document = {
        "schema": "xrustcore-m10-rust-vs-go-v1",
        "notes": [
            "speedup_go_over_rust = go_ns_per_op / rust_ns_per_op; >1 means Rust took less wall time",
            "Go numbers include Go runtime/allocator overhead; Rust numbers use release build with warmup and median of samples",
            "Go-only scenarios are not compared (see go_only); Rust-only scenarios are listed in rust_only",
            "BufCopy: Go bytes.Reader vs Rust always-ready async reader/writer",
            "StrMatcher rows compare Rust HashSet matcher with Go MPH MatchAny",
        ],
        "rows": rows,
        "go_only": sorted(set(go) - matched_go),
        "rust_only": sorted(set(rust) - matched_rust),
    }
    out_json.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")

    # Filter out tallies/aggregate lines.
    lines = [
        "scenario\tgo_ns/op\trust_ns/op\tspeedup(go/rust)\tgo_MB/s\trust_MB/s\tgo_B/op\tgo_allocs/op"
    ]
    for row in rows:
        def fmt(value, digits=2):
            if value is None:
                return "-"
            return f"{value:.{digits}f}"

        lines.append(
            "\t".join(
                [
                    row["label"],
                    fmt(row["go_ns_per_op"]),
                    fmt(row["rust_ns_per_op"]),
                    fmt(row["speedup_go_over_rust"]),
                    fmt(row["go_mb_per_sec"], 1),
                    fmt(row["rust_mb_per_sec"], 1),
                    fmt(row["go_bytes_per_op"], 0),
                    fmt(row["go_allocs_per_op"], 1),
                ]
            )
        )
    out_txt.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(
        f"compared {len(rows)} scenarios "
        f"(go-only={len(document['go_only'])}, rust-only={len(document['rust_only'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
