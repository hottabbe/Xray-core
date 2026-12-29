#!/usr/bin/env python3
"""Aggregate raw M0 Go baseline files into go-baseline.json/baseline-e2e.txt.

Uses only the Python standard library. Called by
tools/bench/scripts/run-baseline.sh.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
from pathlib import Path


def capture(cmd, cwd=None, timeout=10):
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def summary(values, digits=4):
    vals = [float(v) for v in values]
    if not vals:
        return None
    ordered = sorted(vals)
    n = len(ordered)
    return {
        "count": n,
        "min": round(ordered[0], digits),
        "median": round(statistics.median(ordered), digits),
        "mean": round(sum(ordered) / n, digits),
        "max": round(ordered[-1], digits),
        "values": [round(v, digits) for v in vals],
    }


def read_jsonl(path: Path):
    if not path.exists():
        return []
    out = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path}:{lineno}: invalid JSON: {exc}") from exc
    return out


def read_lifecycle(path: Path):
    if not path.exists():
        return []
    rows = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for line in lines[1:]:
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) != 6:
            raise SystemExit(f"{path}: malformed lifecycle row: {line!r}")
        sample, startup_ns, stop_ns, rss_kb, vmhwm_kb, threads = cols
        rows.append(
            {
                "sample": int(sample),
                "startup_ns": int(startup_ns),
                "stop_ns": int(stop_ns),
                "rss_kb": int(rss_kb),
                "vmhwm_kb": int(vmhwm_kb),
                "threads": int(threads),
            }
        )
    return rows


def parse_go_bench(path: Path):
    if not path.exists():
        return []
    entries = []
    unit_map = {
        "ns/op": "ns_per_op",
        "MB/s": "mb_per_sec",
        "B/op": "bytes_per_op",
        "allocs/op": "allocs_per_op",
    }
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped.startswith("Benchmark"):
            continue
        parts = stripped.split()
        if len(parts) < 4:
            continue
        name = parts[0]
        entry = {"name": name, "raw": stripped}
        i = 2  # parts[1] is the iteration count
        extra = {}
        while i + 1 < len(parts):
            try:
                value = float(parts[i].replace(",", ""))
            except ValueError:
                break
            unit = parts[i + 1]
            key = unit_map.get(unit)
            if key:
                entry[key] = value
            else:
                extra[unit] = value
            i += 2
        if extra:
            entry["extra_metrics"] = extra
        entries.append(entry)
    return entries


def summarize_throughput(runs):
    if not runs:
        return None
    return {
        "runs": runs,
        "mb_per_sec": summary([r["mb_per_sec"] for r in runs]),
        "mbit_per_sec": summary([r["mbit_per_sec"] for r in runs]),
        "elapsed_ns": summary([r["elapsed_ns"] for r in runs], digits=0),
    }


def summarize_latency(runs):
    if not runs:
        return None
    keys = ["mean_us", "min_us", "p50_us", "p90_us", "p95_us", "p99_us", "max_us"]
    req = {}
    con = {}
    for key in keys:
        req[key] = summary([r["request_latency_us"][key] for r in runs])
        con[key] = summary([r["connect_latency_us"][key] for r in runs])
    return {
        "runs": runs,
        "request_latency_us": req,
        "connect_latency_us": con,
    }


def collect_environment(args):
    lscpu_text = capture(["lscpu"]) or ""
    lscpu = {}
    for line in lscpu_text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            lscpu[key.strip()] = value.strip()

    os_release = None
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_release = line.split("=", 1)[1].strip().strip('"')
                break
    except OSError:
        pass

    mem_total_kb = None
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    mem_total_kb = int(line.split()[1])
                    break
    except OSError:
        pass

    loadavg = None
    try:
        loadavg = Path("/proc/loadavg").read_text(encoding="utf-8").strip()
    except OSError:
        pass

    nproc = capture(["nproc"])
    nproc_all = capture(["nproc", "--all"])

    return {
        "captured_at_utc": _dt.datetime.now(_dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "hostname": socket.gethostname(),
        "kernel": platform.release(),
        "uname": capture(["uname", "-a"]) or platform.platform(),
        "os_pretty_name": os_release,
        "nproc": int(nproc) if nproc and nproc.isdigit() else nproc,
        "nproc_all": int(nproc_all) if nproc_all and nproc_all.isdigit() else nproc_all,
        "cpu": {
            "architecture": lscpu.get("Architecture"),
            "model_name": lscpu.get("Model name"),
            "cpus": lscpu.get("CPU(s)"),
            "online_cpus_list": lscpu.get("On-line CPU(s) list"),
            "threads_per_core": lscpu.get("Thread(s) per core"),
            "cores_per_socket": lscpu.get("Core(s) per socket"),
            "sockets": lscpu.get("Socket(s)"),
            "hypervisor_vendor": lscpu.get("Hypervisor vendor"),
            "virtualization_type": lscpu.get("Virtualization type"),
        },
        "memory_total_kb": mem_total_kb,
        "loadavg_at_start": loadavg,
        "go_version": capture(["go", "version"]),
        "rustc_version": capture(["rustc", "--version"]),
        "cargo_version": capture(["cargo", "--version"]),
        "python_version": sys.version.split()[0],
        "taskset_available": shutil.which("taskset") is not None,
        "strip_available": shutil.which("strip") is not None,
        "repo_root": args.repo_root,
        "git_branch": capture(["git", "-C", args.repo_root, "rev-parse", "--abbrev-ref", "HEAD"]),
        "git_head": capture(["git", "-C", args.repo_root, "rev-parse", "HEAD"]),
    }


def format_stats_line(label, stat, unit):
    if not stat:
        return f"{label}: n/a"
    return (
        f"{label}: median={stat['median']} {unit} "
        f"(min={stat['min']}, mean={stat['mean']}, max={stat['max']}, n={stat['count']})"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--xray-bin", required=True)
    parser.add_argument("--orig-size", type=int, required=True)
    parser.add_argument("--stripped-size", type=int, required=True)
    parser.add_argument("--xray-sha256", required=True)
    parser.add_argument("--xray-version", default="")
    parser.add_argument("--cpuset-micro", required=True)
    parser.add_argument("--cpuset-xray", required=True)
    parser.add_argument("--cpuset-loadgen", required=True)
    parser.add_argument("--gomaxprocs-micro", required=True)
    parser.add_argument("--gomaxprocs-xray", required=True)
    parser.add_argument("--gomaxprocs-loadgen", required=True)
    parser.add_argument("--lifecycle-repeats", type=int, required=True)
    parser.add_argument("--throughput-repeats", type=int, required=True)
    parser.add_argument("--latency-repeats", type=int, required=True)
    parser.add_argument("--direct-repeats", type=int, required=True)
    parser.add_argument("--idle-wait-ms", type=int, required=True)
    parser.add_argument("--throughput-bytes", type=int, required=True)
    parser.add_argument("--warmup-bytes", type=int, required=True)
    parser.add_argument("--latency-requests", type=int, required=True)
    parser.add_argument("--latency-payload", type=int, required=True)
    parser.add_argument("--connect-samples", type=int, required=True)
    parser.add_argument("--microbench-ran", type=int, required=True)
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    work_dir = Path(args.work_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    lifecycle_rows = read_lifecycle(work_dir / "lifecycle.tsv")
    for row in lifecycle_rows:
        row["startup_ms"] = round(row["startup_ns"] / 1e6, 3)
        row["stop_ms"] = round(row["stop_ns"] / 1e6, 3)
        row["rss_mib"] = round(row["rss_kb"] / 1024.0, 3)

    proxy_tp = read_jsonl(work_dir / "throughput.jsonl")
    proxy_lat = read_jsonl(work_dir / "latency.jsonl")
    direct_tp = read_jsonl(work_dir / "direct-throughput.jsonl")
    direct_lat = read_jsonl(work_dir / "direct-latency.jsonl")

    micro_entries = parse_go_bench(work_dir / "go-baseline.txt") if args.microbench_ran else []

    env = collect_environment(args)
    orig_size = args.orig_size
    stripped_size = args.stripped_size
    reduction = orig_size - stripped_size

    lifecycle = {
        "samples": lifecycle_rows,
        "startup_ms": summary([r["startup_ms"] for r in lifecycle_rows], digits=3),
        "stop_ms": summary([r["stop_ms"] for r in lifecycle_rows], digits=3),
        "idle_rss_kb": summary([r["rss_kb"] for r in lifecycle_rows], digits=1),
        "idle_rss_mib": summary([r["rss_mib"] for r in lifecycle_rows], digits=3),
        "idle_vmhwm_kb": summary([r["vmhwm_kb"] for r in lifecycle_rows], digits=1),
        "threads": summary([r["threads"] for r in lifecycle_rows], digits=1),
    }

    data = {
        "schema": "xrustcore-m0-go-baseline-v1",
        "environment": env,
        "binary": {
            "path": args.xray_bin,
            "sha256": args.xray_sha256,
            "version": args.xray_version,
            "size_bytes": orig_size,
            "size_mib": round(orig_size / (1024.0 * 1024.0), 3),
            "stripped_size_bytes": stripped_size,
            "stripped_size_mib": round(stripped_size / (1024.0 * 1024.0), 3),
            "stripped_reduction_bytes": reduction,
            "stripped_reduction_percent": round(reduction * 100.0 / orig_size, 2),
            "strip_method": "copy to temp dir + strip, original binary untouched",
        },
        "methodology": {
            "microbenchmarks": {
                "command": "go test -run '^$' -bench . -benchmem -count=1 ./...",
                "cpuset": args.cpuset_micro,
                "gomaxprocs": args.gomaxprocs_micro,
                "go_baseline_raw_file": "go-baseline.txt" if args.microbench_ran else None,
                "executed": bool(args.microbench_ran),
            },
            "lifecycle": {
                "description": (
                    "Single-instance startup (launch -> SOCKS port accepts TCP) and "
                    "idle shutdown (SIGTERM -> process exit) latency plus idle RSS "
                    "from /proc/<pid>/status after idle wait; one fresh port/config "
                    "per sample."
                ),
                "cpuset_xray": args.cpuset_xray,
                "gomaxprocs_xray": args.gomaxprocs_xray,
                "repeats": args.lifecycle_repeats,
                "idle_wait_ms": args.idle_wait_ms,
                "config": "minimal JSON: socks inbound 127.0.0.1:<port> -> freedom outbound, log access=none",
            },
            "traffic_smoke": {
                "description": (
                    "Loopback loadgen (local TCP echo server) -> SOCKS5 CONNECT -> "
                    "Xray socks inbound -> freedom outbound -> echo. Throughput is "
                    "one-way payload bytes / elapsed time for a concurrent write+echo "
                    "round trip; latency is 64B sequential echo RTT over one tunnel; "
                    "connect latency includes TCP+SOCKS5 greeting+CONNECT."
                ),
                "cpuset_xray": args.cpuset_xray,
                "gomaxprocs_xray": args.gomaxprocs_xray,
                "cpuset_loadgen_and_echo": args.cpuset_loadgen,
                "gomaxprocs_loadgen_and_echo": args.gomaxprocs_loadgen,
                "throughput_repeats": args.throughput_repeats,
                "latency_repeats": args.latency_repeats,
                "direct_inprocess_repeats": args.direct_repeats,
                "throughput_payload_bytes": args.throughput_bytes,
                "throughput_warmup_bytes": args.warmup_bytes,
                "latency_requests_per_run": args.latency_requests,
                "latency_payload_bytes": args.latency_payload,
                "connect_samples_per_run": args.connect_samples,
                "percentile_method": "nearest-rank",
            },
        },
        "microbenchmarks": micro_entries,
        "e2e": {
            "lifecycle": lifecycle,
            "throughput_socks_freedom": summarize_throughput(proxy_tp),
            "latency_socks_freedom": summarize_latency(proxy_lat),
            "throughput_direct_inprocess_baseline": summarize_throughput(direct_tp),
            "latency_direct_inprocess_baseline": summarize_latency(direct_lat),
        },
    }

    if not args.microbench_ran:
        data["methodology"]["microbenchmarks"]["note"] = (
            "microbenchmarks skipped (RUN_MICROBENCH=0); see previously committed go-baseline.txt if present"
        )

    json_path = out_dir / "go-baseline.json"
    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Human-readable raw e2e log.
    raw_lines = []
    raw_lines.append("XRustCore M0 Go baseline — raw end-to-end log")
    raw_lines.append(f"captured_at_utc: {env['captured_at_utc']}")
    raw_lines.append(f"xray_bin: {args.xray_bin}")
    raw_lines.append(f"xray_sha256: {args.xray_sha256}")
    raw_lines.append(f"xray_version: {args.xray_version}")
    raw_lines.append(
        f"binary_size_bytes: original={orig_size} stripped={stripped_size} "
        f"reduction={reduction} ({data['binary']['stripped_reduction_percent']}%)"
    )
    raw_lines.append("")
    raw_lines.append("[environment]")
    raw_lines.append(json.dumps(env, indent=2, ensure_ascii=False))
    raw_lines.append("")
    raw_lines.append("[lifecycle]")
    if (work_dir / "lifecycle.tsv").exists():
        raw_lines.append(
            (work_dir / "lifecycle.tsv").read_text(encoding="utf-8").rstrip("\n")
        )
    else:
        raw_lines.append("(no lifecycle samples)")
    for title, filename in [
        ("loadgen throughput via SOCKS5 -> freedom (raw JSON lines)", "throughput.jsonl"),
        ("loadgen latency via SOCKS5 -> freedom (raw JSON lines)", "latency.jsonl"),
        ("loadgen direct in-process throughput baseline (raw JSON lines)", "direct-throughput.jsonl"),
        ("loadgen direct in-process latency baseline (raw JSON lines)", "direct-latency.jsonl"),
    ]:
        raw_lines.append("")
        raw_lines.append(f"[{title}]")
        path = work_dir / filename
        if path.exists():
            raw_lines.append(path.read_text(encoding="utf-8").rstrip("\n"))
        else:
            raw_lines.append("(none)")
    e2e_path = out_dir / "baseline-e2e.txt"
    e2e_path.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")

    # Concise stdout summary.
    print(f"wrote {json_path}")
    print(f"wrote {e2e_path}")
    print(
        "binary: "
        f"{orig_size} -> {stripped_size} bytes "
        f"({data['binary']['stripped_reduction_percent']}% smaller)"
    )
    print(format_stats_line("startup", lifecycle["startup_ms"], "ms"))
    print(format_stats_line("stop", lifecycle["stop_ms"], "ms"))
    print(format_stats_line("idle RSS", lifecycle["idle_rss_mib"], "MiB"))
    if data["e2e"]["throughput_socks_freedom"]:
        print(
            format_stats_line(
                "throughput SOCKS->freedom",
                data["e2e"]["throughput_socks_freedom"]["mb_per_sec"],
                "MB/s one-way payload",
            )
        )
    if data["e2e"]["latency_socks_freedom"]:
        print(
            format_stats_line(
                "latency p50 (64B echo RTT)",
                data["e2e"]["latency_socks_freedom"]["request_latency_us"]["p50_us"],
                "us",
            )
        )
        print(
            format_stats_line(
                "latency p95 (64B echo RTT)",
                data["e2e"]["latency_socks_freedom"]["request_latency_us"]["p95_us"],
                "us",
            )
        )


if __name__ == "__main__":
    main()
