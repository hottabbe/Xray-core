#!/usr/bin/env python3
"""Summarize loopback runtime e2e raw files produced by scripts/bench-runtime.sh."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
from pathlib import Path


def capture(cmd, cwd=None):
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=10)
    except Exception:
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


def summary(values, digits=4):
    vals = [float(v) for v in values]
    if not vals:
        return None
    ordered = sorted(vals)
    return {
        "count": len(ordered),
        "min": round(ordered[0], digits),
        "median": round(statistics.median(ordered), digits),
        "mean": round(sum(ordered) / len(ordered), digits),
        "max": round(ordered[-1], digits),
        "values": [round(v, digits) for v in vals],
    }


def read_jsonl(path: Path):
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def read_lifecycle(path: Path):
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines()[1:]:
        if not line.strip():
            continue
        sample, startup_ns, stop_ns, rss_kb, vmhwm_kb, threads = line.split("\t")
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


def environment(repo_root, bin_path, version):
    lscpu = capture(["lscpu"]) or ""
    cpu = {}
    for line in lscpu.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            cpu[key.strip()] = value.strip()
    os_release = None
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_release = line.split("=", 1)[1].strip().strip('"')
                break
    except OSError:
        pass
    mem_total = None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1])
                break
    except OSError:
        pass
    loadavg = None
    try:
        loadavg = Path("/proc/loadavg").read_text(encoding="utf-8").strip()
    except OSError:
        pass
    return {
        "captured_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hostname": socket.gethostname(),
        "kernel": platform.release(),
        "uname": capture(["uname", "-a"]) or platform.platform(),
        "os_pretty_name": os_release,
        "cpu": {
            "model_name": cpu.get("Model name"),
            "cpus": cpu.get("CPU(s)"),
            "online_cpus_list": cpu.get("On-line CPU(s) list"),
            "threads_per_core": cpu.get("Thread(s) per core"),
            "cores_per_socket": cpu.get("Core(s) per socket"),
            "hypervisor_vendor": cpu.get("Hypervisor vendor"),
        },
        "memory_total_kb": mem_total,
        "loadavg_at_start": loadavg,
        "rustc_version": capture(["rustc", "--version"]),
        "cargo_version": capture(["cargo", "--version"]),
        "python_version": platform.python_version(),
        "taskset_available": shutil.which("taskset") is not None,
        "strip_available": shutil.which("strip") is not None,
        "repo_root": str(repo_root),
        "git_branch": capture(["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"]),
        "git_head": capture(["git", "-C", str(repo_root), "rev-parse", "HEAD"]),
        "binary": bin_path,
        "binary_version": version,
    }


def summarize_latency(runs):
    if not runs:
        return None
    keys = ["mean_us", "min_us", "p50_us", "p90_us", "p95_us", "p99_us", "max_us"]
    return {
        "runs": runs,
        "request_latency_us": {
            key: summary([run["request_latency_us"][key] for run in runs]) for key in keys
        },
        "connect_latency_us": {
            key: summary([run["connect_latency_us"][key] for run in runs]) for key in keys
        },
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--bin", required=True)
    parser.add_argument("--orig-size", type=int, required=True)
    parser.add_argument("--stripped-size", type=int, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--version", default="")
    parser.add_argument("--cpuset-runtime", required=True)
    parser.add_argument("--cpuset-loadgen", required=True)
    parser.add_argument("--lifecycle-repeats", type=int, required=True)
    parser.add_argument("--throughput-repeats", type=int, required=True)
    parser.add_argument("--latency-repeats", type=int, required=True)
    parser.add_argument("--idle-wait-ms", type=int, required=True)
    parser.add_argument("--throughput-bytes", type=int, required=True)
    parser.add_argument("--warmup-bytes", type=int, required=True)
    parser.add_argument("--latency-requests", type=int, required=True)
    parser.add_argument("--latency-payload", type=int, required=True)
    parser.add_argument("--connect-samples", type=int, required=True)
    args = parser.parse_args()

    work = Path(args.work_dir)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    lifecycle_rows = read_lifecycle(work / "lifecycle.tsv")
    for row in lifecycle_rows:
        row["startup_ms"] = round(row["startup_ns"] / 1e6, 3)
        row["stop_ms"] = round(row["stop_ns"] / 1e6, 3)
        row["rss_mib"] = round(row["rss_kb"] / 1024.0, 3)
    throughput_runs = read_jsonl(work / "throughput.jsonl")
    latency_runs = read_jsonl(work / "latency.jsonl")

    env = environment(args.repo_root, args.bin, args.version)
    reduction = args.orig_size - args.stripped_size
    lifecycle = {
        "samples": lifecycle_rows,
        "startup_ms": summary([r["startup_ms"] for r in lifecycle_rows], 3),
        "stop_ms": summary([r["stop_ms"] for r in lifecycle_rows], 3),
        "idle_rss_kb": summary([r["rss_kb"] for r in lifecycle_rows], 1),
        "idle_rss_mib": summary([r["rss_mib"] for r in lifecycle_rows], 3),
        "idle_vmhwm_kb": summary([r["vmhwm_kb"] for r in lifecycle_rows], 1),
        "threads": summary([r["threads"] for r in lifecycle_rows], 1),
    }
    throughput = None
    if throughput_runs:
        throughput = {
            "runs": throughput_runs,
            "mb_per_sec": summary([r["mb_per_sec"] for r in throughput_runs]),
            "mbit_per_sec": summary([r["mbit_per_sec"] for r in throughput_runs]),
            "elapsed_ns": summary([r["elapsed_ns"] for r in throughput_runs], 0),
        }
    latency = summarize_latency(latency_runs)

    data = {
        "schema": f"xrustcore-m10-{args.prefix}-e2e-v1",
        "environment": env,
        "binary": {
            "path": args.bin,
            "sha256": args.sha256,
            "version": args.version,
            "size_bytes": args.orig_size,
            "size_mib": round(args.orig_size / (1024.0 * 1024.0), 3),
            "stripped_size_bytes": args.stripped_size,
            "stripped_size_mib": round(args.stripped_size / (1024.0 * 1024.0), 3),
            "stripped_reduction_bytes": reduction,
            "stripped_reduction_percent": round(reduction * 100.0 / args.orig_size, 2)
            if args.orig_size
            else 0.0,
        },
        "methodology": {
            "description": (
                "Go loadgen local TCP echo -> SOCKS5 CONNECT -> runtime socks inbound -> freedom "
                "outbound -> echo; loopback only. Throughput is one-way payload bytes / elapsed "
                "for a concurrent write+echo round trip; latency is 64B sequential echo RTT on "
                "one tunnel; connect includes TCP+SOCKS5 handshake."
            ),
            "cpuset_runtime": args.cpuset_runtime,
            "cpuset_loadgen_and_echo": args.cpuset_loadgen,
            "lifecycle_repeats": args.lifecycle_repeats,
            "throughput_repeats": args.throughput_repeats,
            "latency_repeats": args.latency_repeats,
            "idle_wait_ms": args.idle_wait_ms,
            "throughput_payload_bytes": args.throughput_bytes,
            "throughput_warmup_bytes": args.warmup_bytes,
            "latency_requests_per_run": args.latency_requests,
            "latency_payload_bytes": args.latency_payload,
            "connect_samples_per_run": args.connect_samples,
            "percentile_method": "nearest-rank",
        },
        "lifecycle": lifecycle,
        "throughput_socks_freedom": throughput,
        "latency_socks_freedom": latency,
    }
    json_path = out / f"{args.prefix}-e2e.json"
    json_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    raw_lines = [
        f"XRustCore M10 {args.prefix} e2e raw log",
        f"captured_at_utc: {env['captured_at_utc']}",
        f"binary: {args.bin}",
        f"sha256: {args.sha256}",
        f"size_bytes: original={args.orig_size} stripped={args.stripped_size}",
        "",
        "[environment]",
        json.dumps(env, indent=2),
        "",
        "[lifecycle]",
        (work / "lifecycle.tsv").read_text(encoding="utf-8").rstrip("\n"),
        "",
        "[throughput via SOCKS5 -> freedom]",
        (work / "throughput.jsonl").read_text(encoding="utf-8").rstrip("\n"),
        "",
        "[latency via SOCKS5 -> freedom]",
        (work / "latency.jsonl").read_text(encoding="utf-8").rstrip("\n"),
    ]
    (out / f"{args.prefix}-e2e.txt").write_text("\n".join(raw_lines) + "\n", encoding="utf-8")

    def stat_line(label, stat, unit):
        if not stat:
            return f"{label}: n/a"
        return (
            f"{label}: median={stat['median']} {unit} "
            f"(min={stat['min']}, mean={stat['mean']}, max={stat['max']}, n={stat['count']})"
        )

    summary_lines = [
        f"wrote {json_path}",
        f"binary: {args.orig_size} -> {args.stripped_size} bytes",
        stat_line("startup", lifecycle["startup_ms"], "ms"),
        stat_line("stop", lifecycle["stop_ms"], "ms"),
        stat_line("idle RSS", lifecycle["idle_rss_mib"], "MiB"),
        stat_line("throughput SOCKS->freedom", throughput["mb_per_sec"] if throughput else None, "MB/s"),
    ]
    if latency:
        summary_lines.append(
            stat_line("request p50", latency["request_latency_us"]["p50_us"], "us")
        )
        summary_lines.append(
            stat_line("request p99", latency["request_latency_us"]["p99_us"], "us")
        )
        summary_lines.append(
            stat_line("connect p50", latency["connect_latency_us"]["p50_us"], "us")
        )
    text = "\n".join(summary_lines) + "\n"
    (out / f"{args.prefix}-e2e-summary.txt").write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
