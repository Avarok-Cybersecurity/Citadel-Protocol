#!/usr/bin/env python3
"""Appends benchmark results produced outside a Rust bench (the wasm bench) to the history.

Each input line holds suite, case, p50, p99, p999 and unit; this adds the fields every history entry
carries (commit, runner, load, ts), the same ones citadel_sdk/benches/common/history.rs writes, and
appends to bench/history.jsonl. As there, nothing is stored unless BENCH_RUNNER names the machine.

Usage: bench_history.py append --lines <jsonl> [--history bench/history.jsonl]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

REQUIRED = ("suite", "case", "p50", "p99", "p999", "unit")


def load_average() -> float:
    return os.getloadavg()[0]


def commit() -> str:
    return os.environ.get("BENCH_COMMIT") or subprocess.run(
        ["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["append"])
    ap.add_argument("--lines", required=True)
    ap.add_argument("--history", default="bench/history.jsonl")
    a = ap.parse_args()
    runner = os.environ.get("BENCH_RUNNER")
    load, head, ts = load_average(), commit(), int(time.time())
    out = []
    with open(a.lines, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            entry = json.loads(line)
            missing = [k for k in REQUIRED if k not in entry]
            if missing:
                raise SystemExit(f"{a.lines}:{n}: missing {missing}")
            print(f"[{entry['suite']}/{entry['case']}] p50 {entry['p50']} p99 {entry['p99']} {entry['unit']} (load {load:.2f})")
            entry.update(commit=head, runner=runner, load=round(load, 2), ts=ts)
            out.append(json.dumps(entry, separators=(",", ":")))
    if not runner:
        print("(not recorded: set BENCH_RUNNER to store these in bench/history.jsonl)")
        return 0
    with open(a.history, "a", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
