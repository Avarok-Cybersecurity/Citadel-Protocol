#!/usr/bin/env python3
"""Compares a commit's benchmark results with a base commit's, on the same runner only.

Reads bench/history.jsonl (one JSON object per line: suite, case, p50, p99, p999, unit, commit,
runner, load, ts), as the regression benches append it. For each (suite, case) the head commit
recorded on RUNNER, the newest head entry is compared with the newest entry of the base commit on
the same runner. Numbers from another runner are never compared: a different machine is not a
regression.

Without --base, the base is the newest earlier commit with entries for that (suite, case) on the
runner (the previous nightly run).

A regression is a rise past the suite's limit, read from LIMITS, or for a throughput suite a fall.
The sign-in suite also fails on a p50 that halves: a hash that gets much cheaper is a weakened hash,
not an optimisation (sign_in_cost.rs holds the parameters; this catches what they cannot).

Usage: bench_compare.py --history <jsonl> --runner <name> --head <commit> [--base <commit>]
Exit 1 on any regression, 2 when the head has no entries on the runner.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass

# suite -> (p50 limit, p99 limit) as fractions; None skips that percentile.
LIMITS: dict[str, tuple[float | None, float | None]] = {
    "b2_throughput": (0.10, None),
    "b2_rtt": (0.10, 0.20),
    "b3_connect": (0.15, 0.15),
    "b4_rekey": (0.15, 0.15),
    "b5_sign_in": (0.15, 0.15),
    "b6_wasm": (0.15, 0.15),
    "b6_size": (0.02, None),
}
HIGHER_IS_BETTER = {"b2_throughput"}
COST_FLOOR_SUITES = {"b5_sign_in"}
COST_FLOOR_DROP = 0.50


@dataclass(frozen=True)
class Entry:
    suite: str
    case: str
    p50: float
    p99: float
    commit: str
    runner: str
    load: float
    ts: int


def load(path: str) -> list[Entry]:
    entries = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                o = json.loads(line)
                entries.append(Entry(o["suite"], o["case"], float(o["p50"]), float(o["p99"]),
                                     o["commit"], o["runner"], float(o["load"]), int(o["ts"])))
            except (KeyError, ValueError, TypeError) as e:
                raise SystemExit(f"{path}:{n}: not a history entry ({e})")
    return entries


def change(base: float, head: float, higher_is_better: bool) -> float:
    """Fractional change in the bad direction (positive = worse)."""
    if base == 0:
        return 0.0
    return (base - head) / base if higher_is_better else (head - base) / base


def compare(entries: list[Entry], runner: str, head: str, base: str | None) -> tuple[list[str], list[str]]:
    on_runner = [e for e in entries if e.runner == runner]
    heads = {}
    for e in on_runner:
        if e.commit == head and ((e.suite, e.case) not in heads or e.ts > heads[(e.suite, e.case)].ts):
            heads[(e.suite, e.case)] = e
    lines, failures = [], []
    for key, h in sorted(heads.items()):
        candidates = [e for e in on_runner if (e.suite, e.case) == key and e.commit != head
                      and (e.commit == base if base else e.ts < h.ts)]
        if not candidates:
            lines.append(f"{key[0]}/{key[1]}: no base on {runner} (head p50 {h.p50:g})")
            continue
        b = max(candidates, key=lambda e: e.ts)
        limits = LIMITS.get(h.suite)
        if limits is None:
            raise SystemExit(f"suite {h.suite} has no limits in LIMITS")
        better = h.suite in HIGHER_IS_BETTER
        verdicts = []
        for name, limit, bv, hv in (("p50", limits[0], b.p50, h.p50), ("p99", limits[1], b.p99, h.p99)):
            if limit is None:
                continue
            c = change(bv, hv, better)
            bad = c > limit
            verdicts.append(f"{name} {bv:g} -> {hv:g} ({c:+.1%} worse, limit {limit:.0%}){' REGRESSED' if bad else ''}")
            if bad:
                failures.append(f"{key[0]}/{key[1]} {name}")
        if h.suite in COST_FLOOR_SUITES and h.p50 < b.p50 * (1 - COST_FLOOR_DROP):
            verdicts.append(f"p50 fell below half the base: a weakened hash, not a speed-up")
            failures.append(f"{key[0]}/{key[1]} cost floor")
        lines.append(f"{key[0]}/{key[1]} vs {b.commit[:9]} (load {b.load:g} -> {h.load:g}): " + "; ".join(verdicts))
    return lines, failures


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--history", required=True)
    ap.add_argument("--runner", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--base")
    a = ap.parse_args()
    lines, failures = compare(load(a.history), a.runner, a.head, a.base)
    if not lines:
        print(f"no entries for {a.head} on {a.runner}", file=sys.stderr)
        return 2
    print("\n".join(lines))
    if failures:
        print(f"REGRESSED: {', '.join(failures)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
