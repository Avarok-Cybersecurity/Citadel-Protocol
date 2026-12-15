#!/usr/bin/env python3
"""Holds the SDK's thread model per build, from cargo's resolved features (no compile).

- citadel_sdk with its default features is multi-threaded (citadel_link's `send` is on);
- the documented opt-out, `--no-default-features --features std,filesystem`, is single-threaded;
- a browser build (wasm32, `--no-default-features`, as every wasm job and consumer builds it) is
  single-threaded: the default never reaches it.

Usage: sdk_threading_gate.py <workspace root>
"""
from __future__ import annotations

import subprocess
import sys

CASES = [
    ("default features", [], True),
    ("opt-out (std, filesystem)", ["--no-default-features", "--features", "std,filesystem"], False),
    ("wasm32 browser build", ["--no-default-features", "--target", "wasm32-unknown-unknown"], False),
]


def multi_threaded(root: str, args: list[str]) -> bool:
    out = subprocess.run(
        ["cargo", "tree", "--locked", "-p", "citadel_sdk", "-e", "features", "-i", "citadel_link", *args],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout
    return 'citadel_link feature "send"' in out


def main() -> int:
    root = sys.argv[1]
    failures = []
    for name, args, expected in CASES:
        actual = multi_threaded(root, args)
        print(f"{name}: {'multi' if actual else 'single'}-threaded (expected {'multi' if expected else 'single'})")
        if actual != expected:
            failures.append(name)
    if failures:
        print(f"FAIL: wrong thread model for {', '.join(failures)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
