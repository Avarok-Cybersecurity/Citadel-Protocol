#!/usr/bin/env python3
"""Proves ci/consumer_gate.py can fail: citadel_io 0.14.0, the release that broke, must not build.

It is the package crates.io served, checked against its published checksum, put in the place of a
package of ours. The build must fail with cargo's own words for the fault, so that a network error or
a missing compiler does not pass for it.

Usage: consumer_gate_control.py <empty work dir>
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
import urllib.request
from pathlib import Path

import consumer_gate as gate

NAME, VERSION = "citadel_io", "0.14.0"
SHA256 = "ba8d5df76b0c84155f80b548a31c9574aa562e68848f81df9778e20651eb0856"
FAULT = "depends on crate `tokio"


def main() -> int:
    work = Path(sys.argv[1]).resolve()
    (work / "crates").mkdir(parents=True)
    request = urllib.request.Request(
        f"https://static.crates.io/crates/{NAME}/{NAME}-{VERSION}.crate", headers={"User-Agent": gate.USER_AGENT}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        package = response.read()
    if hashlib.sha256(package).hexdigest() != SHA256:
        print(f"::error::{NAME} {VERSION} is not the package crates.io published")
        return 1
    (work / "crates" / f"{NAME}-{VERSION}.crate").write_bytes(package)

    versions, patches = gate.packaged(work / "crates", work)
    gate.install("stable", None)
    project = gate.write_project(work, gate.Consumer(NAME, versions[NAME]), None, patches, 0)
    result = subprocess.run(
        ["cargo", "+stable", "build"], cwd=project, capture_output=True, text=True, check=False
    )
    if result.returncode == 0 or FAULT not in result.stderr:
        print(result.stderr)
        print(f"::error::{NAME} {VERSION} did not fail with '{FAULT}…'; the gate may no longer see such a fault")
        return 1
    print(f"OK: an empty project cannot build {NAME} {VERSION}, which is the fault the gate exists for")
    return 0


if __name__ == "__main__":
    sys.exit(main())
