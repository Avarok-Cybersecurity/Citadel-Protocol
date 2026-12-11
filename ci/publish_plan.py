#!/usr/bin/env python3
"""Says which of this workspace's crates crates.io does not have at their committed version.

`cargo publish -p a -p b` orders them by dependency, builds each from its package and waits for the
index between uploads, but refuses a version that is already there. So a publish that stopped halfway
is finished by running it again with what this prints then.

It refuses to plan while a crate we depend on is in `[patch.crates-io]` and not on crates.io at all:
that patch reaches no consumer, so the dependency has to be published first.

Usage: publish_plan.py   (writes `packages=-p a -p b …` to $GITHUB_OUTPUT when that is set)
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import consumer_gate as gate


def missing(crates: dict[str, str], records: dict[str, list[dict] | None]) -> list[str]:
    """The crates whose version the index lacks. A yanked version is there: it cannot be uploaded again."""
    return [
        name for name, version in sorted(crates.items())
        if version not in {record["vers"] for record in records[name] or []}
    ]


def main() -> int:
    forks = gate.unpublished_forks()
    if forks:
        print(f"::error::publish these first; our crates depend on them: {', '.join(sorted(forks))}")
        return 1
    crates = gate.workspace_crates()
    records = {name: gate.index_records(name) for name in crates}
    plan = missing(crates, records)
    for name, version in sorted(crates.items()):
        on_index = "new name" if records[name] is None else gate.latest(records[name]) or "all yanked"
        print(f"{name:<22} {version:<9} crates.io: {on_index:<11} {'PUBLISH' if name in plan else 'already there'}")
    print(f"{len(plan)} of {len(crates)} crates to publish")
    if "GITHUB_OUTPUT" in os.environ:
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            output.write(f"packages={' '.join(f'-p {name}' for name in plan)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
