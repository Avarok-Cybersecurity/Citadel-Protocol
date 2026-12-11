#!/usr/bin/env python3
"""Fails when an empty project that depends on one of our crates, as published, does not build.

0.14.0 was published, and then stopped compiling for everyone without a change of ours: it named
tokio twice, for wasm under another name, and a tokio release made both resolve to one version.
Our own builds use the committed Cargo.lock and the workspace's `[patch]`; a consumer has neither.
So each crate gets a project of its own here: no source, no lock file, dependencies resolved now.

  consumer_gate.py packaged --crates <dir of .crate files>  what the next publish would upload
  consumer_gate.py published                                what crates.io serves today

Both take --work <dir>, --toolchain <rustup name | minimum> and optionally --target <triple>.
`minimum` is the `rust-version` the workspace states; the project then states it too, so that cargo
picks dependency releases that support it. ci/consumer/targets.toml says which crates a target gets.

`packaged` replaces our crates with the packages, which is what the index will serve. A dependency
the workspace patches to a git fork is taken from the fork only while crates.io lacks that crate
altogether; a patch of a crate that crates.io has reaches no consumer, so none is applied.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tarfile
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "ci" / "consumer" / "targets.toml"
INDEX = "https://index.crates.io"
USER_AGENT = "citadel-protocol-ci consumer gate (https://github.com/Avarok-Cybersecurity/Citadel-Protocol)"


@dataclass(frozen=True)
class Consumer:
    """One empty project: the crate it depends on, with these features."""

    crate: str
    version: str
    default_features: bool = True
    features: tuple[str, ...] = field(default=())


def index_path(name: str) -> str:
    """A crate's path in crates.io's sparse index."""
    lower = name.lower()
    if len(lower) <= 2:
        return f"{len(lower)}/{lower}"
    if len(lower) == 3:
        return f"3/{lower[0]}/{lower}"
    return f"{lower[:2]}/{lower[2:4]}/{lower}"


def latest(records: list[dict]) -> str | None:
    """The highest release a consumer can resolve: not yanked, not a pre-release."""
    usable = [r["vers"] for r in records if not r["yanked"] and "-" not in r["vers"]]
    return max(usable, key=lambda v: tuple(int(p) for p in v.split("+")[0].split(".")), default=None)


def manifest(consumer: Consumer, rust_version: str | None, patches: dict[str, dict]) -> str:
    """The project's whole Cargo.toml."""
    dependency = {"version": f"={consumer.version}", "default-features": consumer.default_features}
    if consumer.features:
        dependency["features"] = list(consumer.features)
    lines = ["[package]", 'name = "consumer"', 'version = "0.0.0"', 'edition = "2021"']
    if rust_version is not None:
        lines.append(f'rust-version = "{rust_version}"')
    # Resolver 3 is what makes cargo mind the rust-version, and the default of edition 2024.
    lines += ["", "[workspace]", 'resolver = "3"', "", "[dependencies]", f"{consumer.crate} = {inline(dependency)}"]
    if patches:
        lines += ["", "[patch.crates-io]", *(f"{name} = {inline(spec)}" for name, spec in sorted(patches.items()))]
    return "\n".join(lines) + "\n"


def inline(table: dict) -> str:
    """A TOML inline table; JSON writes strings, booleans and lists of strings as TOML does."""
    return "{ " + ", ".join(f"{key} = {json.dumps(value)}" for key, value in table.items()) + " }"


def consumers(versions: dict[str, str], target: str | None, config: dict) -> list[Consumer]:
    """Every crate natively; for a target, its list, which may build one crate several ways."""
    if target is None:
        return [Consumer(name, version) for name, version in sorted(versions.items())]
    if target not in config:
        raise ValueError(f"{TARGETS.name} says nothing about {target}")
    listed = config[target]["crate"]
    unknown = sorted({entry["name"] for entry in listed} - versions.keys() - set(config[target]["unsupported"]))
    silent = sorted(versions.keys() - {entry["name"] for entry in listed} - set(config[target]["unsupported"]))
    if unknown or silent:
        raise ValueError(f"{TARGETS.name}, {target}: not our crates {unknown}; neither listed nor unsupported {silent}")
    return [
        Consumer(e["name"], versions[e["name"]], e.get("default-features", True), tuple(e.get("features", ())))
        for e in listed
    ]


def index_records(name: str) -> list[dict] | None:
    """The index's records of a crate, or None when crates.io has no such crate."""
    request = urllib.request.Request(f"{INDEX}/{index_path(name)}", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return [json.loads(line) for line in response.read().decode().splitlines()]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def workspace_crates() -> dict[str, str]:
    """The crates this workspace publishes, and their versions."""
    metadata = json.loads(
        subprocess.check_output(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT)
    )
    return {p["name"]: p["version"] for p in metadata["packages"] if p["publish"] is None}


def packaged(crates: Path, work: Path) -> tuple[dict[str, str], dict[str, dict]]:
    """Unpacks every package; returns the versions, and the patches that stand in for the index."""
    versions, patches = {}, {}
    for archive in sorted(crates.glob("*.crate")):
        with tarfile.open(archive) as tar:
            tar.extractall(work / "packages", filter="data")
        folder = work / "packages" / archive.name.removesuffix(".crate")
        package = tomllib.loads((folder / "Cargo.toml").read_text())["package"]
        versions[package["name"]] = package["version"]
        patches[package["name"]] = {"path": str(folder)}
    return versions, patches


def unpublished_forks() -> dict[str, dict]:
    """The workspace's git patches of crates that crates.io does not have."""
    patched = tomllib.loads((ROOT / "Cargo.toml").read_text())["patch"]["crates-io"]
    return {name: spec for name, spec in patched.items() if index_records(name) is None}


def install(toolchain: str, target: str | None) -> None:
    """The compiler a consumer has, not rust-toolchain.toml's. On a developer's machine the installed
    one is used: updating `stable` there would change it for everything else."""
    if os.environ.get("CI") != "true":
        return
    command = ["rustup", "toolchain", "install", toolchain, "--profile", "minimal", "--no-self-update"]
    subprocess.run(command + (["--target", target] if target is not None else []), check=True)


def write_project(
    work: Path, consumer: Consumer, rust_version: str | None, patches: dict[str, dict], number: int
) -> Path:
    """An empty library that depends on the one crate."""
    project = work / f"{number:02}-{consumer.crate}"
    (project / "src").mkdir(parents=True)
    (project / "src" / "lib.rs").write_text("")
    (project / "Cargo.toml").write_text(manifest(consumer, rust_version, patches))
    return project


def build(consumer: Consumer, args: argparse.Namespace, patches: dict[str, dict], number: int) -> bool:
    """Builds one project from nothing but its manifest. Build output is shared, the lock file is not."""
    project = write_project(args.work, consumer, args.rust_version, patches, number)
    command = ["cargo", f"+{args.toolchain}", "build", "--target-dir", str(args.work / "target")]
    if args.target is not None:
        command += ["--target", args.target]
    print(f"::group::{consumer} on {args.toolchain}, {args.target or 'native'}", flush=True)
    result = subprocess.run(command, cwd=project, check=False)
    print("::endgroup::", flush=True)
    return result.returncode == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", choices=["packaged", "published"])
    parser.add_argument("--crates", type=Path)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--target")
    args = parser.parse_args()
    if (args.source == "packaged") != (args.crates is not None):
        parser.error("--crates is for packaged, and packaged needs it")
    args.work = args.work.resolve()
    if args.work.exists() and any(args.work.iterdir()):
        parser.error(f"{args.work} is not empty: a lock file or package left there would be used")

    args.rust_version = None
    if args.toolchain == "minimum":
        args.rust_version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["rust-version"]
        args.toolchain = args.rust_version

    ours = workspace_crates()
    if args.source == "packaged":
        versions, patches = packaged(args.crates, args.work)
        if versions != ours:
            print(f"::error::the packages are {versions}, and this workspace publishes {ours}")
            return 1
        forks = unpublished_forks()
        for name in forks:
            print(f"note: {name} is not on crates.io yet; built from the workspace's patch instead. Publish it first.")
        patches |= forks
    else:
        found = {name: index_records(name) for name in ours}
        for name in (n for n, records in found.items() if records is None):
            print(f"note: {name} has never been published; skipped")
        versions = {name: latest(records) for name, records in found.items() if records is not None}
        patches = {}
        withdrawn = sorted(name for name, version in versions.items() if version is None)
        if withdrawn:
            print(f"::error::every release is yanked, so nobody can depend on: {', '.join(withdrawn)}")
            return 1

    config = tomllib.loads(TARGETS.read_text())
    if args.source == "published" and args.target is not None:
        config[args.target]["crate"] = [e for e in config[args.target]["crate"] if e["name"] in versions]
    projects = consumers(versions, args.target, config)
    if not projects:
        print("::error::no crate to build; nothing was measured")
        return 1
    install(args.toolchain, args.target)
    failed = [c for number, c in enumerate(projects) if not build(c, args, patches, number)]
    for consumer in failed:
        print(f"::error::an empty project cannot build {consumer} on {args.toolchain}, {args.target or 'native'}")
    print(f"{len(projects) - len(failed)} of {len(projects)} projects built ({args.source}, {args.toolchain}, {args.target or 'native'})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
