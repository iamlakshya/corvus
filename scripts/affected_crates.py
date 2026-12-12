#!/usr/bin/env python3
"""Compute the reverse-transitive affected Cargo crate set for a git diff.

Outputs GitHub Actions step variables (when GITHUB_OUTPUT is set) or key=value lines:
  - affected_count: number of affected workspace crates (0 means nothing Rust-related changed)
  - cargo_args: either `--workspace` or `-p <crate1> -p <crate2> ...`
  - packages: space-separated list of affected package names
  - run_pg: `true` if `storage-postgres` is affected (or full workspace fallback)
  - run_deny: `true` if Cargo manifests, lockfile, deny.toml, or CI config changed
  - mode: `full`, `targeted`, or `none`
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import subprocess
import sys

GLOBAL_TRIGGER_FILES = {
    "Cargo.toml",
    "Cargo.lock",
    "deny.toml",
    ".github/workflows/ci.yml",
    "scripts/affected_crates.py",
    "scripts/check_file_lengths.sh",
}

DENY_TRIGGER_FILENAMES = {"Cargo.toml", "Cargo.lock", "deny.toml"}

# Non-crate paths embedded or validated by specific crates (e.g. include_str! or zero-drift tests).
EXTRA_PATH_OWNERS: list[tuple[str, str]] = [
    ("plugins/", "mailctl"),
    ("openapi/", "api-http"),
]

ZERO_SHA = "0" * 40


def run_cmd(args: list[str], cwd: pathlib.Path) -> str:
    proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=True)
    return proc.stdout


def load_workspace_graph(repo_root: pathlib.Path) -> tuple[dict[str, pathlib.Path], dict[str, set[str]]]:
    raw = run_cmd(["cargo", "metadata", "--no-deps", "--format-version", "1"], repo_root)
    meta = json.loads(raw)
    member_ids = set(meta["workspace_members"])
    packages_by_name: dict[str, pathlib.Path] = {}
    reverse_deps: dict[str, set[str]] = collections.defaultdict(set)

    workspace_pkgs = [p for p in meta["packages"] if p["id"] in member_ids]
    workspace_names = {p["name"] for p in workspace_pkgs}

    for pkg in workspace_pkgs:
        name = pkg["name"]
        pkg_dir = pathlib.Path(pkg["manifest_path"]).resolve().parent.relative_to(repo_root)
        packages_by_name[name] = pkg_dir
        reverse_deps.setdefault(name, set())

    for pkg in workspace_pkgs:
        dependent = pkg["name"]
        for dep in pkg.get("dependencies", []):
            dep_name = dep["name"]
            if dep_name in workspace_names:
                reverse_deps[dep_name].add(dependent)

    return packages_by_name, reverse_deps


def git_changed_files(repo_root: pathlib.Path, base: str | None, head: str) -> list[str] | None:
    if not base or base == ZERO_SHA:
        return None
    check = subprocess.run(
        ["git", "cat-file", "-e", f"{base}^{{commit}}"],
        cwd=repo_root,
        capture_output=True,
    )
    if check.returncode != 0:
        return None
    out = run_cmd(["git", "diff", "--name-only", f"{base}..{head}"], repo_root)
    return [line.strip() for line in out.splitlines() if line.strip()]


def compute_affected(
    changed_files: list[str] | None,
    packages_by_name: dict[str, pathlib.Path],
    reverse_deps: dict[str, set[str]],
) -> dict[str, str]:
    all_names = sorted(packages_by_name.keys())

    if changed_files is None:
        return {
            "mode": "full",
            "affected_count": str(len(all_names)),
            "cargo_args": "--workspace",
            "packages": " ".join(all_names),
            "run_pg": "true",
            "run_deny": "true",
        }

    run_deny = any(
        pathlib.Path(f).name in DENY_TRIGGER_FILENAMES or f == ".github/workflows/ci.yml"
        for f in changed_files
    )

    if any(f in GLOBAL_TRIGGER_FILES for f in changed_files):
        return {
            "mode": "full",
            "affected_count": str(len(all_names)),
            "cargo_args": "--workspace",
            "packages": " ".join(all_names),
            "run_pg": "true",
            "run_deny": "true" if run_deny else "false",
        }

    # Sort crate dirs longest-first for unambiguous prefix matching.
    dir_entries = sorted(
        [(str(path.as_posix()).rstrip("/") + "/", name) for name, path in packages_by_name.items()],
        key=lambda item: len(item[0]),
        reverse=True,
    )

    direct: set[str] = set()
    for rel in changed_files:
        norm = rel.lstrip("./")
        matched = False
        for prefix, name in dir_entries:
            if norm.startswith(prefix):
                direct.add(name)
                matched = True
                break
        if matched:
            continue
        for extra_prefix, owner in EXTRA_PATH_OWNERS:
            if norm.startswith(extra_prefix) and owner in packages_by_name:
                direct.add(owner)
                break

    if not direct:
        return {
            "mode": "none",
            "affected_count": "0",
            "cargo_args": "",
            "packages": "",
            "run_pg": "false",
            "run_deny": "true" if run_deny else "false",
        }

    affected: set[str] = set()
    queue = collections.deque(sorted(direct))
    while queue:
        cur = queue.popleft()
        if cur in affected:
            continue
        affected.add(cur)
        for dep_of in sorted(reverse_deps.get(cur, ())):
            if dep_of not in affected:
                queue.append(dep_of)

    ordered = sorted(affected)
    use_workspace = len(ordered) == len(all_names)
    cargo_args = "--workspace" if use_workspace else " ".join(f"-p {name}" for name in ordered)
    return {
        "mode": "full" if use_workspace else "targeted",
        "affected_count": str(len(ordered)),
        "cargo_args": cargo_args,
        "packages": " ".join(ordered),
        "run_pg": "true" if "storage-postgres" in affected else "false",
        "run_deny": "true" if run_deny else "false",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=None, help="Base git ref/SHA for diff")
    parser.add_argument("--head", default="HEAD", help="Head git ref/SHA for diff")
    parser.add_argument(
        "--files",
        nargs="*",
        default=None,
        help="Explicit changed file list (skips git diff; useful for testing)",
    )
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    packages_by_name, reverse_deps = load_workspace_graph(repo_root)
    changed = args.files if args.files is not None else git_changed_files(repo_root, args.base, args.head)
    result = compute_affected(changed, packages_by_name, reverse_deps)

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            for k, v in result.items():
                fh.write(f"{k}={v}\n")

    for k, v in result.items():
        print(f"{k}={v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
