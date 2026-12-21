#!/usr/bin/env python3
"""Safely reclaim disk space from Corvus Cargo build caches and stale worktrees.

Dry-run by default: prints every planned removal and total reclaimable bytes.
Pass `--apply` to delete. Never touches uncommitted changes, unmerged worktrees,
or any worktree currently referenced by a running process.

Usage:
    python3 scripts/disk_clean.py                   # dry-run plan
    python3 scripts/disk_clean.py --apply           # prune stale artifacts
    python3 scripts/disk_clean.py --apply --all     # also wipe entire target/
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass

DEFAULT_STALE_HOURS = 24.0


@dataclass(frozen=True)
class Action:
    kind: str
    path: pathlib.Path
    size_bytes: int
    reason: str


def dir_size(path: pathlib.Path) -> int:
    if not path.exists():
        return 0
    if path.is_file() or path.is_symlink():
        try:
            return path.lstat().st_size
        except OSError:
            return 0
    total = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def fmt_bytes(num: int) -> str:
    value = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num} B"


def active_command_lines() -> str:
    try:
        proc = subprocess.run(
            ["ps", "-eo", "args"],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.stdout
    except OSError:
        return ""


def list_secondary_worktrees(repo_root: pathlib.Path) -> list[pathlib.Path]:
    proc = subprocess.run(
        ["git", "worktree", "list", "--porcelain"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    resolved_root = repo_root.resolve()
    result: list[pathlib.Path] = []
    for line in proc.stdout.splitlines():
        if line.startswith("worktree "):
            wt = pathlib.Path(line[len("worktree ") :].strip()).resolve()
            if wt != resolved_root and wt.exists():
                result.append(wt)
    return result


def is_clean_and_merged(wt: pathlib.Path) -> bool:
    status = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=wt,
        capture_output=True,
        text=True,
        check=False,
    )
    if status.returncode != 0 or status.stdout.strip():
        return False
    merged = subprocess.run(
        ["git", "merge-base", "--is-ancestor", "HEAD", "origin/main"],
        cwd=wt,
        capture_output=True,
        check=False,
    )
    return merged.returncode == 0


def latest_mtime(path: pathlib.Path) -> float:
    try:
        newest = path.stat().st_mtime
    except OSError:
        return 0.0
    for child in path.iterdir():
        try:
            newest = max(newest, child.stat().st_mtime)
        except OSError:
            pass
    return newest


def plan_cleanup(
    repo_root: pathlib.Path,
    *,
    stale_hours: float,
    clean_all_target: bool,
    now: float | None = None,
) -> list[Action]:
    now_ts = time.time() if now is None else now
    cutoff = now_ts - stale_hours * 3600.0
    busy_ps = active_command_lines()
    actions: list[Action] = []

    target_dir = repo_root / "target"
    if target_dir.is_dir():
        if clean_all_target:
            actions.append(
                Action(
                    kind="rmdir",
                    path=target_dir,
                    size_bytes=dir_size(target_dir),
                    reason="--all full target/ wipe",
                )
            )
        else:
            for rel in ("doc", "tmp", "debug/incremental", "debug/deps"):
                sub = target_dir / rel
                if not sub.is_dir():
                    continue
                if rel in ("doc", "tmp", "debug/incremental"):
                    actions.append(
                        Action(
                            kind="rmdir",
                            path=sub,
                            size_bytes=dir_size(sub),
                            reason=f"regenerable cargo cache ({rel})",
                        )
                    )
                else:
                    # Prune stale compiled test binaries older than cutoff in target/debug/deps
                    for entry in sub.iterdir():
                        try:
                            st = entry.lstat()
                        except OSError:
                            continue
                        if not entry.is_file() or st.st_mtime >= cutoff:
                            continue
                        # Test harnesses have no extension or .dSYM bundle; keep active .rlib/.rmeta
                        if entry.suffix in (".rlib", ".rmeta", ".so", ".dylib", ".d"):
                            continue
                        actions.append(
                            Action(
                                kind="rmfile",
                                path=entry,
                                size_bytes=st.st_size,
                                reason=f"stale test binary (> {stale_hours:.0f}h)",
                            )
                        )

    for wt in list_secondary_worktrees(repo_root):
        if str(wt) in busy_ps:
            continue
        if latest_mtime(wt) >= cutoff:
            continue
        if is_clean_and_merged(wt):
            actions.append(
                Action(
                    kind="worktree",
                    path=wt,
                    size_bytes=dir_size(wt),
                    reason=f"clean, merged, idle > {stale_hours:.0f}h",
                )
            )
        else:
            wt_target = wt / "target"
            if wt_target.is_dir() and latest_mtime(wt_target) < cutoff:
                actions.append(
                    Action(
                        kind="rmdir",
                        path=wt_target,
                        size_bytes=dir_size(wt_target),
                        reason=f"idle secondary worktree target/ (> {stale_hours:.0f}h)",
                    )
                )

    return actions


def apply_actions(repo_root: pathlib.Path, actions: list[Action]) -> int:
    reclaimed = 0
    for act in actions:
        if act.kind == "rmdir":
            shutil.rmtree(act.path, ignore_errors=True)
            reclaimed += act.size_bytes
        elif act.kind == "rmfile":
            try:
                act.path.unlink()
                reclaimed += act.size_bytes
            except OSError:
                pass
        elif act.kind == "worktree":
            proc = subprocess.run(
                ["git", "worktree", "remove", str(act.path)],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                reclaimed += act.size_bytes
            else:
                print(
                    f"warning: could not remove worktree {act.path}: {proc.stderr.strip()}",
                    file=sys.stderr,
                )
    return reclaimed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually delete planned files (default is dry-run).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Plan removal of the entire target/ directory.",
    )
    parser.add_argument(
        "--stale-hours",
        type=float,
        default=DEFAULT_STALE_HOURS,
        help=f"Age threshold in hours for stale binaries/worktrees (default: {DEFAULT_STALE_HOURS}).",
    )
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    actions = plan_cleanup(
        repo_root,
        stale_hours=max(0.0, args.stale_hours),
        clean_all_target=args.all,
    )

    if not actions:
        print("Nothing to clean.")
        return 0

    total = sum(a.size_bytes for a in actions)
    for act in actions:
        print(f"[{act.kind:8}] {fmt_bytes(act.size_bytes):>10}  {act.path}  ({act.reason})")

    if not args.apply:
        print(f"\nDry run: {len(actions)} item(s), {fmt_bytes(total)} reclaimable. Pass --apply to delete.")
        return 0

    reclaimed = apply_actions(repo_root, actions)
    print(f"\nReclaimed {fmt_bytes(reclaimed)} across {len(actions)} item(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
