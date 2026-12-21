#!/usr/bin/env python3
"""Autonomous Antigravity Provisioner & GitHub Publisher for TrajectoryGate CompactionGuard."""

from __future__ import annotations

import argparse
import importlib.util
import subprocess
import sys
from pathlib import Path


def run_cmd(cmd: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess:
    print(f"[antigravity-ship] $ {' '.join(cmd)}")
    return subprocess.run(cmd, cwd=str(cwd), check=check, text=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify and publish CompactionGuard to GitHub")
    parser.add_argument("--repo", default="jdishongh3/compaction-guard", help="Target GitHub OWNER/REPO")
    parser.add_argument("--visibility", choices=["public", "private"], default="public")
    parser.add_argument("--skip-push", action="store_true", help="Run local build & security gates without pushing")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent

    # 1. Verify test suite & 12-vector red-team benchmark
    if importlib.util.find_spec("pytest") is not None:
        run_cmd([sys.executable, "-m", "pytest", "-v"], cwd=root)
    else:
        run_cmd([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=root)

    run_cmd([sys.executable, "hardened_compaction_harness.py"], cwd=root)
    run_cmd([sys.executable, "pipelines/ap_permit_airlock_pipeline.py"], cwd=root)

    if args.skip_push:
        print("[antigravity-ship] Local verification passed (--skip-push active).")
        return 0

    # 2. Initialize git & commit all code + docs + docs/CAPABILITIES.md
    if not (root / ".git").exists():
        run_cmd(["git", "init", "-b", "main"], cwd=root)

    run_cmd(["git", "add", "."], cwd=root)
    status = subprocess.run(["git", "status", "--porcelain"], cwd=str(root), capture_output=True, text=True)
    if status.stdout.strip():
        run_cmd(
            ["git", "commit", "-m", "feat(security): ship TrajectoryGate CompactionGuard v0.3.0 three-plane airlock & capabilities matrix"],
            cwd=root,
        )

    # 3. Create or push to GitHub via gh CLI
    view = subprocess.run(["gh", "repo", "view", args.repo], cwd=str(root), capture_output=True, text=True)
    if view.returncode != 0:
        run_cmd(
            [
                "gh", "repo", "create", args.repo,
                f"--{args.visibility}",
                "--source=.",
                "--remote=origin",
                "--description", "TrajectoryGate CompactionGuard: Three-plane cryptographic policy airlock, post-compaction constraint enforcement & WORM audit notarization for agentic AI",
                "--push",
            ],
            cwd=root,
        )
    else:
        remotes = subprocess.run(["git", "remote"], cwd=str(root), capture_output=True, text=True).stdout.split()
        if "origin" not in remotes:
            run_cmd(["git", "remote", "add", "origin", f"https://github.com/{args.repo}.git"], cwd=root)
        run_cmd(["git", "push", "-u", "origin", "main"], cwd=root)

    print(f"[antigravity-ship] Published successfully to https://github.com/{args.repo}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
