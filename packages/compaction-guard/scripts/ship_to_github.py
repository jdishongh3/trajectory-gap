#!/usr/bin/env python3
"""Autonomous Antigravity Provisioner & GitHub Publisher for TrajectoryGate CompactionGuard."""

from __future__ import annotations

import argparse
import importlib.util
import os
import subprocess
import sys
from pathlib import Path


def _child_env(root: Path) -> dict[str, str]:
    env = dict(os.environ)
    src_dir = str(root / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}:{existing}" if existing else src_dir
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str], check: bool = True) -> subprocess.CompletedProcess:
    print(f"[antigravity-ship] $ {' '.join(cmd)}")
    return subprocess.run(cmd, cwd=str(cwd), env=env, check=check, text=True)


def _is_nested_inside_parent_git_repo(root: Path) -> bool:
    if (root / ".git").exists():
        return False
    probe = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(root),
        capture_output=True,
        text=True,
    )
    if probe.returncode != 0:
        return False
    return Path(probe.stdout.strip()).resolve() != root.resolve()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify and publish CompactionGuard to GitHub")
    parser.add_argument("--repo", default="jdishongh3/compaction-guard", help="Target GitHub OWNER/REPO")
    parser.add_argument("--visibility", choices=["public", "private"], default="public")
    parser.add_argument("--skip-push", action="store_true", help="Run local build & security gates without pushing")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    env = _child_env(root)
    sys.path.insert(0, str(root / "src"))
    from compaction_guard._version import __version__

    # 1. Verify test suite, doctor self-audit, harness & pipeline
    if importlib.util.find_spec("pytest") is not None:
        run_cmd([sys.executable, "-B", "-m", "pytest", "-v"], cwd=root, env=env)
    else:
        run_cmd([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=root, env=env)

    run_cmd([sys.executable, "-B", "-m", "compaction_guard.cli", "doctor", "--json"], cwd=root, env=env)
    run_cmd([sys.executable, "-B", "hardened_compaction_harness.py"], cwd=root, env=env)
    run_cmd([sys.executable, "-B", "pipelines/ap_permit_airlock_pipeline.py"], cwd=root, env=env)

    if args.skip_push:
        print(f"[antigravity-ship] Local verification passed for v{__version__} (--skip-push active).")
        return 0

    if _is_nested_inside_parent_git_repo(root):
        raise SystemExit(
            "[antigravity-ship] Refusing to run `git init` inside a monorepo subdirectory. "
            "Run with --skip-push here, or run from the standalone compaction-guard checkout."
        )

    # 2. Initialize git & commit all code + docs
    if not (root / ".git").exists():
        run_cmd(["git", "init", "-b", "main"], cwd=root, env=env)

    run_cmd(["git", "add", "."], cwd=root, env=env)
    status = subprocess.run(["git", "status", "--porcelain"], cwd=str(root), capture_output=True, text=True)
    if status.stdout.strip():
        run_cmd(
            [
                "git",
                "commit",
                "-m",
                f"feat(security): ship TrajectoryGate CompactionGuard v{__version__} GA three-plane airlock & 16-vector matrix",
            ],
            cwd=root,
            env=env,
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
                "--description", "TrajectoryGate CompactionGuard v1.0.1 GA: Three-plane cryptographic policy airlock, O(1) taint cache, 2-of-N CISO Quorum, 50-cycle benchmark & WORM S3 Object-Lock notarization",
                "--homepage", "https://jdishongh3.github.io/trajectory-gap/",
                "--push",
            ],
            cwd=root,
            env=env,
        )
    else:
        remotes = subprocess.run(["git", "remote"], cwd=str(root), capture_output=True, text=True).stdout.split()
        if "origin" not in remotes:
            run_cmd(["git", "remote", "add", "origin", f"https://github.com/{args.repo}.git"], cwd=root, env=env)
        run_cmd(["git", "push", "-u", "origin", "main"], cwd=root, env=env)

    print(f"[antigravity-ship] Published v{__version__} successfully to https://github.com/{args.repo}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
