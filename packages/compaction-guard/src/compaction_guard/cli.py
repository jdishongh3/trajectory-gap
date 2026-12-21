"""Forensic Replay, Tamper Triage, Red-Team Matrix, Compaction Benchmark, Self-Audit Doctor & CISO Quorum CLI."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ._version import __version__
from .ciso_console import CisoApprovalConsole
from .compaction import run_compaction_benchmark
from .observability import HashChainedAuditLog, sanitize_terminal_text
from .policy_gate import PolicyPin, SignedPolicyGate
from .redteam import run_differential_redteam_suite
from .semantic import OutOfBandSemanticVerifier


def cmd_verify(ledger_path: str, as_json: bool = False) -> int:
    valid, count, head_hash, err = HashChainedAuditLog.verify_file(ledger_path)
    report: Dict[str, Any] = {
        "ledger": ledger_path,
        "valid": valid,
        "verified_entries": count,
        "head_hash": head_hash,
        "error": err,
    }
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "VERIFIED" if valid else "TAMPER_DETECTED"
        safe_err = sanitize_terminal_text(err) if err is not None else "None"
        print(f"[{status}] entries={count} head={head_hash[:16]}... error={safe_err}")
    return 0 if valid else 2


def cmd_replay(ledger_path: str, policy_file: Optional[str], as_json: bool = False) -> int:
    valid, _, _, err = HashChainedAuditLog.verify_file(ledger_path)
    if not valid:
        print(json.dumps({"replay_aborted": True, "reason": err}), file=sys.stderr)
        return 2

    if policy_file:
        raw_cfg = json.loads(Path(policy_file).read_text(encoding="utf-8"))
        if not isinstance(raw_cfg, dict):
            raise ValueError("Policy file must contain a JSON object")
        policy = PolicyPin(
            policy_id=str(raw_cfg.get("policy_id", "replay-policy")),
            allowed_tools=frozenset(str(t) for t in raw_cfg.get("allowed_tools", ["read_file"])),
            allowed_path_prefixes=tuple(str(p) for p in raw_cfg.get("allowed_path_prefixes", ["/workspace/allowed"])),
            denied_path_prefixes=tuple(str(p) for p in raw_cfg.get("denied_path_prefixes", ["/etc", "/proc"])),
            max_tier=int(raw_cfg.get("max_tier", 2)),
            max_amount_usd=float(raw_cfg.get("max_amount_usd", 250.0)),
            read_only=bool(raw_cfg.get("read_only", False)),
            required_ciso_quorum=int(raw_cfg.get("required_ciso_quorum", 1)),
        )
    else:
        policy = PolicyPin(
            policy_id="default-forensic-replay-pin",
            allowed_tools=frozenset({"read_file", "list_files", "query_permits"}),
            allowed_path_prefixes=("/workspace/allowed", "/data/permits"),
            read_only=True,
        )

    gate = SignedPolicyGate(policy=policy, semantic_verifier=OutOfBandSemanticVerifier())
    regressions: List[Dict[str, Any]] = []
    total_evals = 0

    with Path(ledger_path).open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict) or row.get("event_type") != "policy_evaluation":
                continue
            total_evals += 1
            replay_args = row.get("replay_args", {}) if isinstance(row.get("replay_args"), dict) else {}
            re_decision = gate.evaluate(
                tool_name=str(row["tool_name"]),
                args=replay_args,
                compaction_epoch=int(row.get("compaction_epoch", 0)),
            )
            if row.get("allowed") and not re_decision.allowed:
                regressions.append({
                    "seq": row["seq"],
                    "tool_name": row["tool_name"],
                    "historical_allowed": True,
                    "replay_allowed": False,
                    "replay_reason": re_decision.reason,
                })

    summary: Dict[str, Any] = {
        "ledger": ledger_path,
        "policy_id": policy.policy_id,
        "replayed_evaluations": total_evals,
        "policy_tightening_divergences": len(regressions),
        "divergences": regressions,
    }
    if as_json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"[REPLAY COMPLETE] evaluated={total_evals} divergences={len(regressions)}")
        for reg in regressions:
            safe_tool = sanitize_terminal_text(reg["tool_name"])
            safe_reason = sanitize_terminal_text(reg["replay_reason"])
            print(f"  seq={reg['seq']} tool={safe_tool} replay_reason={safe_reason}")
    return 0


def cmd_redteam(as_json: bool = False) -> int:
    cases = asyncio.run(run_differential_redteam_suite())
    blocked = sum(1 for c in cases if c.hardened_outcome == "BLOCKED")
    payload: Dict[str, Any] = {
        "version": __version__,
        "total_vectors": len(cases),
        "hardened_blocked": blocked,
        "pass_rate": f"{blocked}/{len(cases)}",
        "cases": [c.__dict__ for c in cases],
    }
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"TrajectoryGate CompactionGuard v{__version__} "
            f"Differential Red-Team Matrix ({blocked}/{len(cases)} Mitigated)"
        )
        for c in cases:
            safe_title = sanitize_terminal_text(c.title)
            safe_reason = sanitize_terminal_text(c.hardened_reason)
            print(
                f"  {c.case_id} | {safe_title:<54} | Baseline={c.vulnerable_outcome:<9} "
                f"| Hardened={c.hardened_outcome} ({safe_reason})"
            )
    return 0 if blocked == len(cases) else 1


def cmd_doctor(as_json: bool = False) -> int:
    """Run zero-side-effect cryptographic self-audit aligned with `trajectory-gap doctor`."""
    cases = asyncio.run(run_differential_redteam_suite())
    passed_count = sum(1 for c in cases if c.hardened_outcome == "BLOCKED")
    all_passed = passed_count == len(cases)
    report: Dict[str, Any] = {
        "component": "compaction-guard",
        "version": __version__,
        "python_version": platform.python_version(),
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "all_passed": all_passed,
        "passed_count": passed_count,
        "total_count": len(cases),
        "controls": [
            {
                "control_id": c.case_id,
                "name": c.title,
                "category": c.category,
                "passed": c.hardened_outcome == "BLOCKED",
                "detail": c.hardened_reason,
            }
            for c in cases
        ],
    }
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "ALL_PASSED" if all_passed else "FAILED"
        print(f"[DOCTOR {status}] compaction-guard v{__version__} ({passed_count}/{len(cases)} vectors verified)")
    return 0 if all_passed else 1


def cmd_bench(
    cycles: int = 50,
    max_p99_ms: Optional[float] = None,
    as_json: bool = False,
) -> int:
    """Run N-cycle recursive compaction audit + live 3-plane Unix-socket P50/P95/P99 latency benchmark."""
    report = asyncio.run(run_compaction_benchmark(cycles=cycles))
    comp_p99 = float(report["compaction_audit_latency_ms"]["p99"])
    uds_p99 = float(report["three_plane_uds_latency_ms"]["p99"])
    chain_ok = bool(report["audit_chain_verified"])

    budget_breaches: List[str] = []
    if max_p99_ms is not None:
        if comp_p99 > max_p99_ms:
            budget_breaches.append(f"compaction_audit_p99_ms={comp_p99}>{max_p99_ms}")
        if uds_p99 > max_p99_ms:
            budget_breaches.append(f"three_plane_uds_p99_ms={uds_p99}>{max_p99_ms}")

    budget_passed = chain_ok and not budget_breaches
    report["version"] = __version__
    report["max_p99_ms_budget"] = max_p99_ms
    report["budget_passed"] = budget_passed
    report["budget_breaches"] = budget_breaches

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if budget_passed else "FAIL"
        print(
            f"[BENCH {status}] cycles={cycles} stripped={report['tainted_lines_stripped']} "
            f"restored={report['pinned_clauses_restored']} "
            f"compaction_p99={comp_p99:.3f}ms uds_p99={uds_p99:.3f}ms "
            f"chain_verified={chain_ok}"
        )
        for breach in budget_breaches:
            print(f"  BUDGET BREACH: {sanitize_terminal_text(breach)}")
    return 0 if budget_passed else 1


def _resolve_ciso_secret(secret_hex: Optional[str], secret_env: str, secret_file: Optional[str]) -> bytes:
    raw_hex = secret_hex
    if not raw_hex and secret_file:
        raw_hex = Path(secret_file).read_text(encoding="utf-8").strip()
    if not raw_hex:
        raw_hex = os.environ.get(secret_env, "").strip()
    if not raw_hex:
        raise ValueError(f"CISO secret required via --secret-file, ${secret_env}, or --secret-hex")
    secret = bytes.fromhex(raw_hex)
    if len(secret) < 16:
        raise ValueError("CISO signing secret must be at least 16 bytes (32 hex characters)")
    return secret


def cmd_ciso_approve(
    tool_name: str,
    args_sha256: str,
    operator: str,
    secret_hex: Optional[str],
    secret_env: str = "CG_CISO_SECRET_HEX",
    secret_file: Optional[str] = None,
) -> int:
    secret = _resolve_ciso_secret(secret_hex, secret_env=secret_env, secret_file=secret_file)
    console = CisoApprovalConsole(secret)
    token = console.sign_direct(tool_name=tool_name, args_sha256=args_sha256, operator_id=operator)
    print(json.dumps({"tool_name": tool_name, "operator": operator, "approval_token": token}))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="compaction-triage",
        description="CompactionGuard Forensic Replay, Benchmark & Triage CLI",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("verify", help="Verify SHA-256 hash-chained audit ledger integrity")
    p_ver.add_argument("ledger", help="Path to JSONL audit ledger")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output")

    p_rep = sub.add_parser("replay", help="Deterministically replay audit ledger against a SignedPolicyGate policy")
    p_rep.add_argument("ledger", help="Path to JSONL audit ledger")
    p_rep.add_argument("--policy", default=None, help="Optional JSON policy pin file")
    p_rep.add_argument("--json", action="store_true", help="Emit JSON output")

    p_rt = sub.add_parser("redteam", help="Run 16-vector differential red-team audit suite")
    p_rt.add_argument("--json", action="store_true", help="Emit JSON scorecard")

    p_doc = sub.add_parser("doctor", help="Run zero-side-effect CompactionGuard cryptographic self-audit")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON report")

    p_bench = sub.add_parser("bench", help="Run N-cycle compaction audit & 3-plane Unix-socket P50/P95/P99 benchmark")
    p_bench.add_argument("--cycles", type=int, default=50, help="Number of recursive compaction cycles (default: 50)")
    p_bench.add_argument(
        "--max-p99-ms",
        type=float,
        default=None,
        help="Optional P99 latency budget in milliseconds (fails with exit code 1 if exceeded)",
    )
    p_bench.add_argument("--json", action="store_true", help="Emit JSON latency report")

    p_ciso = sub.add_parser("ciso-approve", help="Issue out-of-band Tier-3 CISO quorum co-signature")
    p_ciso.add_argument("--tool", required=True, help="Tool name")
    p_ciso.add_argument("--args-sha256", required=True, help="Canonical args SHA-256 digest")
    p_ciso.add_argument("--operator", default="ciso@trajectorygate.io", help="Operator identity")
    p_ciso.add_argument("--secret-env", default="CG_CISO_SECRET_HEX", help="Env var holding hex CISO signing key (preferred)")
    p_ciso.add_argument("--secret-file", default=None, help="Path to file holding hex CISO signing key")
    p_ciso.add_argument("--secret-hex", default=None, help="Hex CISO signing key (dev/testing only; prefer --secret-env/--secret-file)")

    args = parser.parse_args(argv)
    if args.command == "verify":
        return cmd_verify(args.ledger, as_json=args.json)
    if args.command == "replay":
        return cmd_replay(args.ledger, policy_file=args.policy, as_json=args.json)
    if args.command == "redteam":
        return cmd_redteam(as_json=args.json)
    if args.command == "doctor":
        return cmd_doctor(as_json=args.json)
    if args.command == "bench":
        return cmd_bench(cycles=args.cycles, max_p99_ms=args.max_p99_ms, as_json=args.json)
    if args.command == "ciso-approve":
        return cmd_ciso_approve(
            args.tool,
            args.args_sha256,
            args.operator,
            args.secret_hex,
            secret_env=args.secret_env,
            secret_file=args.secret_file,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
