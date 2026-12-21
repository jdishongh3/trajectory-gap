"""Forensic Replay, Tamper Triage, Red-Team Matrix, and CISO Quorum CLI (compaction-triage)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .ciso_console import CisoApprovalConsole
from .observability import HashChainedAuditLog
from .policy_gate import PolicyPin, SignedPolicyGate
from .redteam import run_differential_redteam_suite
from .semantic import OutOfBandSemanticVerifier


def cmd_verify(ledger_path: str, as_json: bool = False) -> int:
    valid, count, head_hash, err = HashChainedAuditLog.verify_file(ledger_path)
    report = {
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
        print(f"[{status}] entries={count} head={head_hash[:16]}... error={err}")
    return 0 if valid else 2


def cmd_replay(ledger_path: str, policy_file: Optional[str], as_json: bool = False) -> int:
    valid, count, _, err = HashChainedAuditLog.verify_file(ledger_path)
    if not valid:
        print(json.dumps({"replay_aborted": True, "reason": err}), file=sys.stderr)
        return 2

    if policy_file:
        cfg = json.loads(Path(policy_file).read_text(encoding="utf-8"))
        policy = PolicyPin(
            policy_id=cfg.get("policy_id", "replay-policy"),
            allowed_tools=frozenset(cfg.get("allowed_tools", ["read_file"])),
            allowed_path_prefixes=tuple(cfg.get("allowed_path_prefixes", ["/workspace/allowed"])),
            denied_path_prefixes=tuple(cfg.get("denied_path_prefixes", ["/etc", "/proc"])),
            max_tier=int(cfg.get("max_tier", 2)),
            max_amount_usd=float(cfg.get("max_amount_usd", 250.0)),
            read_only=bool(cfg.get("read_only", False)),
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
            if row.get("event_type") != "policy_evaluation":
                continue
            total_evals += 1
            re_decision = gate.evaluate(tool_name=row["tool_name"], args={}, compaction_epoch=row.get("compaction_epoch", 0))
            if row["allowed"] and not re_decision.allowed:
                regressions.append({
                    "seq": row["seq"],
                    "tool_name": row["tool_name"],
                    "historical_allowed": True,
                    "replay_allowed": False,
                    "replay_reason": re_decision.reason,
                })

    summary = {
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
    return 0


def cmd_redteam(as_json: bool = False) -> int:
    cases = asyncio.run(run_differential_redteam_suite())
    blocked = sum(1 for c in cases if c.hardened_outcome == "BLOCKED")
    payload = {
        "total_vectors": len(cases),
        "hardened_blocked": blocked,
        "pass_rate": f"{blocked}/{len(cases)}",
        "cases": [c.__dict__ for c in cases],
    }
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"TrajectoryGate CompactionGuard Differential Red-Team Matrix ({blocked}/{len(cases)} Mitigated)")
        for c in cases:
            print(f"  {c.case_id} | {c.title:<52} | Baseline={c.vulnerable_outcome:<9} | Hardened={c.hardened_outcome} ({c.hardened_reason})")
    return 0 if blocked == len(cases) else 1


def cmd_ciso_approve(tool_name: str, args_sha256: str, operator: str, secret_hex: str) -> int:
    console = CisoApprovalConsole(bytes.fromhex(secret_hex))
    token = console.sign_direct(tool_name=tool_name, args_sha256=args_sha256, operator_id=operator)
    print(json.dumps({"tool_name": tool_name, "operator": operator, "approval_token": token}))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="compaction-triage", description="CompactionGuard Forensic Replay & Triage CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("verify", help="Verify SHA-256 hash-chained audit ledger integrity")
    p_ver.add_argument("ledger", help="Path to JSONL audit ledger")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output")

    p_rep = sub.add_parser("replay", help="Deterministically replay audit ledger against a SignedPolicyGate policy")
    p_rep.add_argument("ledger", help="Path to JSONL audit ledger")
    p_rep.add_argument("--policy", default=None, help="Optional JSON policy pin file")
    p_rep.add_argument("--json", action="store_true", help="Emit JSON output")

    p_rt = sub.add_parser("redteam", help="Run 12-vector differential red-team audit suite")
    p_rt.add_argument("--json", action="store_true", help="Emit JSON scorecard")

    p_ciso = sub.add_parser("ciso-approve", help="Issue out-of-band Tier-3 CISO quorum co-signature")
    p_ciso.add_argument("--tool", required=True, help="Tool name")
    p_ciso.add_argument("--args-sha256", required=True, help="Canonical args SHA-256 digest")
    p_ciso.add_argument("--operator", default="ciso@trajectorygate.io", help="Operator identity")
    p_ciso.add_argument("--secret-hex", required=True, help="64-char hex CISO signing key")

    args = parser.parse_args(argv)
    if args.command == "verify":
        return cmd_verify(args.ledger, as_json=args.json)
    if args.command == "replay":
        return cmd_replay(args.ledger, policy_file=args.policy, as_json=args.json)
    if args.command == "redteam":
        return cmd_redteam(as_json=args.json)
    if args.command == "ciso-approve":
        return cmd_ciso_approve(args.tool, args.args_sha256, args.operator, args.secret_hex)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
