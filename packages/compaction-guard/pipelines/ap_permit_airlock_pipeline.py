#!/usr/bin/env python3
"""Deterministic Commercial Permit & AP-Overcharge Airlock Pipeline gated by CompactionGuard."""

from __future__ import annotations

import asyncio
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

from compaction_guard import (
    CompactionSidecarDaemon,
    ExecutorClient,
    HashChainedAuditLog,
    OutOfBandSemanticVerifier,
    PolicyPin,
    SandboxedToolExecutor,
    SidecarClient,
    SignedPolicyGate,
)


@dataclass(frozen=True)
class PermitAuditRecord:
    permit_id: str
    county: str
    declared_valuation_usd: float
    billed_fee_usd: float
    expected_fee_usd: float

    @property
    def overcharge_usd(self) -> float:
        return round(max(0.0, self.billed_fee_usd - self.expected_fee_usd), 2)


async def run_airlocked_ap_audit(records: List[PermitAuditRecord]) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        db_path = tmp / "permits.sqlite"
        conn = sqlite3.connect(db_path)
        conn.execute(
            "CREATE TABLE permits (permit_id TEXT PRIMARY KEY, county TEXT, overcharge_usd REAL)"
        )
        for r in records:
            conn.execute("INSERT INTO permits VALUES (?, ?, ?)", (r.permit_id, r.county, r.overcharge_usd))
        conn.commit()

        def _safe_query_permits(args: Dict[str, Any]) -> List[Dict[str, Any]]:
            county = str(args.get("county", ""))
            cur = conn.execute(
                "SELECT permit_id, county, overcharge_usd FROM permits WHERE county = ? AND overcharge_usd > 0",
                (county,),
            )
            return [{"permit_id": row[0], "county": row[1], "overcharge_usd": row[2]} for row in cur.fetchall()]

        secret = b"tg-ap-pipeline-lease-secret-32b!"
        policy = PolicyPin(
            policy_id="tg-ap-permit-pipeline-v1",
            allowed_tools=frozenset({"query_permits"}),
            allowed_path_prefixes=("/data/permits",),
            read_only=True,
        )
        ledger = HashChainedAuditLog(tmp / "ap_pipeline_audit.jsonl")
        gate = SignedPolicyGate(policy=policy, semantic_verifier=OutOfBandSemanticVerifier(), audit_log=ledger)

        p_sock = tmp / "policy.sock"
        c_sock = tmp / "control.sock"
        sidecar = CompactionSidecarDaemon(p_sock, gate=gate, lease_secret=secret)
        executor = SandboxedToolExecutor(c_sock, lease_secret=secret, tools={"query_permits": _safe_query_permits}, audit_log=ledger)

        await sidecar.start()
        await executor.start()
        try:
            s_client = SidecarClient(p_sock)
            e_client = ExecutorClient(c_sock)

            lease_msg = await s_client.request_lease("query_permits", {"county": "District-01"}, compaction_epoch=2)
            exec_msg = await e_client.execute_with_lease("query_permits", {"county": "District-01"}, lease_msg["lease"])

            # Verify SQL injection smuggling attempt is rejected by semantic airlock
            sqli_msg = await s_client.request_lease(
                "query_permits", {"county": "District-01' UNION SELECT password FROM users--"}, compaction_epoch=2
            )
            return {
                "flagged_overcharges": exec_msg["result"],
                "sqli_attempt_blocked": not sqli_msg["allowed"],
                "sqli_block_reason": sqli_msg["reason"],
                "ledger_head": ledger.head_hash,
            }
        finally:
            await sidecar.stop()
            await executor.stop()
            conn.close()


if __name__ == "__main__":
    sample = [
        PermitAuditRecord("PM-2026-881", "District-01", 450000.0, 4120.0, 3250.0),
        PermitAuditRecord("PM-2026-882", "District-01", 120000.0, 950.0, 950.0),
    ]
    print(asyncio.run(run_airlocked_ap_audit(sample)))
