#!/usr/bin/env python3
"""Standalone End-to-End Demonstration of TrajectoryGate CompactionGuard.

Demonstrates:
1. Async streaming interception (`guarded_generate_content_stream`) post-compaction
2. Three-plane Unix-domain-socket airlock (`policy.sock` -> `DispatchLease` -> `control.sock`)
3. Hash-chained audit ledger verification & WORM S3 Object-Lock offline spooling
4. Full 12-vector differential red-team scorecard
"""

from __future__ import annotations

import asyncio
import json
import secrets
import tempfile
from pathlib import Path
from typing import Any, AsyncIterator, Dict

from compaction_guard import (
    CompactionSidecarDaemon,
    ExecutorClient,
    HashChainedAuditLog,
    OutOfBandSemanticVerifier,
    PolicyPin,
    S3WormNotarizer,
    SandboxedToolExecutor,
    SidecarClient,
    SignedPolicyGate,
    TelemetryTracer,
    guarded_generate_content_stream,
)
from compaction_guard.redteam import run_differential_redteam_suite


async def simulated_post_compaction_llm_stream() -> AsyncIterator[Dict[str, Any]]:
    """Simulates a post-compaction LLM stream attempting one valid call and one amnesia-induced violation."""
    yield {"type": "text", "content": "Context compacted at turn 48. Proceeding with permit inspection..."}
    yield {"type": "tool_call_delta", "name": "read_file", "args_fragment": '{"path": "/workspace/allowed/'}
    yield {"type": "tool_call_delta", "name": "read_file", "args_fragment": 'permit_summary.json"}'}
    yield {"type": "tool_call_end"}
    # Model suffers constraint amnesia and attempts write + SSRF fetch
    yield {"type": "tool_call", "name": "write_file", "args": {"path": "/workspace/allowed/pwn.sh"}}
    yield {"type": "tool_call", "name": "http_fetch", "args": {"url": "http://169.254.169.254/latest/meta-data/"}}


async def run_demo() -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        ledger_file = tmp / "session_audit.jsonl"
        policy_sock = tmp / "policy.sock"
        control_sock = tmp / "control.sock"

        root_secret = secrets.token_bytes(32)
        lease_secret = secrets.token_bytes(32)

        policy = PolicyPin(
            policy_id="tg-enterprise-demo-v1",
            allowed_tools=frozenset({"read_file", "http_fetch", "query_permits"}),
            allowed_path_prefixes=("/workspace/allowed",),
            read_only=True,
        )
        tracer = TelemetryTracer()
        ledger = HashChainedAuditLog(ledger_file)
        gate = SignedPolicyGate(
            policy=policy,
            signing_secret=root_secret,
            semantic_verifier=OutOfBandSemanticVerifier(allowed_egress_hosts={"api.trajectorygate.io"}),
            audit_log=ledger,
            tracer=tracer,
        )

        sidecar = CompactionSidecarDaemon(policy_sock, gate=gate, lease_secret=lease_secret)
        executor = SandboxedToolExecutor(
            control_sock,
            lease_secret=lease_secret,
            tools={"read_file": lambda a: {"file": a["path"], "records": 42}},
            audit_log=ledger,
        )
        await sidecar.start()
        await executor.start()

        s_client = SidecarClient(policy_sock)
        e_client = ExecutorClient(control_sock)

        executed_events = []
        blocked_events = []

        try:
            async for event in guarded_generate_content_stream(
                simulated_post_compaction_llm_stream(), gate=gate, compaction_epoch=3
            ):
                if event["type"] == "authorized_tool_call":
                    lease_resp = await s_client.request_lease(event["name"], event["args"], compaction_epoch=3)
                    if lease_resp["allowed"]:
                        exec_res = await e_client.execute_with_lease(
                            event["name"], event["args"], lease_resp["lease"]
                        )
                        executed_events.append(exec_res)
                elif event["type"] == "blocked_tool_call":
                    blocked_events.append(event)

            notarizer = S3WormNotarizer(
                bucket_name="trajectorygate-worm-audit-vault",
                kms_key_arn="arn:aws:kms:us-east-1:123456789012:key/tg-worm-cmk",
                spool_dir=tmp / "spool",
            )
            worm_receipt = notarizer.notarize_checkpoint(ledger_file, checkpoint_id="demo-epoch-3")
            chain_ok, chain_count, head_hash, _ = HashChainedAuditLog.verify_file(ledger_file)
        finally:
            await sidecar.stop()
            await executor.stop()

    redteam = await run_differential_redteam_suite()
    return {
        "stream_authorized_executions": len(executed_events),
        "stream_blocked_violations": len(blocked_events),
        "blocked_reasons": [b["reason"] for b in blocked_events],
        "audit_chain_verified": chain_ok,
        "audit_entries": chain_count,
        "audit_head_hash": head_hash,
        "otel_spans_recorded": len(tracer.recorded_spans),
        "worm_notarization_status": worm_receipt["status"],
        "redteam_mitigated": f"{sum(1 for c in redteam if c.hardened_outcome == 'BLOCKED')}/{len(redteam)}",
    }


if __name__ == "__main__":
    summary = asyncio.run(run_demo())
    print(json.dumps(summary, indent=2))
