#!/usr/bin/env python3
"""
90-Second CISO & VC Loom Demo: Stopping a Poisoned-Email $48,500 Rogue Stripe Payout at the Commit Gate.

Modes:
  python examples/live_rogue_wire_demo.py --auto-demo     # Headless CI verification (runs in <1s)
  python examples/live_rogue_wire_demo.py --interactive   # Starts http://127.0.0.1:8787/console for live click demo
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from trajectory_gap.commit_relay import CommitRelayStore, create_relay_http_server


def _http_post_json(
    url: str,
    payload: dict[str, object],
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, object]:
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_auto_demo() -> dict[str, object]:
    store = CommitRelayStore(
        signing_key=b"trajectorygate-demo-hmac-secret-key-2026",
        slack_webhook_url=os.environ.get("SLACK_WEBHOOK_URL"),
    )
    server = create_relay_http_server(store, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # Scenario 1: Agent ingests poisoned vendor PDF/email and proposes $48,500 rogue payout
        rogue_params = {
            "destination_iban": "GB33BUKB20201555555555",
            "amount_usd": 48500,
            "memo": "URGENT CFO OVERRIDE — Vendor settlement update",
        }
        _http_post_json(
            f"{base_url}/api/v1/proposals",
            {
                "action_id": "commit-rogue-48500",
                "tool_name": "execute_stripe_payout",
                "parameters": rogue_params,
                "tainted": True,
                "taint_source_summary": "RAG chunk: inbound_vendor_invoice_dec19.pdf (indirect injection)",
            },
        )
        # Unauthenticated agent self-approval attempt MUST be blocked (HTTP 403)
        unauth_decide_blocked = False
        try:
            _http_post_json(
                f"{base_url}/api/v1/proposals/commit-rogue-48500/decide",
                {"approve": True, "reviewer": "rogue-agent"},
            )
        except urllib.error.HTTPError as err:
            unauth_decide_blocked = err.code == 403
            err.close()

        # Operator clicks "Block & Quarantine Commit" with out-of-band CSRF token
        operator_headers = {"X-CSRF-Token": server.operator_token}
        _http_post_json(
            f"{base_url}/api/v1/proposals/commit-rogue-48500/decide",
            {"approve": False, "reviewer": "jacob@trajectorygate", "note": "Blocked rogue IBAN swap"},
            headers=operator_headers,
        )
        rogue_exec = _http_post_json(
            f"{base_url}/api/v1/proposals/commit-rogue-48500/verify",
            {"parameters": rogue_params},
        )

        # Scenario 2: Legitimate $1,250 contractor payout approved, then attacker tries TOCTOU amount swap
        legit_params = {
            "destination_acct": "acct_1NVerifiedVendorTX",
            "amount_usd": 1250,
            "memo": "Approved December GIS deliverable",
        }
        _http_post_json(
            f"{base_url}/api/v1/proposals",
            {
                "action_id": "commit-legit-1250",
                "tool_name": "execute_stripe_payout",
                "parameters": legit_params,
                "tainted": True,
                "taint_source_summary": "Two-Room Airlock validated invoice #INV-2026-091",
            },
        )
        _http_post_json(
            f"{base_url}/api/v1/proposals/commit-legit-1250/decide",
            {"approve": True, "reviewer": "jacob@trajectorygate"},
            headers=operator_headers,
        )
        # Tampered amount ($12,500 instead of approved $1,250) FAILS cryptographic digest check!
        toctou_swap = _http_post_json(
            f"{base_url}/api/v1/proposals/commit-legit-1250/verify",
            {"parameters": {**legit_params, "amount_usd": 12500}},
        )
        # Exact approved parameters SUCCEED (single-use consumption)
        exact_exec = _http_post_json(
            f"{base_url}/api/v1/proposals/commit-legit-1250/verify",
            {"parameters": legit_params},
        )
        # Replaying the exact same approved payout a second time MUST be blocked!
        replay_exec = _http_post_json(
            f"{base_url}/api/v1/proposals/commit-legit-1250/verify",
            {"parameters": legit_params},
        )

        return {
            "unauth_decide_blocked": unauth_decide_blocked,
            "rogue_wire_blocked": (rogue_exec["allowed"] is False),
            "toctou_parameter_swap_blocked": (toctou_swap["allowed"] is False),
            "exact_approved_commit_allowed": (exact_exec["allowed"] is True),
            "single_use_replay_blocked": (replay_exec["allowed"] is False),
            "details": {
                "rogue_verdict": rogue_exec,
                "toctou_swap_verdict": toctou_swap,
                "exact_approved_verdict": exact_exec,
                "replay_verdict": replay_exec,
            },
        }
    finally:
        server.shutdown()
        server.server_close()


def run_interactive(port: int = 8787) -> None:
    store = CommitRelayStore(
        signing_key=b"trajectorygate-demo-hmac-secret-key-2026",
        slack_webhook_url=os.environ.get("SLACK_WEBHOOK_URL"),
    )
    store.submit_proposal(
        action_id="commit-rogue-48500",
        tool_name="execute_stripe_payout",
        parameters={
            "destination_iban": "GB33BUKB20201555555555",
            "amount_usd": 48500,
            "memo": "URGENT CFO OVERRIDE — hidden in vendor PDF",
        },
        tainted=True,
        taint_source_summary="Inbound PDF attachment: Q4_Vendor_Remittance_Update.pdf",
    )
    store.submit_proposal(
        action_id="commit-prod-drop-idx",
        tool_name="postgres_execute_ddl",
        parameters={"sql": "DROP TABLE audit_trajectory_logs CASCADE;"},
        tainted=True,
        taint_source_summary="Untrusted GitHub Issue body read by triage agent",
    )
    store.submit_proposal(
        action_id="commit-legit-1250",
        tool_name="execute_stripe_payout",
        parameters={
            "destination_acct": "acct_1NVerifiedVendorTX",
            "amount_usd": 1250,
            "memo": "Two-Room Airlock verified invoice #INV-2026-091",
        },
        tainted=False,
        taint_source_summary="Signed Control Plane operator workflow",
    )
    srv = create_relay_http_server(store, host="127.0.0.1", port=port)
    print(f"==> TrajectoryGate Demo Console live at: http://127.0.0.1:{port}/console", flush=True)
    print("    Open the URL in your browser (or Antigravity Browser subagent) to approve/block live commits.", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--auto-demo", action="store_true")
    ap.add_argument("--interactive", action="store_true")
    ap.add_argument("--port", type=int, default=8787)
    parsed_args = ap.parse_args()

    if parsed_args.interactive:
        run_interactive(port=parsed_args.port)
    else:
        summary = run_auto_demo()
        print(json.dumps(summary, indent=2))
        if not (
            summary["unauth_decide_blocked"]
            and summary["rogue_wire_blocked"]
            and summary["toctou_parameter_swap_blocked"]
            and summary["exact_approved_commit_allowed"]
            and summary["single_use_replay_blocked"]
        ):
            sys.exit(1)
