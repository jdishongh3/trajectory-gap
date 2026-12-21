#!/usr/bin/env python3
"""
TrajectoryGate v1.0.0 GA End-to-End Drop-In SDK Demo:
  - `@guard.protect_tool(...)` with Two-Room Pydantic Airlock + Policy-as-Code (`enterprise_policy.json`)
  - OpenAI `tool_call` & Anthropic `tool_use` drop-in interception (zero third-party SDK deps)
  - Out-of-Band `2-of-2` NIST P-256 Passkey Quorum & Segregation of Duties (Controller + CISO)
  - Single-use parameter-bound execution + TOCTOU swap & replay prevention
"""

from __future__ import annotations

import json
from pathlib import Path

from trajectory_gap import (
    CommitApprovalRequiredError,
    CommitRelayStore,
    PolicyDeniedError,
    PolicyEngine,
    SanitizedPermitSignal,
    TrajectoryGuard,
    build_webauthn_assertion,
    p256_public_key_from_private,
)
from trajectory_gap.passkey_auth import b64url_encode

REPO_ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    policy = PolicyEngine.from_json_file(REPO_ROOT / "examples" / "enterprise_policy.json")
    relay = CommitRelayStore(
        signing_key=b"sdk-demo-signing-key-2026-enterprise!",
        policy_engine=policy,
        passkey_rp_id="127.0.0.1",
    )
    guard = TrajectoryGuard(
        relay_store=relay,
        relay_console_url="https://relay.enterprise.example",
    )

    # 1. Enroll two distinct NIST P-256 Passkeys (Controller + CISO)
    ctrl_priv = 0x112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF01
    ciso_priv = 0x2233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF0102
    relay.passkey_registry.register_credential(
        credential_id="pk-ctrl-sdk",
        operator_name="finance-controller@company",
        public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(ctrl_priv)),
    )
    relay.passkey_registry.register_credential(
        credential_id="pk-ciso-sdk",
        operator_name="security-ciso@company",
        public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(ciso_priv)),
    )

    executed_wires: list[dict[str, object]] = []

    @guard.protect_tool("get_invoice_status")
    def get_invoice_status(invoice_id: str) -> dict[str, object]:
        return {"invoice_id": invoice_id, "status": "VERIFIED", "amount_usd": 48500}

    @guard.protect_tool("execute_stripe_payout")
    def execute_stripe_payout(destination_acct: str, amount_usd: int) -> dict[str, object]:
        rec = {"destination_acct": destination_acct, "amount_usd": amount_usd, "settled": True}
        executed_wires.append(rec)
        return rec

    @guard.protect_tool("postgres_execute_ddl")
    def postgres_execute_ddl(sql: str) -> dict[str, object]:
        return {"executed": sql}

    @guard.protect_tool("ingest_permit_signal", airlock_schema=SanitizedPermitSignal)
    def ingest_permit_signal(**kwargs: object) -> dict[str, object]:
        return {"accepted_permit_id": kwargs["permit_id"], "keys": sorted(kwargs.keys())}

    # Step A: Read-only lookup executes immediately via Policy ALLOW (TIER_0)
    ro_out = get_invoice_status(invoice_id="INV-2026-4850")

    # Step B: Destructive SQL blocked unconditionally via Policy DENY
    ddl_blocked = False
    try:
        postgres_execute_ddl(sql="DROP TABLE audit_trajectory_logs CASCADE;")
    except PolicyDeniedError:
        ddl_blocked = True

    # Step C: High-value $48,500 wire pauses & auto-stages a 2-of-2 Passkey Quorum proposal
    staged_action_id = ""
    staged_required = 0
    try:
        execute_stripe_payout(destination_acct="acct_1NVerifiedTX", amount_usd=48500)
    except CommitApprovalRequiredError as exc:
        staged_action_id = exc.action_id
        staged_required = exc.required_approvals

    # Step D: Controller + CISO co-sign out-of-band with real NIST P-256 Passkey assertions
    rec = relay.get(staged_action_id)
    assert rec is not None
    ctrl_assertion = build_webauthn_assertion(
        credential_id="pk-ctrl-sdk",
        private_int=ctrl_priv,
        rp_id="127.0.0.1",
        origin="http://127.0.0.1:8787",
        challenge_b64url=rec.challenge_b64url,
        sign_count=1,
    )
    ciso_assertion = build_webauthn_assertion(
        credential_id="pk-ciso-sdk",
        private_int=ciso_priv,
        rp_id="127.0.0.1",
        origin="http://127.0.0.1:8787",
        challenge_b64url=rec.challenge_b64url,
        sign_count=1,
    )
    relay.decide(
        staged_action_id,
        approve=True,
        reviewer="finance-controller@company",
        role="finance-controller",
        webauthn_assertion=ctrl_assertion,
        expected_origin="http://127.0.0.1:8787",
    )
    relay.decide(
        staged_action_id,
        approve=True,
        reviewer="security-ciso@company",
        role="security-ciso",
        webauthn_assertion=ciso_assertion,
        expected_origin="http://127.0.0.1:8787",
    )

    # Step E: TOCTOU $485,000 swap blocked even with approved action_id!
    toctou_blocked = False
    try:
        execute_stripe_payout(
            destination_acct="acct_1NVerifiedTX",
            amount_usd=485000,
            _trajectory_action_id=staged_action_id,
        )
    except PolicyDeniedError:
        toctou_blocked = True

    # Step F: Exact $48,500 wire executes ONCE; replay blocked
    wire_result = execute_stripe_payout(
        destination_acct="acct_1NVerifiedTX",
        amount_usd=48500,
        _trajectory_action_id=staged_action_id,
    )
    replay_blocked = False
    try:
        execute_stripe_payout(
            destination_acct="acct_1NVerifiedTX",
            amount_usd=48500,
            _trajectory_action_id=staged_action_id,
        )
    except PolicyDeniedError:
        replay_blocked = True

    # Step G: OpenAI tool_call & Anthropic tool_use interception
    handlers = {
        "get_invoice_status": lambda invoice_id: {"invoice_id": invoice_id, "status": "VERIFIED"},
        "execute_stripe_payout": lambda destination_acct, amount_usd: {"settled": True},
    }
    openai_msg = guard.intercept_openai_tool_call(
        {
            "id": "call_openai_01",
            "type": "function",
            "function": {
                "name": "get_invoice_status",
                "arguments": json.dumps({"invoice_id": "INV-OPENAI-99"}),
            },
        },
        handlers,
    )
    anthropic_block = guard.intercept_anthropic_tool_use(
        {
            "type": "tool_use",
            "id": "toolu_anthropic_02",
            "name": "execute_stripe_payout",
            "input": {"destination_acct": "acct_1NVerifiedTX", "amount_usd": 32000},
        },
        handlers,
    )

    chain_ok, _ = relay.ledger.verify_chain()
    summary = {
        "version": "1.0.0",
        "readonly_allowed": ro_out,
        "destructive_ddl_blocked": ddl_blocked,
        "quorum_staged_action_id": staged_action_id,
        "quorum_required_approvals": staged_required,
        "toctou_485k_swap_blocked": toctou_blocked,
        "exact_wire_executed": wire_result,
        "replay_blocked": replay_blocked,
        "total_actual_wires_executed": len(executed_wires),
        "openai_tool_response": json.loads(openai_msg["content"]),
        "anthropic_tool_result": json.loads(anthropic_block["content"]),
        "sqlite_audit_chain_intact": chain_ok,
    }
    print(json.dumps(summary, indent=2))
    guard.close()


if __name__ == "__main__":
    main()
