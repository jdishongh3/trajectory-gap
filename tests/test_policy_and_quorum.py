import secrets
import tempfile
import unittest
from pathlib import Path

from trajectory_gap.commit_ladder import CommitTier
from trajectory_gap.commit_relay import CommitRelayStore
from trajectory_gap.passkey_auth import (
    b64url_encode,
    build_webauthn_assertion,
    p256_public_key_from_private,
)
from trajectory_gap.policy_engine import PolicyEngine

POLICY_FILE = Path(__file__).resolve().parents[1] / "examples" / "enterprise_policy.json"


class TestPolicyAndQuorum(unittest.TestCase):
    def test_enterprise_policy_engine_evaluates_deny_quorum_single_allow_and_default(self) -> None:
        engine = PolicyEngine.from_json_file(POLICY_FILE)
        self.assertTrue(engine.policy_sha256.startswith("sha256:"))

        # 1. Destructive DROP TABLE -> DENY
        v_drop = engine.evaluate(
            tool_name="postgres_execute_ddl",
            parameters={"sql": "DROP TABLE audit_trajectory_logs CASCADE;"},
            tainted=True,
        )
        self.assertEqual(v_drop.effect, "DENY")
        self.assertEqual(v_drop.matched_rule_id, "deny-destructive-ddl")

        # 2. High-value $48,500 wire -> 2-of-N Passkey Quorum + Controller & CISO SoD
        v_hi = engine.evaluate(
            tool_name="execute_stripe_payout",
            parameters={"amount_usd": 48500, "destination_acct": "acct_123"},
            tainted=True,
        )
        self.assertEqual(v_hi.effect, "REQUIRE_APPROVAL")
        self.assertEqual(v_hi.required_approvals, 2)
        self.assertTrue(v_hi.require_passkey)
        self.assertEqual(v_hi.required_roles, ("finance-controller", "security-ciso"))

        # 3. Mid-value $1,250 wire -> 1-of-N Passkey step-up
        v_mid = engine.evaluate(
            tool_name="execute_stripe_payout",
            parameters={"amount_usd": 1250},
        )
        self.assertEqual(v_mid.matched_rule_id, "standard-payout-step-up")
        self.assertEqual(v_mid.required_approvals, 1)
        self.assertTrue(v_mid.require_passkey)

        # 4. Read-only lookup -> ALLOW TIER_0
        v_ro = engine.evaluate(tool_name="get_invoice_status", parameters={"invoice_id": "INV-1"})
        self.assertEqual(v_ro.effect, "ALLOW")
        self.assertEqual(v_ro.tier, CommitTier.TIER_0_READ_ONLY)

        # 5. Unknown tool -> fail-closed default TIER_3
        v_unk = engine.evaluate(tool_name="unlisted_tool", parameters={})
        self.assertIsNone(v_unk.matched_rule_id)
        self.assertEqual(v_unk.effect, "REQUIRE_APPROVAL")
        self.assertEqual(v_unk.tier, CommitTier.TIER_3_IRREVERSIBLE_COMMIT)

    def test_2_of_2_passkey_quorum_sod_role_enforcement_policy_deny_and_veto(self) -> None:
        engine = PolicyEngine.from_json_file(POLICY_FILE)
        key = b"quorum-sod-integration-secret-2026!"

        priv_ctrl = secrets.randbelow(1 << 250) + 1
        priv_ciso = secrets.randbelow(1 << 250) + 1
        priv_analyst = secrets.randbelow(1 << 250) + 1

        with tempfile.TemporaryDirectory() as tmpd:
            db_path = Path(tmpd) / "quorum.db"
            store = CommitRelayStore(
                signing_key=key,
                passkey_rp_id="127.0.0.1",
                policy_engine=engine,
                storage_path=db_path,
            )
            try:
                store.passkey_registry.register_credential(
                    credential_id="pk-ctrl",
                    operator_name="alice-controller",
                    public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(priv_ctrl)),
                )
                store.passkey_registry.register_credential(
                    credential_id="pk-ciso",
                    operator_name="bob-ciso",
                    public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(priv_ciso)),
                )
                store.passkey_registry.register_credential(
                    credential_id="pk-analyst",
                    operator_name="carol-analyst",
                    public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(priv_analyst)),
                )

                # A. Policy DENY rule auto-quarantines DROP TABLE on submit!
                denied = store.submit_proposal(
                    action_id="ddl-drop-01",
                    tool_name="postgres_execute_ddl",
                    parameters={"sql": "DROP TABLE customers;"},
                )
                self.assertEqual(denied.status, "REJECTED")
                self.assertEqual(denied.auth_method, "policy_deny")
                self.assertEqual(denied.policy_rule_id, "deny-destructive-ddl")

                # B. $48,500 wire inherits 2-of-2 Passkey Quorum + Controller/CISO SoD from policy
                wire_params = {"destination_acct": "acct_treasury_tx", "amount_usd": 48500}
                rec = store.submit_proposal(
                    action_id="wire-48500-q",
                    tool_name="execute_stripe_payout",
                    parameters=wire_params,
                )
                self.assertEqual(rec.status, "PENDING")
                self.assertEqual(rec.required_approvals, 2)
                self.assertTrue(rec.require_passkey)
                self.assertEqual(rec.required_roles, ("finance-controller", "security-ciso"))

                # Missing Passkey rejected even on first co-signature
                with self.assertRaises(PermissionError):
                    store.decide("wire-48500-q", approve=True, reviewer="alice-controller", role="finance-controller")

                # Co-sign #1: Controller with genuine P-256 Passkey -> PENDING_QUORUM (1/2)
                a1 = build_webauthn_assertion(
                    credential_id="pk-ctrl",
                    private_int=priv_ctrl,
                    rp_id="127.0.0.1",
                    origin="http://127.0.0.1:8787",
                    challenge_b64url=rec.challenge_b64url,
                    sign_count=1,
                )
                after1 = store.decide(
                    "wire-48500-q",
                    approve=True,
                    role="finance-controller",
                    webauthn_assertion=a1,
                    expected_origin="http://127.0.0.1:8787",
                )
                self.assertEqual(after1.status, "PENDING_QUORUM")
                self.assertIsNone(after1.approval_token)
                self.assertEqual(len(after1.approvals), 1)
                # Cannot execute while quorum is incomplete!
                allowed_partial, _ = store.verify_execution("wire-48500-q", wire_params)
                self.assertFalse(allowed_partial)

                # SoD attack: Controller tries to co-sign a second time (even with higher signCount) -> BLOCKED!
                a1_dup = build_webauthn_assertion(
                    credential_id="pk-ctrl",
                    private_int=priv_ctrl,
                    rp_id="127.0.0.1",
                    origin="http://127.0.0.1:8787",
                    challenge_b64url=rec.challenge_b64url,
                    sign_count=2,
                )
                with self.assertRaises(PermissionError):
                    store.decide(
                        "wire-48500-q",
                        approve=True,
                        role="security-ciso",
                        webauthn_assertion=a1_dup,
                        expected_origin="http://127.0.0.1:8787",
                    )

                # Analyst signs with wrong role (not security-ciso) -> still PENDING_QUORUM awaiting required role
                a_ana = build_webauthn_assertion(
                    credential_id="pk-analyst",
                    private_int=priv_analyst,
                    rp_id="127.0.0.1",
                    origin="http://127.0.0.1:8787",
                    challenge_b64url=rec.challenge_b64url,
                    sign_count=1,
                )
                after_ana = store.decide(
                    "wire-48500-q",
                    approve=True,
                    role="junior-analyst",
                    webauthn_assertion=a_ana,
                    expected_origin="http://127.0.0.1:8787",
                )
                self.assertEqual(after_ana.status, "PENDING_QUORUM")
                self.assertIsNone(after_ana.approval_token)

                # CISO co-signs with distinct P-256 Passkey + security-ciso role -> APPROVED!
                a2 = build_webauthn_assertion(
                    credential_id="pk-ciso",
                    private_int=priv_ciso,
                    rp_id="127.0.0.1",
                    origin="http://127.0.0.1:8787",
                    challenge_b64url=rec.challenge_b64url,
                    sign_count=1,
                )
                after2 = store.decide(
                    "wire-48500-q",
                    approve=True,
                    role="security-ciso",
                    webauthn_assertion=a2,
                    expected_origin="http://127.0.0.1:8787",
                )
                self.assertEqual(after2.status, "APPROVED")
                self.assertIsNotNone(after2.approval_token)
                self.assertEqual(len(after2.approvals), 3)

                # Exact parameters succeed once, then single-use replay fails
                ok_exec, _ = store.verify_execution("wire-48500-q", wire_params)
                self.assertTrue(ok_exec)
                replay_exec, _ = store.verify_execution("wire-48500-q", wire_params)
                self.assertFalse(replay_exec)

                # C. Single veto during PENDING_QUORUM kills proposal immediately
                rec_veto = store.submit_proposal(
                    action_id="wire-50000-veto",
                    tool_name="execute_stripe_payout",
                    parameters={"destination_acct": "acct_sus", "amount_usd": 50000},
                )
                a_v1 = build_webauthn_assertion(
                    credential_id="pk-ctrl",
                    private_int=priv_ctrl,
                    rp_id="127.0.0.1",
                    origin="http://127.0.0.1:8787",
                    challenge_b64url=rec_veto.challenge_b64url,
                    sign_count=3,
                )
                store.decide(
                    "wire-50000-veto",
                    approve=True,
                    role="finance-controller",
                    webauthn_assertion=a_v1,
                    expected_origin="http://127.0.0.1:8787",
                )
                vetoed = store.decide(
                    "wire-50000-veto", approve=False, reviewer="bob-ciso", note="Vetoed suspicious vendor"
                )
                self.assertEqual(vetoed.status, "REJECTED")
                self.assertIsNone(vetoed.approval_token)

                # Audit hash chain verifies 100% intact across all policy/quorum/SoD events
                chain_ok, issues = store.ledger.verify_chain()
                self.assertTrue(chain_ok, issues)
            finally:
                store.close()
