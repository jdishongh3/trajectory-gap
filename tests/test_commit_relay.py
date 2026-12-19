import unittest

from trajectory_gap.commit_relay import CommitRelayStore, render_console_html


class TestCommitRelay(unittest.TestCase):
    def test_out_of_band_approval_mints_parameter_bound_token_and_blocks_toctou_swap(self) -> None:
        store = CommitRelayStore(signing_key=b"relay-unit-test-signing-secret-2026")
        params = {"recipient": "vendor@trusted.example", "amount_usd": 2500}
        rec = store.submit_proposal(
            action_id="wire-2500",
            tool_name="execute_wire",
            parameters=params,
            tainted=True,
            taint_source_summary="Inbound invoice PDF",
        )
        self.assertEqual(rec.status, "PENDING")

        # Cannot execute while PENDING
        allowed_pending, _ = store.verify_execution("wire-2500", params)
        self.assertFalse(allowed_pending)

        # Operator approves out-of-band
        decided = store.decide("wire-2500", approve=True, reviewer="ciso@company")
        self.assertEqual(decided.status, "APPROVED")
        self.assertIsNotNone(decided.approval_token)

        # TOCTOU parameter swap ($25,000 instead of approved $2,500) MUST be rejected!
        allowed_swapped, _ = store.verify_execution(
            "wire-2500", {"recipient": "vendor@trusted.example", "amount_usd": 25000}
        )
        self.assertFalse(allowed_swapped)

        # Exact approved parameters succeed
        allowed_exact, _ = store.verify_execution("wire-2500", params)
        self.assertTrue(allowed_exact)

        # Console HTML renders cleanly with escaped content
        html_doc = render_console_html(store.list_all())
        self.assertIn("TrajectoryGate", html_doc)
        self.assertIn("execute_wire", html_doc)
