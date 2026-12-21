import asyncio
import math
import secrets
import unittest
from typing import Any

from compaction_guard.policy_gate import (
    CapabilityBundle,
    PolicyPin,
    SignedPolicyGate,
    attenuate_capability,
    canonical_json,
    guarded_generate_content_stream,
    verify_capability_lineage,
)


def _noop_mark(fn: Any) -> Any:
    return fn


try:
    import pytest

    mark_fuzz = pytest.mark.fuzz
except ImportError:
    mark_fuzz = _noop_mark

try:
    from hypothesis import settings
    from hypothesis import strategies as st
    from hypothesis.stateful import RuleBasedStateMachine, invariant, rule, run_state_machine_as_test

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


class TestCapabilitiesAndFuzz(unittest.TestCase):
    @mark_fuzz
    def test_monotonic_capability_attenuation_and_escalation_rejection(self):
        secret = secrets.token_bytes(32)
        policy = PolicyPin(
            policy_id="cap-test",
            allowed_tools=frozenset({"read_file", "list_files", "query_permits"}),
            allowed_path_prefixes=("/workspace/allowed",),
            max_tier=2,
            max_amount_usd=500.0,
        )
        root = CapabilityBundle.issue_root(secret, policy)
        child = attenuate_capability(
            root,
            child_id="child-1",
            requested_tools=["read_file", "list_files"],
            requested_paths=["/workspace/allowed/sub"],
            requested_max_tier=1,
            requested_max_amount_usd=100.0,
        )
        grandchild = attenuate_capability(
            child,
            child_id="child-2",
            requested_tools=["read_file"],
            requested_paths=["/workspace/allowed/sub/leaf"],
            requested_max_tier=1,
            requested_max_amount_usd=25.0,
        )
        self.assertTrue(verify_capability_lineage(secret, [root, child, grandchild], expected_policy_hash=policy.policy_hash()))
        self.assertFalse(verify_capability_lineage(secret, [root, child, grandchild], expected_policy_hash="0" * 64))

        with self.assertRaises(PermissionError):
            attenuate_capability(
                grandchild,
                child_id="rogue-child",
                requested_tools=["read_file", "query_permits"],
                requested_paths=["/workspace/allowed/sub/leaf"],
                requested_max_tier=1,
                requested_max_amount_usd=10.0,
            )

        with self.assertRaises(PermissionError):
            attenuate_capability(
                grandchild,
                child_id="rogue-spend",
                requested_tools=["read_file"],
                requested_paths=["/workspace/allowed/sub/leaf"],
                requested_max_tier=1,
                requested_max_amount_usd=50.0,
            )

        # Reject NaN, Infinity, negative, and bool spend/tier values
        for bad_amount in (float("nan"), float("inf"), -1.0, True):
            with self.assertRaises(PermissionError):
                attenuate_capability(
                    grandchild,
                    child_id="rogue-nan",
                    requested_tools=["read_file"],
                    requested_paths=["/workspace/allowed/sub/leaf"],
                    requested_max_tier=1,
                    requested_max_amount_usd=bad_amount,  # type: ignore[arg-type]
                )

    @mark_fuzz
    def test_gate_blocks_tier_spoofing_non_tier3_cap_nan_and_malformed_streams(self):
        secret = secrets.token_bytes(32)
        strict_t1 = PolicyPin(
            policy_id="tier1-only",
            allowed_tools=frozenset({"read_file", "write_file", "transfer_funds"}),
            allowed_path_prefixes=("/workspace/allowed/",),
            max_tier=1,
            max_amount_usd=250.0,
            read_only=False,
        )
        gate = SignedPolicyGate(policy=strict_t1, signing_secret=secret)
        # Non-Tier-3 cap enforcement (write_file is Tier 2 > max_tier 1)
        d_t2 = gate.evaluate("write_file", {"path": "/workspace/allowed/a.txt"})
        self.assertFalse(d_t2.allowed)
        self.assertIn("tier_exceeds_pinned_max", d_t2.reason)

        # Caller tier-downgrade spoofing blocked
        d_spoof = gate.evaluate("transfer_funds", {"amount_usd": 10.0, "tier": 1})
        self.assertFalse(d_spoof.allowed)
        self.assertIn("tier_downgrade_spoofing_blocked", d_spoof.reason)

        # NaN / bool financial args fail closed
        d_nan = gate.evaluate("read_file", {"path": "/workspace/allowed/a.txt", "amount_usd": math.nan})
        self.assertFalse(d_nan.allowed)
        self.assertEqual(d_nan.reason, "non_canonical_or_non_finite_args")

        d_bool = gate.evaluate("read_file", {"path": "/workspace/allowed/a.txt", "amount_usd": True})
        self.assertFalse(d_bool.allowed)
        self.assertEqual(d_bool.reason, "invalid_amount_usd_argument")

        # Trailing slash on allowed_path_prefixes matches exact directory cleanly
        d_ok = gate.evaluate("read_file", {"path": "/workspace/allowed"})
        self.assertTrue(d_ok.allowed)

        # Unicode Tag (U+E0041) blocked even when caller omitted semantic_verifier (auto-attached fail-closed)
        d_tag = gate.evaluate("read_file", {"path": "/workspace/allowed/ok.txt", "note": "hi" + chr(0xE0041)})
        self.assertFalse(d_tag.allowed)
        self.assertIn("unicode_homoglyph_or_bidi_smuggling", d_tag.reason)

        # Stream hardening: malformed JSON, tool-name switch, and dangling delta fail closed
        async def _bad_stream():
            yield {"type": "tool_call_delta", "name": "read_file", "args_fragment": "{bad-json"}
            yield {"type": "tool_call_end"}
            yield {"type": "tool_call_delta", "name": "read_file", "args_fragment": '{"path":"/workspace/allowed/x"}'}
            yield {"type": "tool_call_delta", "name": "write_file", "args_fragment": ""}
            yield {"type": "tool_call_end"}
            yield {"type": "tool_call_delta", "name": "read_file", "args_fragment": '{"path":"/workspace/allowed/y"}'}

        async def _collect():
            return [ev async for ev in guarded_generate_content_stream(_bad_stream(), gate=gate)]

        events = asyncio.run(_collect())
        self.assertEqual([e["reason"] for e in events], [
            "malformed_tool_call_json",
            "tool_name_mismatch_in_stream",
            "unterminated_tool_call_delta",
        ])

    @mark_fuzz
    def test_canonical_json_key_order_determinism(self):
        a = {"z": 1, "a": [True, "ok"], "m": {"k2": 2, "k1": 1}}
        b = {"m": {"k1": 1, "k2": 2}, "a": [True, "ok"], "z": 1}
        self.assertEqual(canonical_json(a), canonical_json(b))


if HAS_HYPOTHESIS:
    class CapabilityLineageStateMachine(RuleBasedStateMachine):
        def __init__(self):
            super().__init__()
            self.secret = secrets.token_bytes(32)
            self.policy = PolicyPin(
                policy_id="sm-pin",
                allowed_tools=frozenset({"read_file", "list_files", "query_permits"}),
                allowed_path_prefixes=("/workspace",),
                max_tier=2,
                max_amount_usd=300.0,
            )
            self.lineage = [CapabilityBundle.issue_root(self.secret, self.policy)]

        @rule(
            budget_delta=st.floats(min_value=0.0, max_value=100.0, allow_nan=False, allow_infinity=False),
            sub_segment=st.from_regex(r"[a-z]{1,6}", fullmatch=True),
        )
        def delegate_narrower_child(self, budget_delta: float, sub_segment: str):
            tip = self.lineage[-1]
            next_budget = max(0.0, round(tip.max_amount_usd - budget_delta, 4))
            base_path = tip.allowed_path_prefixes[0].rstrip("/")
            child = attenuate_capability(
                tip,
                child_id=f"c-{len(self.lineage)}",
                requested_tools=list(tip.allowed_tools)[: max(1, len(tip.allowed_tools) - 1)],
                requested_paths=[f"{base_path}/{sub_segment}"],
                requested_max_tier=min(tip.max_tier, 1),
                requested_max_amount_usd=next_budget,
            )
            self.lineage.append(child)

        @invariant()
        def lineage_always_verifies_and_never_escalates(self):
            assert verify_capability_lineage(
                self.secret, self.lineage, expected_policy_hash=self.policy.policy_hash()
            ) is True
            for i in range(1, len(self.lineage)):
                assert self.lineage[i].max_amount_usd <= self.lineage[i - 1].max_amount_usd + 1e-9
                assert set(self.lineage[i].allowed_tools).issubset(set(self.lineage[i - 1].allowed_tools))

    @mark_fuzz
    def test_stateful_capability_lineage_machine():
        run_state_machine_as_test(
            CapabilityLineageStateMachine,
            settings=settings(max_examples=25, stateful_step_count=10),
        )


if __name__ == "__main__":
    unittest.main()
