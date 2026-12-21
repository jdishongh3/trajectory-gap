import secrets
import unittest

try:
    import pytest
    mark_fuzz = pytest.mark.fuzz
except ImportError:
    mark_fuzz = lambda f: f

from compaction_guard.policy_gate import (
    CapabilityBundle,
    PolicyPin,
    attenuate_capability,
    canonical_json,
    verify_capability_lineage,
)

try:
    from hypothesis import given, settings, strategies as st
    from hypothesis.stateful import RuleBasedStateMachine, rule, invariant, run_state_machine_as_test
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
        self.assertTrue(verify_capability_lineage(secret, [root, child, grandchild]))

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
            assert verify_capability_lineage(self.secret, self.lineage) is True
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
