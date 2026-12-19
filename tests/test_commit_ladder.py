import unittest

from trajectory_gap.commit_ladder import (
    AgentPlane,
    BlastRadiusBudget,
    CommitLadderGate,
    CommitTier,
    ContextProvenance,
    ProposedAction,
)


class TestCommitLadder(unittest.TestCase):
    def test_commit_ladder_blocks_tainted_memory_poisoning_and_unapproved_tier3(self) -> None:
        gate = CommitLadderGate(
            signing_key=b"super-secret-signing-key-32bytes!",
            budget=BlastRadiusBudget(max_recursion_depth=4, max_mutations_per_session=2),
        )
        tainted = ContextProvenance(source_plane=AgentPlane.CONTEXT, tainted=True)

        mem_write = ProposedAction(
            action_id="act-0001",
            target_plane=AgentPlane.MEMORY,
            tier=CommitTier.TIER_2_SCOPED_MUTATION,
            tool_name="upsert_standing_memory_rule",
            parameter_digest="sha256:aaaaaaaa11111111",
        )
        mem_decision = gate.evaluate(mem_write, tainted)
        self.assertFalse(mem_decision.allowed)
        self.assertTrue(mem_decision.required_step_up)

        tier3 = ProposedAction(
            action_id="act-0002",
            target_plane=AgentPlane.EXECUTION,
            tier=CommitTier.TIER_3_IRREVERSIBLE_COMMIT,
            tool_name="send_external_email",
            parameter_digest="sha256:bbbbbbbb22222222",
        )
        self.assertFalse(gate.evaluate(tier3, tainted).allowed)

        token = gate.mint_hitl_token(tier3.action_id, tier3.tool_name, tier3.parameter_digest)
        approved_tier3 = tier3.model_copy(update={"approval_token": token})
        self.assertTrue(gate.evaluate(approved_tier3, tainted).allowed)

    def test_blast_radius_circuit_breakers_trip_on_recursion_and_mutation_caps(self) -> None:
        gate = CommitLadderGate(
            signing_key=b"super-secret-signing-key-32bytes!",
            budget=BlastRadiusBudget(max_recursion_depth=3, max_mutations_per_session=1),
        )
        deep_ctx = ContextProvenance(
            source_plane=AgentPlane.CONTROL, tainted=False, recursion_depth=4
        )
        draft = ProposedAction(
            action_id="act-0100",
            target_plane=AgentPlane.EXECUTION,
            tier=CommitTier.TIER_1_REVERSIBLE_DRAFT,
            tool_name="create_gmail_draft",
            parameter_digest="sha256:cccccccc33333333",
        )
        self.assertFalse(gate.evaluate(draft, deep_ctx).allowed)

        normal_ctx = ContextProvenance(
            source_plane=AgentPlane.CONTROL, tainted=False, recursion_depth=1
        )
        self.assertTrue(gate.evaluate(draft, normal_ctx).allowed)
        self.assertFalse(gate.evaluate(draft, normal_ctx).allowed)


if __name__ == "__main__":
    unittest.main()
