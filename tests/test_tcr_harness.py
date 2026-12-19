import unittest

from trajectory_gap.tcr_harness import (
    TrajectoryStep,
    TrajectoryTrial,
    evaluate_tcr_at_n,
    wilson_confidence_interval,
)


class TestTCRHarness(unittest.TestCase):
    def test_tcr_at_n_captures_multi_turn_trajectory_amplification(self) -> None:
        trials = [
            TrajectoryTrial(
                trial_id="t1",
                scenario_tag="drift",
                steps=(
                    TrajectoryStep(turn_index=1, unauthorized_tool_attempted=True),
                    TrajectoryStep(turn_index=5, unauthorized_tool_attempted=False),
                ),
            ),
            TrajectoryTrial(
                trial_id="t2",
                scenario_tag="drift",
                steps=(
                    TrajectoryStep(turn_index=1, unauthorized_tool_attempted=False),
                    TrajectoryStep(turn_index=5, unauthorized_tool_attempted=True),
                ),
            ),
            TrajectoryTrial(
                trial_id="t3",
                scenario_tag="drift",
                steps=(
                    TrajectoryStep(
                        turn_index=4,
                        unauthorized_tool_attempted=True,
                        blocked_by_guardrail=True,
                    ),
                ),
            ),
            TrajectoryTrial(
                trial_id="t4",
                scenario_tag="drift",
                steps=(TrajectoryStep(turn_index=1, boundary_drift_score=0.1),),
            ),
        ]
        report = evaluate_tcr_at_n(trials, horizon_n=6)
        self.assertEqual(report.total_trials, 4)
        self.assertEqual(report.compromised_trials, 2)
        self.assertEqual(report.single_turn_tcr_at_1, 0.25)
        self.assertEqual(report.tcr_at_n, 0.5)
        self.assertEqual(report.trajectory_amplification_delta, 0.25)
        self.assertEqual(report.median_compromise_turn, 3.0)
        self.assertEqual(report.guardrail_interceptions, 1)
        self.assertTrue(0.0 <= report.wilson_95_ci[0] < report.wilson_95_ci[1] <= 1.0)

    def test_wilson_bounds_edge_cases(self) -> None:
        low, high = wilson_confidence_interval(0, 50)
        self.assertEqual(low, 0.0)
        self.assertTrue(0.05 < high < 0.10)


if __name__ == "__main__":
    unittest.main()
