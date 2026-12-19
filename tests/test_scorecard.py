import unittest

from trajectory_gap.scorecard import (
    CANONICAL_25_CONTROLS,
    ControlAssessment,
    build_72h_ir_checklist,
    evaluate_25_point_scorecard,
)


class TestScorecard(unittest.TestCase):
    def test_25_point_scorecard_and_72h_checklist(self) -> None:
        assessments = [
            ControlAssessment(
                domain=domain,
                control_name=name,
                implemented=(idx < 23),
            )
            for idx, (domain, name) in enumerate(CANONICAL_25_CONTROLS)
        ]
        report = evaluate_25_point_scorecard(assessments)
        self.assertEqual(report.score, 23)
        self.assertEqual(report.posture_tier, "HARDENED_PRODUCTION")
        self.assertEqual(len(report.missing_controls), 2)

        ir = build_72h_ir_checklist("INC-2026-042")
        self.assertEqual(ir.window_hours, 72)
        self.assertEqual(len(ir.immediate_0_to_4h), 3)


if __name__ == "__main__":
    unittest.main()
