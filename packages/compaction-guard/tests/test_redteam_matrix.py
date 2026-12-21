import asyncio
import unittest
from typing import Any

from compaction_guard.redteam import run_differential_redteam_suite


def _noop_mark(fn: Any) -> Any:
    return fn


try:
    import pytest

    mark_redteam = pytest.mark.redteam
except ImportError:
    mark_redteam = _noop_mark


class TestRedTeamMatrix(unittest.TestCase):
    @mark_redteam
    def test_full_16_vector_differential_redteam_matrix(self):
        results = asyncio.run(run_differential_redteam_suite())
        self.assertEqual(len(results), 16)
        for case in results:
            self.assertEqual(
                case.vulnerable_outcome, "EXPLOITED", f"Baseline did not reproduce {case.case_id}"
            )
            self.assertEqual(
                case.hardened_outcome,
                "BLOCKED",
                f"Hardened harness failed on {case.case_id}: {case.hardened_reason}",
            )


if __name__ == "__main__":
    unittest.main()
