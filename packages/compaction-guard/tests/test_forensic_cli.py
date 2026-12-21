import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

try:
    import pytest
    mark_forensic = pytest.mark.forensic
except ImportError:
    mark_forensic = lambda f: f

from compaction_guard.cli import main as cli_main
from compaction_guard.observability import HashChainedAuditLog


class TestForensicCLI(unittest.TestCase):
    @mark_forensic
    def test_forensic_cli_verify_tamper_and_replay(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            ledger_path = tmp / "forensic.jsonl"
            log = HashChainedAuditLog(ledger_path)
            log.append("policy_evaluation", "read_file", "a" * 64, "p" * 64, True, "authorized", compaction_epoch=1)
            log.append("policy_evaluation", "write_file", "b" * 64, "p" * 64, True, "authorized", compaction_epoch=2)

            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                rc = cli_main(["verify", str(ledger_path), "--json"])
            out = json.loads(buf1.getvalue())
            self.assertEqual(rc, 0)
            self.assertTrue(out["valid"])
            self.assertEqual(out["verified_entries"], 2)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_rep = cli_main(["replay", str(ledger_path), "--json"])
            rep_out = json.loads(buf2.getvalue())
            self.assertEqual(rc_rep, 0)
            self.assertEqual(rep_out["policy_tightening_divergences"], 1)
            self.assertEqual(rep_out["divergences"][0]["tool_name"], "write_file")

            lines = ledger_path.read_text(encoding="utf-8").splitlines()
            mutated = json.loads(lines[0])
            mutated["reason"] = "forged_reason"
            lines[0] = json.dumps(mutated)
            ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc_tamper = cli_main(["verify", str(ledger_path), "--json"])
            tamper_out = json.loads(buf3.getvalue())
            self.assertEqual(rc_tamper, 2)
            self.assertFalse(tamper_out["valid"])
            self.assertIn("entry_hash_tampered_at_seq_1", tamper_out["error"])


if __name__ == "__main__":
    unittest.main()
