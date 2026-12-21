import io
import json
import os
import secrets
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from compaction_guard import __version__
from compaction_guard.cli import main as cli_main
from compaction_guard.executor import main as executor_main
from compaction_guard.observability import HashChainedAuditLog, S3WormNotarizer
from compaction_guard.sidecar import main as sidecar_main


def _noop_mark(fn: Any) -> Any:
    return fn


try:
    import pytest

    mark_forensic = pytest.mark.forensic
except ImportError:
    mark_forensic = _noop_mark

PKG_ROOT = Path(__file__).resolve().parent.parent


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

    @mark_forensic
    def test_doctor_ciso_env_secret_worm_traversal_and_v1_ga_parity(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["doctor", "--json"])
        report = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        self.assertTrue(report["all_passed"])
        self.assertEqual(report["version"], "1.0.1")
        self.assertEqual(report["passed_count"], 16)
        self.assertEqual(report["total_count"], 16)

        # ciso-approve reads key from environment without exposing secret on argv
        prev_env = os.environ.get("CG_CISO_SECRET_HEX")
        try:
            os.environ["CG_CISO_SECRET_HEX"] = secrets.token_hex(32)
            buf_ciso = io.StringIO()
            with redirect_stdout(buf_ciso):
                rc_ciso = cli_main(["ciso-approve", "--tool", "transfer_funds", "--args-sha256", "c" * 64])
            self.assertEqual(rc_ciso, 0)
            tok_doc = json.loads(buf_ciso.getvalue())
            self.assertEqual(len(tok_doc["approval_token"].split(":")), 4)
        finally:
            if prev_env is None:
                os.environ.pop("CG_CISO_SECRET_HEX", None)
            else:
                os.environ["CG_CISO_SECRET_HEX"] = prev_env

        # sidecar & executor --check-config smoke checks
        buf_sc = io.StringIO()
        with redirect_stdout(buf_sc):
            self.assertEqual(sidecar_main(["--check-config"]), 0)
        self.assertEqual(json.loads(buf_sc.getvalue())["version"], "1.0.1")

        buf_ex = io.StringIO()
        with redirect_stdout(buf_ex):
            self.assertEqual(executor_main(["--check-config"]), 0)
        self.assertEqual(json.loads(buf_ex.getvalue())["version"], "1.0.1")

        # S3WormNotarizer rejects path-traversal checkpoint IDs
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            lp = tmp / "clean.jsonl"
            HashChainedAuditLog(lp).append("policy_evaluation", "read_file", "a" * 64, "p" * 64, True, "ok")
            notarizer = S3WormNotarizer("bucket", "arn:aws:kms:us-east-1:123456789012:key/k", spool_dir=tmp / "spool")
            with self.assertRaises(ValueError):
                notarizer.notarize_checkpoint(lp, "../../escape")

        # Milestone v1.0.1 GA packaging & PEP 561 parity
        self.assertEqual(__version__, "1.0.1")
        self.assertTrue((PKG_ROOT / "src" / "compaction_guard" / "py.typed").is_file())
        self.assertTrue((PKG_ROOT / "CHANGELOG.md").is_file())
        pyproject = (PKG_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "1.0.1"', pyproject)
        self.assertIn('license = "Apache-2.0"', pyproject)
        self.assertIn("Development Status :: 5 - Production/Stable", pyproject)
        compose = (PKG_ROOT / "docker-compose.sidecar.yml").read_text(encoding="utf-8")
        self.assertIn("compaction-executor", compose)
        self.assertIn("trajectorygate-compaction-guard:1.0.1", compose)


if __name__ == "__main__":
    unittest.main()
