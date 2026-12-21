import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from trajectory_gap import (
    CommitRelayStore,
    SQLiteAuditLedger,
    TenantRBACRegistry,
    __version__,
    run_security_doctor,
)
from trajectory_gap.bom_exporter import TRAJECTORYGATE_VERSION as BOM_VER
from trajectory_gap.sarif_exporter import TRAJECTORYGATE_VERSION as SARIF_VER

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestV1GAChaosAndDoctor(unittest.TestCase):
    def test_security_doctor_passes_all_12_controls_and_workspace_cli(self) -> None:
        report = run_security_doctor(
            config_path=REPO_ROOT / "examples" / "sample_mcp.json",
            lockfile_path=REPO_ROOT / "examples" / "sample_mcp.lock",
            policy_path=REPO_ROOT / "examples" / "enterprise_policy.json",
        )
        self.assertTrue(report.all_passed, [c.model_dump() for c in report.controls if not c.passed])
        self.assertEqual(report.passed_count, 12)
        self.assertEqual(report.total_count, 12)
        self.assertEqual(report.version, "1.0.0")
        self.assertTrue(report.workspace_checks["mcp_lock"]["verified"])
        self.assertEqual(report.workspace_checks["policy"]["rule_count"], 4)

        env = {
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "trajectory_gap.cli",
                "doctor",
                "--config",
                str(REPO_ROOT / "examples" / "sample_mcp.json"),
                "--lockfile",
                str(REPO_ROOT / "examples" / "sample_mcp.lock"),
                "--policy",
                str(REPO_ROOT / "examples" / "enterprise_policy.json"),
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        cli_doc = json.loads(proc.stdout)
        self.assertTrue(cli_doc["all_passed"])
        self.assertEqual(cli_doc["passed_count"], 12)

    def test_concurrent_10_thread_replay_race_allows_exactly_one_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            db_path = Path(tmpd) / "race_wal.db"
            store = CommitRelayStore(
                signing_key=b"v1-ga-race-condition-key-2026!",
                storage_path=db_path,
            )
            try:
                rec = store.submit_proposal(
                    action_id="race-wire-001",
                    tool_name="execute_stripe_payout",
                    parameters={"destination_acct": "acct_race", "amount_usd": 48500},
                )
                store.decide(rec.action_id, approve=True, reviewer="ops-race")

                barrier = threading.Barrier(10)

                def _attempt(_: int) -> bool:
                    barrier.wait(timeout=5)
                    allowed, _ = store.verify_execution(
                        rec.action_id,
                        {"destination_acct": "acct_race", "amount_usd": 48500},
                    )
                    return allowed

                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                    results = list(pool.map(_attempt, range(10)))

                self.assertEqual(results.count(True), 1, f"Expected exactly 1 winner, got {results}")
                self.assertEqual(results.count(False), 9)
                chain_ok, issues = store.ledger.verify_chain()
                self.assertTrue(chain_ok, issues)
            finally:
                store.close()

    def test_concurrent_sqlite_wal_rbac_issuance_and_revocation_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            db_path = Path(tmpd) / "rbac_race.db"
            ledger = SQLiteAuditLedger(db_path, signing_key=b"rbac-race-key-2026!")
            rbac = TenantRBACRegistry(ledger=ledger)
            try:
                def _issue(idx: int) -> tuple[str, str]:
                    p, raw = rbac.issue_api_key(
                        tenant_id=f"tenant-{idx % 3}",
                        actor_name=f"worker-{idx}",
                        scopes=("proposals:submit", "proposals:read"),
                    )
                    return p.key_id, raw

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    issued = list(pool.map(_issue, range(12)))

                self.assertEqual(len(rbac.list_principals()), 12)
                for key_id, raw in issued[:4]:
                    self.assertTrue(rbac.revoke_key(key_id))
                    self.assertIsNone(rbac.authenticate(raw))
                for _, raw in issued[4:]:
                    self.assertIsNotNone(rbac.authenticate(raw))

                chain_ok, issues = ledger.verify_chain()
                self.assertTrue(chain_ok, issues)
            finally:
                ledger.close()

    def test_v1_ga_version_parity_and_pep561_py_typed(self) -> None:
        self.assertEqual(__version__, "1.0.0")
        self.assertEqual(BOM_VER, __version__)
        self.assertEqual(SARIF_VER, __version__)
        self.assertTrue((REPO_ROOT / "src" / "trajectory_gap" / "py.typed").is_file())
        self.assertTrue((REPO_ROOT / "CHANGELOG.md").is_file())

        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "1.0.0"', pyproject)
        self.assertIn("Development Status :: 5 - Production/Stable", pyproject)

        compose = (REPO_ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
        k8s = (REPO_ROOT / "deploy" / "k8s-deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("trajectorygate:1.0.0", compose)
        self.assertIn("trajectory-gap:1.0.0", k8s)


if __name__ == "__main__":
    unittest.main()
