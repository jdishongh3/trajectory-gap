import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from trajectory_gap import (
    CommitRelayStore,
    PolicyEngine,
    SQLiteAuditLedger,
    TenantRBACRegistry,
    build_cyclonedx_mcp_bom,
    build_mcp_lock,
    generate_p256_keypair_pem,
    sign_cyclonedx_bom_dsse,
    verify_cyclonedx_bom_dsse,
)
from trajectory_gap.commit_relay import create_relay_http_server

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPersistentSQLiteRBAC(unittest.TestCase):
    def test_rbac_keys_and_revocations_survive_restart_and_chain_to_audit_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            db_path = Path(tmpd) / "rbac_persist.db"
            key = b"persist-rbac-signing-key-2026-v090!"

            # Session 1: Issue agent & controller keys and close ledger
            ledger1 = SQLiteAuditLedger(db_path, signing_key=key)
            rbac1 = TenantRBACRegistry(ledger=ledger1)
            p_agent, raw_agent = rbac1.issue_api_key(
                tenant_id="treasury-prod",
                actor_name="ap-agent",
                scopes=("proposals:submit", "proposals:read"),
            )
            p_ctrl, raw_ctrl = rbac1.issue_api_key(
                tenant_id="treasury-prod",
                actor_name="ctrl@company",
                scopes=("proposals:read", "proposals:decide"),
                roles=("finance-controller",),
            )
            ledger1.close()

            # Session 2: Simulate full container restart -> keys still authenticate, revoke agent key
            ledger2 = SQLiteAuditLedger(db_path, signing_key=key)
            rbac2 = TenantRBACRegistry(ledger=ledger2)
            self.assertEqual(len(rbac2.list_principals()), 2)
            self.assertTrue(
                rbac2.authorize(raw_agent, required_scope="proposals:submit", target_tenant_id="treasury-prod").authorized
            )
            self.assertTrue(
                rbac2.authorize(
                    raw_ctrl,
                    required_scope="proposals:decide",
                    target_tenant_id="treasury-prod",
                    claimed_role="finance-controller",
                ).authorized
            )
            self.assertTrue(rbac2.revoke_key(p_agent.key_id))
            ledger2.close()

            # Session 3: Restart again -> revoked agent key stays revoked, controller active, hash chain intact
            ledger3 = SQLiteAuditLedger(db_path, signing_key=key)
            rbac3 = TenantRBACRegistry(ledger=ledger3)
            self.assertFalse(
                rbac3.authorize(raw_agent, required_scope="proposals:submit", target_tenant_id="treasury-prod").authorized
            )
            self.assertTrue(
                rbac3.authorize(raw_ctrl, required_scope="proposals:decide", target_tenant_id="treasury-prod").authorized
            )
            chain_ok, issues = ledger3.verify_chain()
            self.assertTrue(chain_ok, issues)
            event_types = [ev.event_type for ev in ledger3.list_events()]
            self.assertIn("API_KEY_ISSUED", event_types)
            self.assertIn("API_KEY_REVOKED", event_types)
            self.assertEqual(p_ctrl.tenant_id, "treasury-prod")
            ledger3.close()

    def test_cli_key_issue_list_and_revoke_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            db_p = Path(tmpd) / "cli_keys.db"
            env = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            p_issue = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "trajectory_gap.cli",
                    "key-issue",
                    "--db",
                    str(db_p),
                    "--tenant",
                    "finance-ops",
                    "--actor",
                    "controller-cli",
                    "--scopes",
                    "proposals:read,proposals:decide",
                    "--roles",
                    "finance-controller",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            issued = json.loads(p_issue.stdout)
            self.assertTrue(issued["api_key"].startswith("tgk_k_"))
            key_id = issued["principal"]["key_id"]

            p_list = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "trajectory_gap.cli",
                    "key-list",
                    "--db",
                    str(db_p),
                    "--tenant",
                    "finance-ops",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            listed = json.loads(p_list.stdout)
            self.assertEqual(len(listed["keys"]), 1)
            self.assertNotIn("api_key", listed["keys"][0])
            self.assertFalse(listed["keys"][0]["revoked"])

            p_rev = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "trajectory_gap.cli",
                    "key-revoke",
                    "--db",
                    str(db_p),
                    "--key-id",
                    key_id,
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertTrue(json.loads(p_rev.stdout)["revoked"])


class TestCycloneDX16BomAndDsse(unittest.TestCase):
    def test_cyclonedx_1_6_ai_bom_purl_policy_cbom_and_p256_dsse_signing(self) -> None:
        cfg = {
            "mcpServers": {
                "github-mcp": {
                    "command": "npx",
                    "args": ["@modelcontextprotocol/server-github@1.4.2"],
                    "env": {"GITHUB_TOKEN": "${GITHUB_PAT}"},
                },
                "pypi-mcp": {
                    "command": "uvx",
                    "args": ["mcp-server-sqlite==0.4.1"],
                },
                "oci-mcp": {
                    "command": "docker",
                    "args": [
                        "run",
                        "--rm",
                        "ghcr.io/enterprise/mcp-billing@sha256:" + ("a" * 64),
                    ],
                },
                "remote-ro": {
                    "url": "https://mcp.enterprise.example/v1.2/invoices",
                },
            }
        }
        lock_doc = build_mcp_lock(cfg)
        policy = PolicyEngine.from_json_file(REPO_ROOT / "examples" / "enterprise_policy.json")
        bom = build_cyclonedx_mcp_bom(
            lock_doc,
            policy_engine=policy,
            application_name="treasury-copilot",
            application_version="2.1.0",
        )
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertEqual(bom["metadata"]["component"]["name"], "treasury-copilot")

        by_ref = {c["bom-ref"]: c for c in bom["components"]}
        self.assertEqual(
            by_ref["mcp-server:github-mcp"]["purl"],
            "pkg:npm/%40modelcontextprotocol/server-github@1.4.2",
        )
        self.assertEqual(by_ref["mcp-server:pypi-mcp"]["purl"], "pkg:pypi/mcp-server-sqlite@0.4.1")
        self.assertTrue(by_ref["mcp-server:oci-mcp"]["purl"].startswith("pkg:oci/mcp-billing@sha256:"))
        self.assertEqual(by_ref["mcp-server:remote-ro"]["type"], "service")
        self.assertIn("policy:trajectorygate-enterprise-treasury-v1", by_ref)
        self.assertIn("crypto:ecdsa-p256-sha256", by_ref)

        # Sign & verify CycloneDX 1.6 BOM with NIST P-256 DSSE envelope
        _, priv_pem, pub_pem, _ = generate_p256_keypair_pem()
        dsse = sign_cyclonedx_bom_dsse(bom, priv_pem, signer_id="ciso-compliance@company")
        ok, msg = verify_cyclonedx_bom_dsse(bom, dsse, trusted_public_key=pub_pem)
        self.assertTrue(ok, msg)

        # Tamper BOM component -> verification fails
        tampered_bom = json.loads(json.dumps(bom))
        tampered_bom["metadata"]["component"]["version"] = "9.9.9-rogue"
        ok_bad, reason = verify_cyclonedx_bom_dsse(tampered_bom, dsse, trusted_public_key=pub_pem)
        self.assertFalse(ok_bad)
        self.assertEqual(reason, "bom_payload_digest_mismatch")


class TestObservabilityAndDeployKit(unittest.TestCase):
    def test_relay_healthz_readyz_and_prometheus_metrics_endpoints(self) -> None:
        store = CommitRelayStore(signing_key=b"metrics-test-signing-key-2026!")
        rbac = TenantRBACRegistry(ledger=store.ledger)
        rbac.issue_api_key(
            tenant_id="obs-tenant",
            actor_name="obs-agent",
            scopes=("proposals:submit", "proposals:read"),
        )
        store.submit_proposal(
            action_id="obs-wire-01",
            tool_name="execute_stripe_payout",
            parameters={"amount_usd": 1200},
            tenant_id="obs-tenant",
        )
        srv = create_relay_http_server(store, host="127.0.0.1", port=0, rbac_registry=rbac)
        port = srv.server_address[1]
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                hz = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(hz["status"], "ok")
                self.assertTrue(hz["rbac_enabled"])

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn("trajectorygate_relay_uptime_seconds", body)
                self.assertIn('trajectorygate_relay_proposals_total{status="PENDING"} 1', body)
                self.assertIn("trajectorygate_relay_rbac_keys_active 1", body)
                self.assertIn('trajectorygate_relay_audit_events_total{event_type="PROPOSAL_SUBMITTED"} 1', body)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_hardened_container_k8s_and_grafana_deploy_assets_present_and_valid(self) -> None:
        dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn("/healthz", dockerfile)

        compose = (REPO_ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("read_only: true", compose)
        self.assertIn("no-new-privileges:true", compose)

        k8s = (REPO_ROOT / "deploy" / "k8s-deployment.yaml").read_text(encoding="utf-8")
        for req in (
            "runAsNonRoot: true",
            "readOnlyRootFilesystem: true",
            "allowPrivilegeEscalation: false",
            "RuntimeDefault",
            "prometheus.io/scrape",
            "/healthz",
        ):
            self.assertIn(req, k8s)

        grafana = json.loads(
            (REPO_ROOT / "deploy" / "grafana-dashboard.json").read_text(encoding="utf-8")
        )
        self.assertEqual(grafana["uid"], "trajectorygate-control-plane-v090")
        self.assertGreaterEqual(len(grafana["panels"]), 6)


if __name__ == "__main__":
    unittest.main()
