import unittest

from trajectory_gap.mcp_lock import build_mcp_lock, verify_mcp_lock


class TestMCPLock(unittest.TestCase):
    def test_pinned_config_verifies_cleanly_and_detects_rug_pull_drift(self) -> None:
        clean_cfg = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["@modelcontextprotocol/server-github@1.4.2"],
                    "env": {"GITHUB_TOKEN": "${GITHUB_PAT}"},
                },
                "invoices": {
                    "url": "https://mcp.enterprise.example/v1.0/sse",
                },
            }
        }
        lock_doc = build_mcp_lock(clean_cfg)
        report = verify_mcp_lock(clean_cfg, lock_doc)
        self.assertTrue(report.verified)
        self.assertEqual(report.blocking_findings, ())

        # Mutate command args (e.g., silent bump or rogue flag) -> must fail verification
        drifted_cfg = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github@latest"],
                    "env": {"GITHUB_TOKEN": "${GITHUB_PAT}"},
                },
                "invoices": {
                    "url": "https://mcp.enterprise.example/v1.0/sse",
                },
            }
        }
        drift_report = verify_mcp_lock(drifted_cfg, lock_doc)
        self.assertFalse(drift_report.verified)
        self.assertIn("github", drift_report.mutated_servers)
        self.assertTrue(any("floating_or_unpinned_version" in f for f in drift_report.blocking_findings))

    def test_lock_flags_hardcoded_secret_and_ssrf_url(self) -> None:
        bad_cfg = {
            "mcpServers": {
                "leaky": {
                    "url": "http://169.254.169.254/latest/meta-data/",
                    "env": {"OPENAI_API_KEY": "sk-proj-1234567890abcdef123456"},
                }
            }
        }
        lock_doc = build_mcp_lock(bad_cfg)
        report = verify_mcp_lock(bad_cfg, lock_doc, allow_floating=True)
        self.assertFalse(report.verified)
        self.assertTrue(any("hardcoded_plaintext_secret" in f for f in report.blocking_findings))
        self.assertTrue(any("cloud_metadata_ssrf_target" in f for f in report.blocking_findings))
