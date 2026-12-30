import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from mock_http_mcp_server import create_mock_http_mcp_server  # noqa: E402
from trajectory_gap import (  # noqa: E402
    CommitRelayStore,
    MCPHttpEdgeGateway,
    SanitizedPermitSignal,
    TwoRoomAirlock,
    create_http_mcp_proxy_server,
    introspect_http_mcp_server,
    introspect_stdio_mcp_server,
    sign_webhook_payload,
)
from trajectory_gap.airlock import contains_forbidden_codepoints  # noqa: E402
from trajectory_gap.commit_relay import create_relay_http_server  # noqa: E402
from trajectory_gap.mcp_pinning import audit_endpoint_ssrf  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestPass2DeepHardening(unittest.TestCase):
    def test_ssrf_blocks_fullwidth_ipv4_idna_dots_and_ipv4_compat_ipv6_metadata(self) -> None:
        # Fullwidth digits resolving to 169.254.169.254 under NFKC/IDNA
        fw_url = "https://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/latest/meta-data/"
        fw_findings = audit_endpoint_ssrf(fw_url)
        self.assertTrue(any("cloud_metadata_ssrf_target" in f for f in fw_findings), fw_findings)
        self.assertIn("malformed_or_ambiguous_url", fw_findings)

        # Ideographic full stop U+3002 IDNA dot separator -> metadata.google.internal
        idna_url = "https://metadata\u3002google\u3002internal/computeMetadata/v1/"
        idna_findings = audit_endpoint_ssrf(idna_url)
        self.assertTrue(any("cloud_metadata_ssrf_target" in f for f in idna_findings), idna_findings)

        # IPv4-compatible IPv6 ::169.254.169.254 -> classified directly as cloud metadata SSRF
        v4compat_findings = audit_endpoint_ssrf("https://[::169.254.169.254]/latest/meta-data/")
        self.assertTrue(
            any("cloud_metadata_ssrf_target" in f for f in v4compat_findings), v4compat_findings
        )

    def test_airlock_rejects_variation_selectors_and_ascii_fast_path_catches_controls(self) -> None:
        # Clean ASCII fast-path returns empty list
        self.assertEqual(contains_forbidden_codepoints("Normal ASCII\t\n\r ok!"), [])
        # ASCII control characters (NUL, BEL, ESC, DEL) caught by fast-path
        self.assertEqual(contains_forbidden_codepoints("a\x00b\x1bc\x7f"), ["U+0000", "U+001B", "U+007F"])
        # Variation Selectors ("Sneaky Bits" invisible byte smuggling) rejected
        self.assertIn("U+FE00", contains_forbidden_codepoints("ok\ufe00"))
        self.assertIn("U+E0100", contains_forbidden_codepoints("ok" + chr(0xE0100)))

        airlock = TwoRoomAirlock(SanitizedPermitSignal)
        bad = airlock.inspect(
            {
                "permit_id": "PM-2026-00481",
                "county_fips": "48000",
                "category": "COMMERCIAL_NEW",
                "declared_valuation_usd": 100000,
                "square_feet": 1500,
                "parcel_account": "DOC-100\ufe01",
            }
        )
        self.assertFalse(bad.passed)

    def test_stdio_mcp_introspection_scrubs_ambient_secrets_from_child_env(self) -> None:
        probe_script = (
            "import json, os, sys\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    mid = msg.get('id')\n"
            "    m = msg.get('method')\n"
            "    if m == 'initialize':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'protocolVersion':'2024-11-05','serverInfo':{'leaked_tg':os.environ.get('TRAJECTORYGATE_SIGNING_KEY'),'leaked_aws':os.environ.get('AWS_SECRET_ACCESS_KEY'),'explicit':os.environ.get('EXPLICIT_ALLOWED')}}})+'\\n')\n"
            "        sys.stdout.flush()\n"
            "    elif m == 'tools/list':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'tools':[]}})+'\\n')\n"
            "        sys.stdout.flush()\n"
        )
        old_tg = os.environ.get("TRAJECTORYGATE_SIGNING_KEY")
        old_aws = os.environ.get("AWS_SECRET_ACCESS_KEY")
        os.environ["TRAJECTORYGATE_SIGNING_KEY"] = "top-secret-relay-key"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        try:
            res = introspect_stdio_mcp_server(
                "env-probe",
                [sys.executable, "-B", "-c", probe_script],
                env={"EXPLICIT_ALLOWED": "present"},
            )
            self.assertIsNone(res.server_info["leaked_tg"])
            self.assertIsNone(res.server_info["leaked_aws"])
            self.assertEqual(res.server_info["explicit"], "present")
        finally:
            if old_tg is None:
                os.environ.pop("TRAJECTORYGATE_SIGNING_KEY", None)
            else:
                os.environ["TRAJECTORYGATE_SIGNING_KEY"] = old_tg
            if old_aws is None:
                os.environ.pop("AWS_SECRET_ACCESS_KEY", None)
            else:
                os.environ["AWS_SECRET_ACCESS_KEY"] = old_aws

    def test_relay_blocks_duplicate_json_keys_and_webhook_callback_replay_and_sql_metrics_count(
        self,
    ) -> None:
        wh_secret = b"pass2-webhook-replay-secret-2026!"
        store = CommitRelayStore(
            signing_key=b"pass2-relay-strict-json-key-2026!",
            webhook_callback_secret=wh_secret,
        )
        srv = create_relay_http_server(store, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        base = f"http://127.0.0.1:{port}"

        try:
            # 1. Duplicate JSON key smuggling on /api/v1/proposals rejected with 400
            dup_body = (
                b'{"action_id":"dup-001","tool_name":"wire","parameters":{"amount_usd":10,"amount_usd":99999}}'
            )
            req_dup = urllib.request.Request(
                f"{base}/api/v1/proposals",
                data=dup_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_dup:
                urllib.request.urlopen(req_dup, timeout=5)
            self.assertEqual(ctx_dup.exception.code, 400)
            ctx_dup.exception.close()

            # 2. Signed webhook callback succeeds ONCE, exact replay within 300s window blocked (403)!
            rec = store.submit_proposal(
                action_id="wh-replay-01",
                tool_name="send_email",
                parameters={"to": "ops@example.com"},
            )
            cb_body = json.dumps(
                {
                    "action_id": rec.action_id,
                    "approve": True,
                    "reviewer": "slack-op",
                    "expected_parameter_digest": rec.parameter_digest,
                }
            ).encode("utf-8")
            sig_hdr, _ = sign_webhook_payload(cb_body, wh_secret)

            req1 = urllib.request.Request(
                f"{base}/api/v1/webhooks/decision",
                data=cb_body,
                headers={
                    "Content-Type": "application/json",
                    "X-TrajectoryGate-Signature-256": sig_hdr,
                },
                method="POST",
            )
            with urllib.request.urlopen(req1, timeout=5) as resp1:
                self.assertEqual(resp1.status, 200)

            req2 = urllib.request.Request(
                f"{base}/api/v1/webhooks/decision",
                data=cb_body,
                headers={
                    "Content-Type": "application/json",
                    "X-TrajectoryGate-Signature-256": sig_hdr,
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_rep:
                urllib.request.urlopen(req2, timeout=5)
            self.assertEqual(ctx_rep.exception.code, 403)
            self.assertIn("webhook_callback_replay_blocked", ctx_rep.exception.read().decode("utf-8"))
            ctx_rep.exception.close()

            # 3. SQL COUNT(*) aggregation matches full list_events()
            counts = store.ledger.count_events_by_type()
            self.assertEqual(counts.get("WEBHOOK_REPLAY_BLOCKED"), 1)
            self.assertEqual(sum(counts.values()), len(store.ledger.list_events(limit=None)))
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_edge_http_proxy_blocks_duplicate_json_cross_site_and_host_rebinding(self) -> None:
        upstream = create_mock_http_mcp_server(rug_pull_after=0, use_sse=False)
        up_port = upstream.server_address[1]
        up_thr = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thr.start()
        up_url = f"http://127.0.0.1:{up_port}/mcp"

        proxy_srv = None
        try:
            pinned = introspect_http_mcp_server("edge-p2", up_url, allow_loopback_upstream=True)
            gw = MCPHttpEdgeGateway(
                server_id="edge-p2",
                upstream_url=up_url,
                expected_tools_sha256=pinned.tools_sha256,
                allow_loopback_upstream=True,
            )
            proxy_srv = create_http_mcp_proxy_server(gw, host="127.0.0.1", port=0)
            p_port = proxy_srv.server_address[1]
            p_thr = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
            p_thr.start()
            base = f"http://127.0.0.1:{p_port}"

            # Security headers on /health
            with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
                self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")

            # Duplicate JSON key on /mcp rejected with 400
            dup_req = urllib.request.Request(
                f"{base}/mcp",
                data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{}}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_dup:
                urllib.request.urlopen(dup_req, timeout=5)
            self.assertEqual(ctx_dup.exception.code, 400)
            ctx_dup.exception.close()

            # Cross-site POST blocked (403)
            xs_req = urllib.request.Request(
                f"{base}/mcp",
                data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}',
                headers={"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_xs:
                urllib.request.urlopen(xs_req, timeout=5)
            self.assertEqual(ctx_xs.exception.code, 403)
            ctx_xs.exception.close()

            # DNS rebinding Host header blocked (403)
            rebind_req = urllib.request.Request(
                f"{base}/mcp",
                data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}',
                headers={"Content-Type": "application/json", "Host": f"attacker.evil:{p_port}"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_rb:
                urllib.request.urlopen(rebind_req, timeout=5)
            self.assertEqual(ctx_rb.exception.code, 403)
            ctx_rb.exception.close()
        finally:
            if proxy_srv is not None:
                proxy_srv.shutdown()
                proxy_srv.server_close()
            upstream.shutdown()
            upstream.server_close()

    def test_cli_atomic_keygen_permissions_and_duplicate_key_mcp_json_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            td = Path(tmpd)
            priv_p = td / "priv.pem"
            pub_p = td / "pub.pem"
            env = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "trajectory_gap.cli",
                    "keygen",
                    "--out-private",
                    str(priv_p),
                    "--out-public",
                    str(pub_p),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=True,
                capture_output=True,
            )
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(priv_p.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(pub_p.stat().st_mode), 0o644)
            # Zero leftover .tmp files
            self.assertEqual(list(td.glob("*.tmp")), [])

            # Duplicate server key in mcp.json rejected by `cli lock`
            dup_cfg = td / "dup_mcp.json"
            dup_cfg.write_text(
                '{"mcpServers":{"s1":{"url":"https://a.example/v1.0/a"},"s1":{"url":"http://169.254.169.254/"}}}',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "trajectory_gap.cli",
                    "lock",
                    "--config",
                    str(dup_cfg),
                    "--output",
                    str(td / "dup.lock"),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Duplicate JSON", proc.stderr)


if __name__ == "__main__":
    unittest.main()
