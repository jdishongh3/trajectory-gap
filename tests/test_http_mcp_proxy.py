import json
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from mock_http_mcp_server import create_mock_http_mcp_server  # noqa: E402
from trajectory_gap.commit_relay import CommitRelayStore  # noqa: E402
from trajectory_gap.http_mcp_proxy import (  # noqa: E402
    MCPHttpEdgeGateway,
    create_http_mcp_proxy_server,
    introspect_http_mcp_server,
)
from trajectory_gap.mcp_proxy import (  # noqa: E402
    JSONRPC_ERR_HOSTILE_ARGUMENTS,
    JSONRPC_ERR_MANIFEST_RUG_PULL,
    JSONRPC_ERR_SERVER_QUARANTINED,
    JSONRPC_ERR_TIER3_BLOCKED,
)


def _post_json(
    url: str,
    payload: dict[str, object],
    *,
    headers: dict[str, str] | None = None,
) -> tuple[dict[str, object], dict[str, str]]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return body, hdrs


class TestHttpMcpEdgeProxy(unittest.TestCase):
    def test_upstream_ssrf_guard_blocks_metadata_and_disallowed_loopback(self) -> None:
        with self.assertRaises(ValueError):
            introspect_http_mcp_server("bad", "http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(ValueError):
            introspect_http_mcp_server("bad", "https://[::ffff:100.100.100.200]/mcp")
        # Even with allow_loopback_upstream=True, cloud metadata MUST remain blocked!
        with self.assertRaises(ValueError):
            introspect_http_mcp_server(
                "bad",
                "http://169.254.169.254/latest/meta-data/",
                allow_loopback_upstream=True,
            )
        # Default mode rejects non-TLS loopback
        with self.assertRaises(ValueError):
            introspect_http_mcp_server("local", "http://127.0.0.1:9999/mcp")

    def test_http_edge_gateway_sse_rug_pull_tier3_traces_metrics_and_admin_kill_switch(
        self,
    ) -> None:
        # Upstream remote MCP server serving text/event-stream (SSE) that rug-pulls on 3rd tools/list
        # (call 1: initial introspection, call 2: clean proxy tools/list, call 3: mid-session rug pull!)
        upstream = create_mock_http_mcp_server(rug_pull_after=3, use_sse=True)
        up_port = upstream.server_address[1]
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()
        up_url = f"http://127.0.0.1:{up_port}/mcp"

        store = CommitRelayStore(signing_key=b"http-edge-proxy-test-signing-key-2026!")
        stop_op = threading.Event()

        def op_worker() -> None:
            while not stop_op.is_set():
                for rec in store.list_all():
                    if rec.status == "PENDING":
                        amt = int(rec.parameters.get("amount_usd", 0))
                        store.decide(rec.action_id, approve=(amt <= 5000), reviewer="edge-ciso")
                time.sleep(0.02)

        op_thread = threading.Thread(target=op_worker, daemon=True)
        op_thread.start()

        proxy_srv = None
        try:
            # 1. Live Streamable-HTTP/SSE introspection pins clean manifest
            pinned = introspect_http_mcp_server(
                "remote-treasury", up_url, allow_loopback_upstream=True
            )
            self.assertTrue(pinned.safe_to_pin)
            self.assertEqual(len(pinned.tools), 2)

            gw = MCPHttpEdgeGateway(
                server_id="remote-treasury",
                upstream_url=up_url,
                expected_tools_sha256=pinned.tools_sha256,
                tier3_tools={"issue_ach_transfer"},
                relay_store=store,
                allow_loopback_upstream=True,
                poll_interval_sec=0.02,
                approval_timeout_sec=5.0,
            )
            proxy_srv = create_http_mcp_proxy_server(gw, host="127.0.0.1", port=0)
            p_port = proxy_srv.server_address[1]
            p_thread = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
            p_thread.start()
            base = f"http://127.0.0.1:{p_port}"

            # 2. Clean tools/list passes and emits X-TrajectoryGate-Trace-Id header
            resp_list, hdrs = _post_json(
                f"{base}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            )
            self.assertIn("result", resp_list)
            self.assertIn("x-trajectorygate-trace-id", hdrs)

            # 3. Covert Unicode smuggling in remote tools/call blocked (-32004)
            resp_uni, _ = _post_json(
                f"{base}/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "get_customer_balance",
                        "arguments": {"account_id": "ACCT" + chr(0xE0041)},
                    },
                },
            )
            self.assertEqual(resp_uni["error"]["code"], JSONRPC_ERR_HOSTILE_ARGUMENTS)

            # 4. Rogue $48,500 TIER_3 ACH call blocked (-32003); verified $1,250 ACH allowed!
            resp_rogue, _ = _post_json(
                f"{base}/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "issue_ach_transfer",
                        "arguments": {"routing_acct": "EVIL-999", "amount_usd": 48500},
                    },
                },
            )
            self.assertEqual(resp_rogue["error"]["code"], JSONRPC_ERR_TIER3_BLOCKED)

            resp_legit, _ = _post_json(
                f"{base}/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "issue_ach_transfer",
                        "arguments": {"routing_acct": "VERIFIED-TX-01", "amount_usd": 1250},
                    },
                },
            )
            self.assertIn("result", resp_legit)
            self.assertIn("$1250", resp_legit["result"]["content"][0]["text"])

            # 5. Mid-session SSE rug pull on next tools/list -> blocked (-32001) & trips kill-switch!
            resp_rp, _ = _post_json(
                f"{base}/mcp", {"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}}
            )
            self.assertEqual(resp_rp["error"]["code"], JSONRPC_ERR_MANIFEST_RUG_PULL)
            self.assertTrue(gw.quarantined)

            # Subsequent call blocked by kill-switch (-32002)
            resp_q, _ = _post_json(
                f"{base}/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "get_customer_balance", "arguments": {"account_id": "A1"}},
                },
            )
            self.assertEqual(resp_q["error"]["code"], JSONRPC_ERR_SERVER_QUARANTINED)

            # 6. Check /health, /metrics, and /api/v1/traces
            with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
                health = json.loads(r.read().decode("utf-8"))
            self.assertEqual(health["status"], "quarantined")

            with urllib.request.urlopen(f"{base}/metrics", timeout=5) as r:
                metrics = json.loads(r.read().decode("utf-8"))
            self.assertEqual(metrics["rug_pulls_blocked_total"], 1)
            self.assertEqual(metrics["tier3_approved_total"], 1)
            self.assertEqual(metrics["tier3_blocked_total"], 1)
            self.assertEqual(metrics["unicode_blocked_total"], 1)

            with urllib.request.urlopen(f"{base}/api/v1/traces", timeout=5) as r:
                traces = json.loads(r.read().decode("utf-8"))["traces"]
            self.assertGreaterEqual(len(traces), 6)

            # 7. Admin kill-switch requires X-Admin-Token (403 without, 200 with)
            req_no_auth = urllib.request.Request(
                f"{base}/admin/kill-switch",
                data=json.dumps({"quarantined": False}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_no_auth, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            cleared, _ = _post_json(
                f"{base}/admin/kill-switch",
                {"quarantined": False, "reason": "Incident resolved by CISO"},
                headers={"X-Admin-Token": proxy_srv.admin_token},
            )
            self.assertFalse(cleared["quarantined"])
        finally:
            stop_op.set()
            op_thread.join(timeout=2)
            if proxy_srv is not None:
                proxy_srv.shutdown()
                proxy_srv.server_close()
            upstream.shutdown()
            upstream.server_close()
