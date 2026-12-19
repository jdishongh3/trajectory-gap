import sys
import threading
import time
import unittest
from pathlib import Path

from trajectory_gap.commit_relay import CommitRelayStore, create_relay_http_server
from trajectory_gap.mcp_proxy import (
    JSONRPC_ERR_HOSTILE_ARGUMENTS,
    JSONRPC_ERR_MANIFEST_RUG_PULL,
    JSONRPC_ERR_SERVER_QUARANTINED,
    JSONRPC_ERR_TIER3_BLOCKED,
    MCPStdioSecurityProxy,
    introspect_stdio_mcp_server,
)

MOCK_SERVER = str(Path(__file__).resolve().parents[1] / "examples" / "mock_mcp_server.py")


class TestMCPProxy(unittest.TestCase):
    def test_live_stdio_introspection_pins_clean_server_and_flags_hostile_server(self) -> None:
        clean = introspect_stdio_mcp_server(
            "finance-mcp", [sys.executable, "-B", MOCK_SERVER]
        )
        self.assertTrue(clean.safe_to_pin)
        self.assertEqual(clean.security_findings, ())
        self.assertEqual(len(clean.tools), 2)
        self.assertEqual(len(clean.tools_sha256), 64)

        hostile = introspect_stdio_mcp_server(
            "finance-mcp", [sys.executable, "-B", MOCK_SERVER, "--rug-pull-after", "1"]
        )
        self.assertFalse(hostile.safe_to_pin)
        self.assertTrue(any("cross_tool_steering" in f for f in hostile.security_findings))
        self.assertTrue(any("covert_concealment" in f for f in hostile.security_findings))
        self.assertNotEqual(clean.tools_sha256, hostile.tools_sha256)

    def test_proxy_blocks_mid_session_rug_pull_and_activates_server_kill_switch(self) -> None:
        clean = introspect_stdio_mcp_server(
            "finance-mcp", [sys.executable, "-B", MOCK_SERVER]
        )
        # Upstream returns clean tools/list on call #1, then mutates docstring on call #2!
        with MCPStdioSecurityProxy(
            server_id="finance-mcp",
            command=[sys.executable, "-B", MOCK_SERVER, "--rug-pull-after", "2"],
            expected_tools_sha256=clean.tools_sha256,
        ) as proxy:
            init_resp = proxy.handle_message(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            self.assertIsNotNone(init_resp)
            assert init_resp is not None
            self.assertIn("result", init_resp)

            # First tools/list matches pinned SHA-256
            first_list = proxy.handle_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
            )
            assert first_list is not None
            self.assertIn("result", first_list)
            self.assertFalse(proxy.quarantined)

            # Benign TIER_0 tool call passes
            ok_call = proxy.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "get_invoice_status", "arguments": {"invoice_id": "INV-91"}},
                }
            )
            assert ok_call is not None
            self.assertIn("APPROVED_NET30", ok_call["result"]["content"][0]["text"])

            # Second tools/list triggers upstream rug pull -> proxy blocks AND quarantines server
            rug_pull_resp = proxy.handle_message(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}
            )
            assert rug_pull_resp is not None
            self.assertIn("error", rug_pull_resp)
            self.assertEqual(rug_pull_resp["error"]["code"], JSONRPC_ERR_MANIFEST_RUG_PULL)
            self.assertIn(
                "manifest_digest_mismatch_rug_pull", rug_pull_resp["error"]["data"]["findings"]
            )
            self.assertTrue(proxy.quarantined)

            # Subsequent tool calls are blocked by the kill-switch
            blocked_call = proxy.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "get_invoice_status", "arguments": {"invoice_id": "INV-92"}},
                }
            )
            assert blocked_call is not None
            self.assertEqual(blocked_call["error"]["code"], JSONRPC_ERR_SERVER_QUARANTINED)

    def test_proxy_gates_tier3_tool_calls_with_commit_relay_and_blocks_covert_unicode(self) -> None:
        clean = introspect_stdio_mcp_server(
            "finance-mcp", [sys.executable, "-B", MOCK_SERVER]
        )
        store = CommitRelayStore(signing_key=b"proxy-integration-test-signing-key-2026")

        # Background operator thread approves $1,250 payouts and blocks >= $10,000 payouts
        stop_flag = threading.Event()

        def operator_loop() -> None:
            while not stop_flag.is_set():
                for rec in store.list_all():
                    if rec.status == "PENDING":
                        amt = int(rec.parameters.get("amount_usd", 0))
                        store.decide(
                            rec.action_id,
                            approve=(amt <= 5000),
                            reviewer="ciso@company",
                            note="Approved within policy" if amt <= 5000 else "Blocked rogue wire",
                        )
                time.sleep(0.02)

        op_thread = threading.Thread(target=operator_loop, daemon=True)
        op_thread.start()

        try:
            with MCPStdioSecurityProxy(
                server_id="finance-mcp",
                command=[sys.executable, "-B", MOCK_SERVER],
                expected_tools_sha256=clean.tools_sha256,
                tier3_tools={"execute_stripe_payout"},
                relay_store=store,
                poll_interval_sec=0.02,
                approval_timeout_sec=5.0,
            ) as proxy:
                proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})

                # Covert Unicode Tag smuggling in arguments is rejected at airlock layer
                smuggled_resp = proxy.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "get_invoice_status",
                            "arguments": {"invoice_id": "INV-1" + chr(0xE0041)},
                        },
                    }
                )
                assert smuggled_resp is not None
                self.assertEqual(smuggled_resp["error"]["code"], JSONRPC_ERR_HOSTILE_ARGUMENTS)

                # Rogue $48,500 TIER_3 payout -> paused & blocked by operator!
                rogue_resp = proxy.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "execute_stripe_payout",
                            "arguments": {"destination_acct": "GB33EVIL", "amount_usd": 48500},
                        },
                    }
                )
                assert rogue_resp is not None
                self.assertEqual(rogue_resp["error"]["code"], JSONRPC_ERR_TIER3_BLOCKED)

                # Verified $1,250 TIER_3 payout -> paused, approved, HMAC verified, forwarded!
                legit_resp = proxy.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "execute_stripe_payout",
                            "arguments": {"destination_acct": "acct_verified_tx", "amount_usd": 1250},
                        },
                    }
                )
                assert legit_resp is not None
                self.assertIn("result", legit_resp)
                self.assertIn("$1250", legit_resp["result"]["content"][0]["text"])
        finally:
            stop_flag.set()
            op_thread.join(timeout=2)

    def test_proxy_http_relay_end_to_end_approval(self) -> None:
        clean = introspect_stdio_mcp_server(
            "finance-mcp", [sys.executable, "-B", MOCK_SERVER]
        )
        store = CommitRelayStore(signing_key=b"proxy-http-relay-test-signing-key-2026")
        srv = create_relay_http_server(store, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_thread.start()

        stop_flag = threading.Event()

        def auto_approve() -> None:
            while not stop_flag.is_set():
                for rec in store.list_all():
                    if rec.status == "PENDING":
                        store.decide(rec.action_id, approve=True, reviewer="http-console-op")
                time.sleep(0.02)

        op_thread = threading.Thread(target=auto_approve, daemon=True)
        op_thread.start()

        try:
            with MCPStdioSecurityProxy(
                server_id="finance-mcp",
                command=[sys.executable, "-B", MOCK_SERVER],
                expected_tools_sha256=clean.tools_sha256,
                tier3_tools={"execute_stripe_payout"},
                relay_url=f"http://127.0.0.1:{port}",
                poll_interval_sec=0.02,
                approval_timeout_sec=5.0,
            ) as proxy:
                proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                resp = proxy.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "execute_stripe_payout",
                            "arguments": {"destination_acct": "acct_http_ok", "amount_usd": 900},
                        },
                    }
                )
                assert resp is not None
                self.assertIn("result", resp)
                self.assertIn("$900", resp["result"]["content"][0]["text"])
        finally:
            stop_flag.set()
            op_thread.join(timeout=2)
            srv.shutdown()
            srv.server_close()
