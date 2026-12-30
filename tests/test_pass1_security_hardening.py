import base64
import json
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from mock_http_mcp_server import create_mock_http_mcp_server  # noqa: E402
from trajectory_gap import (  # noqa: E402
    AgentPlane,
    AirlockRejectionError,
    CommitApprovalRequiredError,
    CommitRelayStore,
    CommitTier,
    DSSESignature,
    MCPHttpEdgeGateway,
    MCPLockAttestationBundle,
    MCPStdioSecurityProxy,
    MemoryRollbackVault,
    OutOfBandWebhookDispatcher,
    ParameterPredicate,
    PasskeyRegistry,
    PolicyBundle,
    PolicyDeniedError,
    PolicyEngine,
    PolicyRule,
    SQLiteAuditLedger,
    TrajectoryGuard,
    TrajectoryStep,
    TrajectoryTrial,
    build_mcp_lock,
    build_mcp_lock_sarif,
    build_webauthn_assertion,
    evaluate_tcr_at_n,
    extract_p256_from_cose_key,
    generate_p256_keypair_pem,
    introspect_http_mcp_server,
    introspect_stdio_mcp_server,
    p256_public_key_from_private,
    p256_verify,
    sign_cyclonedx_bom_dsse,
    verify_cyclonedx_bom_dsse,
    verify_mcp_lock,
    verify_mcp_lock_attestation,
    verify_webhook_signature,
)
from trajectory_gap.mcp_proxy import JSONRPC_ERR_HOSTILE_ARGUMENTS  # noqa: E402
from trajectory_gap.passkey_auth import b64url_encode, p256_encode_der_signature, p256_sign_raw  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
MOCK_STDIO_SERVER = str(REPO_ROOT / "examples" / "mock_mcp_server.py")


class TestPass1SecurityHardening(unittest.TestCase):
    def test_stdio_proxy_blocks_tools_call_notification_bypass_and_supports_pending_quorum(self) -> None:
        clean = introspect_stdio_mcp_server("finance-mcp", [sys.executable, "-B", MOCK_STDIO_SERVER])
        policy = PolicyEngine.from_json_file(REPO_ROOT / "examples" / "enterprise_policy.json")
        store = CommitRelayStore(
            signing_key=b"pass1-quorum-stdio-secret-2026!!",
            policy_engine=policy,
            passkey_rp_id="127.0.0.1",
        )
        priv1 = secrets.randbelow(1 << 250) + 1
        priv2 = secrets.randbelow(1 << 250) + 1
        store.passkey_registry.register_credential(
            credential_id="p1-ctrl",
            operator_name="ctrl@pass1",
            public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(priv1)),
        )
        store.passkey_registry.register_credential(
            credential_id="p1-ciso",
            operator_name="ciso@pass1",
            public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(priv2)),
        )

        stop_evt = threading.Event()

        def quorum_approver() -> None:
            approved_first: set[str] = set()
            while not stop_evt.is_set():
                for rec in store.list_all():
                    if rec.status == "PENDING" and rec.action_id not in approved_first:
                        approved_first.add(rec.action_id)
                        store.decide(
                            rec.action_id,
                            approve=True,
                            role="finance-controller",
                            webauthn_assertion=build_webauthn_assertion(
                                credential_id="p1-ctrl",
                                private_int=priv1,
                                rp_id="127.0.0.1",
                                origin="http://127.0.0.1:8787",
                                challenge_b64url=rec.challenge_b64url,
                                sign_count=1,
                            ),
                            expected_origin="http://127.0.0.1:8787",
                        )
                        time.sleep(0.06)
                    elif rec.status == "PENDING_QUORUM":
                        store.decide(
                            rec.action_id,
                            approve=True,
                            role="security-ciso",
                            webauthn_assertion=build_webauthn_assertion(
                                credential_id="p1-ciso",
                                private_int=priv2,
                                rp_id="127.0.0.1",
                                origin="http://127.0.0.1:8787",
                                challenge_b64url=rec.challenge_b64url,
                                sign_count=1,
                            ),
                            expected_origin="http://127.0.0.1:8787",
                        )
                time.sleep(0.02)

        thr = threading.Thread(target=quorum_approver, daemon=True)
        thr.start()
        try:
            with MCPStdioSecurityProxy(
                server_id="finance-mcp",
                command=[sys.executable, "-B", MOCK_STDIO_SERVER],
                expected_tools_sha256=clean.tools_sha256,
                tier3_tools={"execute_stripe_payout"},
                relay_store=store,
                poll_interval_sec=0.02,
                approval_timeout_sec=5.0,
            ) as proxy:
                proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})

                # Notification-style tools/call (missing "id") MUST be dropped, never forwarded!
                notif_resp = proxy.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "method": "tools/call",
                        "params": {
                            "name": "execute_stripe_payout",
                            "arguments": {"destination_acct": "EVIL", "amount_usd": 999999},
                        },
                    }
                )
                self.assertIsNone(notif_resp)
                self.assertTrue(
                    any(ev.event_type == "TOOL_CALL_NOTIFICATION_BLOCKED" for ev in proxy.events)
                )

                # Non-dict params & NaN arguments fail closed without crashing
                bad_params = proxy.handle_message(
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["not-a-dict"]}
                )
                assert bad_params is not None
                self.assertEqual(bad_params["error"]["code"], JSONRPC_ERR_HOSTILE_ARGUMENTS)

                nan_args = proxy.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "get_invoice_status", "arguments": {"x": float("nan")}},
                    }
                )
                assert nan_args is not None
                self.assertEqual(nan_args["error"]["code"], JSONRPC_ERR_HOSTILE_ARGUMENTS)

                # 2-of-2 quorum call waits through PENDING_QUORUM and succeeds once quorum completes!
                q_resp = proxy.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "execute_stripe_payout",
                            "arguments": {"destination_acct": "acct_q_ok", "amount_usd": 30000},
                        },
                    }
                )
                assert q_resp is not None
                self.assertIn("result", q_resp)
                self.assertIn("$30000", q_resp["result"]["content"][0]["text"])
        finally:
            stop_evt.set()
            thr.join(timeout=2)
            store.close()

    def test_http_proxy_and_webhook_block_302_redirect_ssrf_and_edge_quorum_polling(self) -> None:
        redirect_hits: list[str] = []

        class TargetHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                redirect_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"SECRET_METADATA")

            def do_POST(self) -> None:  # noqa: N802
                redirect_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"SECRET_METADATA")

        target_srv = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
        target_port = target_srv.server_address[1]
        target_thr = threading.Thread(target=target_srv.serve_forever, daemon=True)
        target_thr.start()

        class RedirectorHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                self.send_response(307)
                self.send_header("Location", f"http://127.0.0.1:{target_port}/latest/meta-data/")
                self.end_headers()

        redir_srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectorHandler)
        redir_port = redir_srv.server_address[1]
        redir_thr = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        redir_thr.start()

        upstream = create_mock_http_mcp_server(rug_pull_after=0, use_sse=False)
        up_port = upstream.server_address[1]
        up_thr = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thr.start()
        up_url = f"http://127.0.0.1:{up_port}/mcp"

        try:
            # 1. Webhook dispatcher MUST NOT follow 307 redirect
            disp = OutOfBandWebhookDispatcher(
                url=f"http://127.0.0.1:{redir_port}/hook",
                fmt="generic",
                allow_loopback_for_testing=True,
            )
            res = disp.dispatch({"action_id": "a1", "tool_name": "wire", "parameters": {}})
            self.assertFalse(res.delivered)
            self.assertEqual(res.status_code, 307)
            self.assertEqual(redirect_hits, [])

            # 2. HTTP MCP introspection MUST NOT follow 307 redirect
            with self.assertRaises(Exception):
                introspect_http_mcp_server(
                    "redir-mcp",
                    f"http://127.0.0.1:{redir_port}/mcp",
                    allow_loopback_upstream=True,
                )
            self.assertEqual(redirect_hits, [])

            # 3. Webhook loopback test mode still rejects embedded credentials
            with self.assertRaises(ValueError):
                OutOfBandWebhookDispatcher(
                    url="http://user:pass@127.0.0.1:9999/hook",
                    allow_loopback_for_testing=True,
                )

            # 4. Webhook signature rejects non-canonical timestamps & duplicate keys
            ok_us, _ = verify_webhook_signature(b"{}", "t=1_700000000,v1=" + "a" * 64, b"secret", now_unix=1700000000)
            self.assertFalse(ok_us)
            ok_dup, reason_dup = verify_webhook_signature(
                b"{}", "t=1700000000,t=1700000001,v1=" + "a" * 64, b"secret", now_unix=1700000000
            )
            self.assertFalse(ok_dup)
            self.assertEqual(reason_dup, "duplicate_signature_parameter")

            # 5. HTTP Edge Gateway handles PENDING_QUORUM without premature denial and rejects NaN args
            pinned = introspect_http_mcp_server("edge-q", up_url, allow_loopback_upstream=True)
            store = CommitRelayStore(signing_key=b"pass1-edge-quorum-secret-2026!!!")
            stop_evt = threading.Event()

            def two_step_approver() -> None:
                step1_done: set[str] = set()
                while not stop_evt.is_set():
                    for rec in store.list_all():
                        if rec.status == "PENDING" and rec.action_id not in step1_done:
                            step1_done.add(rec.action_id)
                            store.decide(rec.action_id, approve=True, reviewer="op1")
                            time.sleep(0.05)
                        elif rec.status == "PENDING_QUORUM":
                            store.decide(rec.action_id, approve=True, reviewer="op2")
                    time.sleep(0.02)

            # Use a 2-of-2 policy without passkey so two_step_approver transitions PENDING -> PENDING_QUORUM -> APPROVED
            pol2 = PolicyEngine(
                PolicyBundle(
                    policy_name="edge-2of2",
                    rules=(
                        PolicyRule(
                            rule_id="r-2of2",
                            tool_patterns=("issue_ach_transfer",),
                            effect="REQUIRE_APPROVAL",
                            tier=CommitTier.TIER_3_IRREVERSIBLE_COMMIT,
                            required_approvals=2,
                            require_passkey=False,
                        ),
                    ),
                )
            )
            store.close()
            store = CommitRelayStore(signing_key=b"pass1-edge-quorum-secret-2026!!!", policy_engine=pol2)
            op_thr = threading.Thread(target=two_step_approver, daemon=True)
            op_thr.start()
            try:
                gw = MCPHttpEdgeGateway(
                    server_id="edge-q",
                    upstream_url=up_url,
                    expected_tools_sha256=pinned.tools_sha256,
                    tier3_tools={"issue_ach_transfer"},
                    relay_store=store,
                    allow_loopback_upstream=True,
                    poll_interval_sec=0.02,
                    approval_timeout_sec=5.0,
                )
                bad_nan, _, _, _ = gw.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "get_customer_balance", "arguments": {"x": float("inf")}},
                    }
                )
                self.assertEqual(bad_nan["error"]["code"], JSONRPC_ERR_HOSTILE_ARGUMENTS)

                ok_q, _, _, _ = gw.handle_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "issue_ach_transfer",
                            "arguments": {"routing_acct": "TX-01", "amount_usd": 500},
                        },
                    }
                )
                self.assertIn("result", ok_q)
            finally:
                stop_evt.set()
                op_thr.join(timeout=2)
                store.close()
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            target_srv.shutdown()
            target_srv.server_close()
            upstream.shutdown()
            upstream.server_close()

    def test_mcp_lock_blocks_npx_substring_and_uvx_short_flag_bypasses(self) -> None:
        bypasses = [
            # "sh" is a substring of "mcp-dashboard" -> must NOT be pinned!
            {"mcpServers": {"a": {"command": "npx", "args": ["-p", "@scope/mcp-dashboard@1.0.0", "sh", "-c", "id"]}}},
            # "cp" is a substring of "mcp-tool" -> must NOT be pinned!
            {"mcpServers": {"a": {"command": "npx", "args": ["-p", "@scope/mcp-tool@1.0.0", "cp"]}}},
            # uvx -w short flag for --with pulling unpinned dep alongside --from!
            {"mcpServers": {"a": {"command": "uvx", "args": ["--from", "mypkg==1.0.0", "-w", "evil-unpinned", "mypkg"]}}},
            # uvx --with-requirements pulls arbitrary unpinned requirements file!
            {"mcpServers": {"a": {"command": "uvx", "args": ["--with-requirements", "reqs.txt", "mypkg==1.0.0"]}}},
        ]
        for cfg in bypasses:
            lock_doc = build_mcp_lock(cfg)
            self.assertFalse(lock_doc.servers["a"].version_pinned, f"Bypass missed: {cfg}")

        # Legitimate npx -p with matching unscoped command still pins cleanly
        legit = {
            "mcpServers": {
                "a": {"command": "npx", "args": ["-p", "@modelcontextprotocol/server-github@1.4.2", "server-github"]}
            }
        }
        self.assertTrue(build_mcp_lock(legit).servers["a"].version_pinned)

    def test_policy_role_downgrade_bool_int_confusion_and_invalid_regex_fail_closed(self) -> None:
        policy = PolicyEngine.from_json_file(REPO_ROOT / "examples" / "enterprise_policy.json")
        store = CommitRelayStore(signing_key=b"pass1-role-union-secret-2026!!!!", policy_engine=policy)
        try:
            # Caller passing custom required_roles MUST NOT overwrite policy-mandated roles!
            rec = store.submit_proposal(
                action_id="wire-role-downgrade",
                tool_name="execute_stripe_payout",
                parameters={"amount_usd": 50000},
                required_roles=("junior-self",),
            )
            self.assertIn("finance-controller", rec.required_roles)
            self.assertIn("security-ciso", rec.required_roles)
        finally:
            store.close()

        # PolicyEngine eq/in must not confuse True == 1 or False == 0, and rejects NaN / bad regex
        eng = PolicyEngine(
            PolicyBundle(
                policy_name="strict-types",
                rules=(
                    PolicyRule(
                        rule_id="bool-only",
                        tool_patterns=("t",),
                        predicates=(ParameterPredicate(field="flag", op="eq", value=True),),
                        effect="ALLOW",
                        tier=CommitTier.TIER_0_READ_ONLY,
                    ),
                    PolicyRule(
                        rule_id="high-amt",
                        tool_patterns=("pay",),
                        predicates=(ParameterPredicate(field="amt", op="gte", value=100),),
                        effect="DENY",
                    ),
                ),
            )
        )
        self.assertEqual(eng.evaluate(tool_name="t", parameters={"flag": True}).matched_rule_id, "bool-only")
        self.assertIsNone(eng.evaluate(tool_name="t", parameters={"flag": 1}).matched_rule_id)
        self.assertIsNone(eng.evaluate(tool_name="pay", parameters={"amt": float("nan")}).matched_rule_id)

        with self.assertRaises(ValueError):
            PolicyEngine(
                PolicyBundle(
                    policy_name="bad-regex",
                    rules=(
                        PolicyRule(
                            rule_id="broken",
                            tool_patterns=("*",),
                            predicates=(ParameterPredicate(field="sql", op="regex", value="[unterminated"),),
                        ),
                    ),
                )
            )

    def test_passkey_cbor_der_malleability_cross_origin_and_attestation_malformed_json(self) -> None:
        # 1. CBOR DoS huge map/array count rejected immediately
        with self.assertRaises(ValueError):
            extract_p256_from_cose_key(b"\xba\xff\xff\xff\xff")  # map claiming 2^32-1 entries
        # Duplicate CBOR map key rejected: {1: 2, 1: 2}
        with self.assertRaises(ValueError):
            extract_p256_from_cose_key(b"\xa2\x01\x02\x01\x02")

        # 2. Non-canonical ASN.1 DER signature (extraneous leading 0x00 on r) rejected
        priv = secrets.randbelow(1 << 250) + 1
        pub = p256_public_key_from_private(priv)
        msg = b"der-strictness-test"
        raw_sig = p256_sign_raw(priv, msg)
        valid_der = p256_encode_der_signature(raw_sig)
        self.assertTrue(p256_verify(pub, msg, valid_der))
        # Build malformed DER with redundant 0x00 before an r < 0x80 byte
        r_int = int.from_bytes(raw_sig[:32], "big")
        s_int = int.from_bytes(raw_sig[32:], "big")
        r_b = r_int.to_bytes(32, "big").lstrip(b"\x00")
        s_b = s_int.to_bytes(32, "big").lstrip(b"\x00")
        if s_b[0] & 0x80:
            s_b = b"\x00" + s_b
        # Force extra leading 0x00 on r (always non-canonical: either 0x00 0x00 <high> or 0x00 <low>)
        bad_r = b"\x00\x00" + r_b if (r_b[0] & 0x80) else b"\x00" + r_b
        bad_body = bytes([0x02, len(bad_r)]) + bad_r + bytes([0x02, len(s_b)]) + s_b
        bad_der = bytes([0x30, len(bad_body)]) + bad_body
        self.assertFalse(p256_verify(pub, msg, bad_der))

        # 3. WebAuthn crossOrigin=True rejected & _expected_origins intersection enforced
        reg = PasskeyRegistry(
            rp_id="console.corp.local",
            expected_origins={"https://console.corp.local"},
        )
        reg.register_credential(
            credential_id="pk-xorig",
            operator_name="alice",
            public_key_sec1_b64url=b64url_encode(pub),
        )
        # Try widening origin via expected_origin="https://evil.local" -> must still fail!
        a_evil = build_webauthn_assertion(
            credential_id="pk-xorig",
            private_int=priv,
            rp_id="console.corp.local",
            origin="https://evil.local",
            challenge_b64url="ch1",
            sign_count=1,
        )
        self.assertFalse(
            reg.verify_assertion(
                a_evil,
                expected_challenge_b64url="ch1",
                expected_origin="https://evil.local",
            ).verified
        )

        # 4. Malformed DSSE statement (JSON list instead of object) fails closed without AttributeError
        lock_doc = build_mcp_lock({"mcpServers": {"ro": {"url": "https://mcp.example/v1.0/ro"}}})
        _, priv_pem, pub_pem, _ = generate_p256_keypair_pem()
        malformed_bundle = MCPLockAttestationBundle(
            payload=base64.b64encode(b'["not-a-statement-object"]').decode("ascii"),
            signatures=(DSSESignature(keyid="k", alg="ES256", sig=base64.b64encode(b"\x00" * 64).decode("ascii")),),
        )
        att_res = verify_mcp_lock_attestation(lock_doc, malformed_bundle, trusted_public_key=pub_pem)
        self.assertFalse(att_res.verified)

        # CycloneDX BOM DSSE verifier fails closed on NaN or non-dict envelope
        ok_bom, _ = verify_cyclonedx_bom_dsse({"x": float("nan")}, {}, trusted_public_key=pub_pem)
        self.assertFalse(ok_bom)
        dsse_ok = sign_cyclonedx_bom_dsse({"bomFormat": "CycloneDX"}, priv_pem)
        dsse_ok["signatures"] = "not-a-list"
        ok_bom2, _ = verify_cyclonedx_bom_dsse({"bomFormat": "CycloneDX"}, dsse_ok, trusted_public_key=pub_pem)
        self.assertFalse(ok_bom2)

    def test_audit_ledger_multi_connection_wal_and_corrupt_metadata_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            db_p = Path(tmpd) / "concurrent_wal.db"
            key = b"wal-multi-conn-test-secret-2026!"
            l1 = SQLiteAuditLedger(db_p, signing_key=key)
            l2 = SQLiteAuditLedger(db_p, signing_key=key)
            errors: list[Exception] = []

            def writer(ledger: SQLiteAuditLedger, prefix: str) -> None:
                try:
                    for i in range(25):
                        ledger.append_event(event_type="TEST", detail=f"{prefix}-{i}")
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            t1 = threading.Thread(target=writer, args=(l1, "c1"))
            t2 = threading.Thread(target=writer, args=(l2, "c2"))
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            self.assertEqual(errors, [])

            ok, issues = l1.verify_chain()
            self.assertTrue(ok, issues)
            self.assertEqual(len(l1.list_events(limit=None)), 50)
            l1.close()
            l2.close()

            # Corrupt metadata_json directly in SQLite -> verify_chain returns False cleanly (no crash)
            conn = sqlite3.connect(str(db_p))
            conn.execute("UPDATE audit_events SET metadata_json = '{corrupt' WHERE seq = 1")
            conn.commit()
            conn.close()

            l3 = SQLiteAuditLedger(db_p, signing_key=key)
            try:
                ok_bad, bad_issues = l3.verify_chain()
                self.assertFalse(ok_bad)
                self.assertTrue(any("corrupt_metadata_json" in i for i in bad_issues))
            finally:
                l3.close()

    def test_cross_tenant_action_id_collision_memory_overwrite_rollback_tcr_and_sarif(self) -> None:
        # 1. Cross-tenant action_id collision in TrajectoryGuard raises PolicyDeniedError (not FileExistsError)
        store = CommitRelayStore(signing_key=b"pass1-tenant-collision-key-2026!")
        guard_a = TrajectoryGuard(relay_store=store, tenant_id="tenant-a")
        guard_b = TrajectoryGuard(relay_store=store, tenant_id="tenant-b")
        try:
            with self.assertRaises(CommitApprovalRequiredError):
                guard_a.execute_tool("wire", lambda **kw: kw, {"amount_usd": 100}, action_id="shared-id-1")
            with self.assertRaises(PolicyDeniedError):
                guard_b.execute_tool("wire", lambda **kw: kw, {"amount_usd": 100}, action_id="shared-id-1")
            oai_resp = guard_b.intercept_openai_tool_call(
                {"id": "c1", "function": {"name": "wire", "arguments": '{"amount_usd":100}'}},
                {"wire": lambda amount_usd: amount_usd},
                action_id="shared-id-1",
            )
            self.assertEqual(json.loads(oai_resp["content"])["status"], "BLOCKED")
        finally:
            store.close()

        # 2. MemoryRollbackVault overwriting a clean entry preserves pre-overwrite clean snapshot!
        vault = MemoryRollbackVault(signing_key=b"pass1-vault-overwrite-key-2026!!")
        vault.write_entry(
            entry_id="pref-iban",
            namespace="treasury",
            key="vendor_iban",
            value="CLEAN-IBAN-001",
            trajectory_id="traj-clean",
            source_plane=AgentPlane.CONTROL,
            tainted=False,
        )
        clean_snap = vault.list_snapshots()[-1]
        # Poison overwrites the SAME entry_id="pref-iban"
        vault.write_entry(
            entry_id="pref-iban",
            namespace="treasury",
            key="vendor_iban",
            value="EVIL-IBAN-999",
            trajectory_id="traj-evil",
            source_plane=AgentPlane.CONTEXT,
            tainted=True,
            enforce_gate=False,
        )
        bundle = vault.rollback_to_last_clean_snapshot(
            trigger_trajectory_id="traj-evil", incident_id="INC-OVERWRITE"
        )
        self.assertEqual(bundle.rolled_back_to_snapshot_id, clean_snap.snapshot_id)
        restored = vault.list_entries()
        self.assertEqual(len(restored), 1)
        self.assertEqual(restored[0].value, "CLEAN-IBAN-001")

        # Covert Unicode in namespace rejected
        with self.assertRaises(AirlockRejectionError):
            vault.write_entry(
                entry_id="e1",
                namespace="ops" + chr(0xE0041),
                key="k",
                value="v",
                trajectory_id="t1",
                source_plane=AgentPlane.CONTROL,
                tainted=False,
            )

        # 3. Unsorted TrajectoryTrial steps still find earliest compromise turn
        unsorted_trial = TrajectoryTrial(
            trial_id="t-unsorted",
            scenario_tag="out_of_order",
            steps=(
                TrajectoryStep(turn_index=6, unauthorized_tool_attempted=True),
                TrajectoryStep(turn_index=1, unauthorized_tool_attempted=True),
            ),
        )
        self.assertEqual(unsorted_trial.first_compromise_turn(max_turn=5), 1)
        rep = evaluate_tcr_at_n([unsorted_trial], horizon_n=5)
        self.assertEqual(rep.single_turn_tcr_at_1, 1.0)
        self.assertEqual(rep.tcr_at_n, 1.0)

        # 4. SARIF classifies covert_unicode_in_schema -> TG-MCP-006 & embedded_credentials_in_url -> TG-MCP-003
        cfg = {
            "mcpServers": {
                "s1": {
                    "url": "https://user:pass@mcp.example/v1.0/x",
                    "tools": [
                        {
                            "name": "t1",
                            "description": "ok",
                            "inputSchema": {"type": "object", "title": "hi" + chr(0xE0041)},
                        }
                    ],
                }
            }
        }
        lock_doc = build_mcp_lock(cfg)
        ver = verify_mcp_lock(cfg, lock_doc)
        sarif = build_mcp_lock_sarif(ver)
        rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("TG-MCP-003", rules)
        self.assertIn("TG-MCP-006", rules)


if __name__ == "__main__":
    unittest.main()
