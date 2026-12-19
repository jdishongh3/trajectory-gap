import unittest

from trajectory_gap.commit_relay import CommitRelayStore, render_console_html


class TestCommitRelay(unittest.TestCase):
    def test_out_of_band_approval_mints_parameter_bound_token_and_blocks_toctou_swap(self) -> None:
        store = CommitRelayStore(signing_key=b"relay-unit-test-signing-secret-2026")
        params = {"recipient": "vendor@trusted.example", "amount_usd": 2500}
        rec = store.submit_proposal(
            action_id="wire-2500",
            tool_name="execute_wire",
            parameters=params,
            tainted=True,
            taint_source_summary="Inbound invoice PDF",
        )
        self.assertEqual(rec.status, "PENDING")

        # Cannot execute while PENDING
        allowed_pending, _ = store.verify_execution("wire-2500", params)
        self.assertFalse(allowed_pending)

        # Operator approves out-of-band
        decided = store.decide("wire-2500", approve=True, reviewer="ciso@company")
        self.assertEqual(decided.status, "APPROVED")
        self.assertIsNotNone(decided.approval_token)

        # TOCTOU parameter swap ($25,000 instead of approved $2,500) MUST be rejected!
        allowed_swapped, _ = store.verify_execution(
            "wire-2500", {"recipient": "vendor@trusted.example", "amount_usd": 25000}
        )
        self.assertFalse(allowed_swapped)

        # Exact approved parameters succeed
        allowed_exact, _ = store.verify_execution("wire-2500", params)
        self.assertTrue(allowed_exact)

        # Console HTML renders cleanly with escaped content
        html_doc = render_console_html(store.list_all())
        self.assertIn("TrajectoryGate", html_doc)
        self.assertIn("execute_wire", html_doc)
        self.assertNotIn("onclick=", html_doc)

    def test_relay_blocks_replay_duplicate_overwrite_aliasing_tier2_toctou_and_unsafe_webhook(
        self,
    ) -> None:
        from trajectory_gap.commit_ladder import CommitTier

        # M3: Reject non-HTTPS / SSRF Slack webhook URLs
        with self.assertRaises(ValueError):
            CommitRelayStore(
                signing_key=b"relay-unit-test-signing-secret-2026",
                slack_webhook_url="http://169.254.169.254/latest/meta-data/",
            )

        store = CommitRelayStore(signing_key=b"relay-unit-test-signing-secret-2026")

        # C6: Nested dict mutation after submit must NOT alter stored snapshot
        nested = {"amount_usd": 48500}
        store.submit_proposal(
            action_id="alias-001",
            tool_name="execute_wire",
            parameters={"transfer": nested},
        )
        nested["amount_usd"] = 10
        stored = store.get("alias-001")
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertEqual(stored.parameters["transfer"]["amount_usd"], 48500)

        # C2: Duplicate action_id overwrite MUST raise FileExistsError
        with self.assertRaises(FileExistsError):
            store.submit_proposal(
                action_id="alias-001",
                tool_name="execute_wire",
                parameters={"transfer": {"amount_usd": 1}},
            )

        # C1: Single-use execution transitions status to EXECUTED and blocks replay
        store.decide("alias-001", approve=True, reviewer="ciso")
        ok1, _ = store.verify_execution("alias-001", {"transfer": {"amount_usd": 48500}})
        self.assertTrue(ok1)
        ok2, reason2 = store.verify_execution("alias-001", {"transfer": {"amount_usd": 48500}})
        self.assertFalse(ok2)
        self.assertIn("replay", reason2.lower())

        # C5: Untainted TIER_2 TOCTOU parameter swap MUST be blocked
        store.submit_proposal(
            action_id="role-001",
            tool_name="grant_role",
            parameters={"role": "readonly"},
            tier=CommitTier.TIER_2_SCOPED_MUTATION,
            tainted=False,
        )
        store.decide("role-001", approve=True, reviewer="ciso")
        allowed_swap, _ = store.verify_execution("role-001", {"role": "OWNER_ADMIN_ALL"})
        self.assertFalse(allowed_swap)

        # M1: NaN and non-string keys rejected in canonical digest
        with self.assertRaises(ValueError):
            store.submit_proposal(
                action_id="nan-0001",
                tool_name="execute_wire",
                parameters={"amount": float("nan")},
            )

    def test_http_relay_enforces_csrf_strict_booleans_route_matching_and_csp(self) -> None:
        import json
        import threading
        import urllib.error
        import urllib.request

        from trajectory_gap.commit_relay import create_relay_http_server

        store = CommitRelayStore(signing_key=b"relay-http-test-signing-secret-2026")
        srv = create_relay_http_server(store, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"

        try:
            # C3 & C4: /console emits CSP nonce + security headers and zero inline onclick handlers
            with urllib.request.urlopen(f"{base}/console", timeout=5) as resp:
                self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                self.assertIn("script-src 'nonce-", resp.headers.get("Content-Security-Policy", ""))
                body = resp.read().decode("utf-8")
                self.assertNotIn("onclick=", body)

            # Submit valid proposal
            req = urllib.request.Request(
                f"{base}/api/v1/proposals",
                data=json.dumps(
                    {
                        "action_id": "http-wire-01",
                        "tool_name": "execute_wire",
                        "parameters": {"amount_usd": 500},
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 201)

            # C4: Missing X-CSRF-Token on /decide returns 403
            req_no_csrf = urllib.request.Request(
                f"{base}/api/v1/proposals/http-wire-01/decide",
                data=json.dumps({"approve": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_no_csrf, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            # H5: String "false" for approve MUST return 400 (never coerced via bool("false") == True)
            req_str_bool = urllib.request.Request(
                f"{base}/api/v1/proposals/http-wire-01/decide",
                data=json.dumps({"approve": "false"}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-CSRF-Token": srv.operator_token,
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_bool:
                urllib.request.urlopen(req_str_bool, timeout=5)
            self.assertEqual(ctx_bool.exception.code, 400)
            ctx_bool.exception.close()

            # C4: Non-JSON Content-Type CSRF returns 415
            req_text = urllib.request.Request(
                f"{base}/api/v1/proposals/http-wire-01/decide",
                data=b'{"approve":true}',
                headers={"Content-Type": "text/plain", "X-CSRF-Token": srv.operator_token},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_ctype:
                urllib.request.urlopen(req_text, timeout=5)
            self.assertEqual(ctx_ctype.exception.code, 415)
            ctx_ctype.exception.close()

            # H5: Loose multi-segment path /foo/decide returns 404
            req_bad_route = urllib.request.Request(
                f"{base}/api/v1/proposals/http-wire-01/extra/decide",
                data=json.dumps({"approve": True}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-CSRF-Token": srv.operator_token,
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_route:
                urllib.request.urlopen(req_bad_route, timeout=5)
            self.assertEqual(ctx_route.exception.code, 404)
            ctx_route.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()
