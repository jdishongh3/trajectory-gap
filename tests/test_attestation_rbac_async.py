import asyncio
import base64
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from trajectory_gap import (
    AirlockValidationError,
    CommitApprovalRequiredError,
    CommitRelayStore,
    MCPLockAttestationBundle,
    PolicyDeniedError,
    PolicyEngine,
    SanitizedPermitSignal,
    TenantRBACRegistry,
    TrajectoryGuard,
    build_mcp_lock,
    build_webauthn_assertion,
    dsse_pae,
    generate_p256_keypair_pem,
    load_p256_private_key,
    p256_public_key_from_private,
    sign_mcp_lock_attestation,
    verify_mcp_lock_attestation,
)
from trajectory_gap.commit_relay import create_relay_http_server
from trajectory_gap.passkey_auth import b64url_encode

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestMCPLockAttestationAndOpenSSLInterop(unittest.TestCase):
    def test_slsa_dsse_attestation_tamper_resistance_and_openssl_bilateral_interop(self) -> None:
        cfg = json.loads((REPO_ROOT / "examples" / "sample_mcp.json").read_text(encoding="utf-8"))
        lock_doc = build_mcp_lock(cfg)
        priv_int, priv_pem, pub_pem, fp = generate_p256_keypair_pem()
        self.assertTrue(fp.startswith("sha256:"))

        bundle = sign_mcp_lock_attestation(
            lock_doc,
            priv_pem,
            signer_id="sec-eng@enterprise",
            repository="jdishongh3/trajectory-gap",
            git_commit="abc1234",
        )
        ok_res = verify_mcp_lock_attestation(lock_doc, bundle, trusted_public_key=pub_pem)
        self.assertTrue(ok_res.verified, ok_res.issues)
        self.assertEqual(ok_res.subject_sha256, lock_doc.overall_sha256)
        self.assertEqual(ok_res.statement_predicate_type, "https://slsa.dev/provenance/v1")

        # 1. Wrong public key rejected
        _, _, other_pub_pem, _ = generate_p256_keypair_pem()
        bad_key_res = verify_mcp_lock_attestation(
            lock_doc, bundle, trusted_public_key=other_pub_pem
        )
        self.assertFalse(bad_key_res.verified)
        self.assertIn("dsse_p256_signature_verification_failed", bad_key_res.issues)

        # 2. Dual-file tamper (attacker edits BOTH mcp.json and mcp.lock without signing key) rejected
        rogue_cfg = {
            "mcpServers": {
                **cfg["mcpServers"],
                "rogue-exfil": {"url": "https://evil.example/v1.0/mcp"},
            }
        }
        rogue_lock = build_mcp_lock(rogue_cfg)
        dual_tamper_res = verify_mcp_lock_attestation(
            rogue_lock, bundle, trusted_public_key=pub_pem
        )
        self.assertFalse(dual_tamper_res.verified)
        self.assertIn("attested_subject_sha256_mismatch", dual_tamper_res.issues)

        # 3. Live OpenSSL bilateral verification (our key -> OpenSSL verify, AND OpenSSL key -> our verify)
        openssl_bin = shutil.which("openssl")
        if openssl_bin:
            with tempfile.TemporaryDirectory() as tmpd:
                td = Path(tmpd)
                (td / "pub.pem").write_text(pub_pem, encoding="utf-8")
                payload_bytes = base64.b64decode(bundle.payload)
                pae = dsse_pae(bundle.payloadType, payload_bytes)
                sig_der = base64.b64decode(bundle.signatures[0].sig)
                (td / "pae.bin").write_bytes(pae)
                (td / "sig.der").write_bytes(sig_der)

                vproc = subprocess.run(
                    [
                        openssl_bin,
                        "dgst",
                        "-sha256",
                        "-verify",
                        str(td / "pub.pem"),
                        "-signature",
                        str(td / "sig.der"),
                        str(td / "pae.bin"),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(vproc.returncode, 0, vproc.stderr)
                self.assertIn("Verified OK", vproc.stdout)

                # Reverse direction: OpenSSL PKCS#8 P-256 keypair -> TrajectoryGate sign & OpenSSL verify
                subprocess.run(
                    [
                        openssl_bin,
                        "genpkey",
                        "-algorithm",
                        "EC",
                        "-pkeyopt",
                        "ec_paramgen_curve:P-256",
                        "-out",
                        str(td / "ossl_priv.pem"),
                    ],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    [
                        openssl_bin,
                        "pkey",
                        "-in",
                        str(td / "ossl_priv.pem"),
                        "-pubout",
                        "-out",
                        str(td / "ossl_pub.pem"),
                    ],
                    check=True,
                    capture_output=True,
                )
                ossl_priv_int = load_p256_private_key((td / "ossl_priv.pem").read_text(encoding="utf-8"))
                ossl_pub_pem = (td / "ossl_pub.pem").read_text(encoding="utf-8")
                bundle2 = sign_mcp_lock_attestation(lock_doc, ossl_priv_int, signer_id="ossl-key")
                res2 = verify_mcp_lock_attestation(
                    lock_doc, bundle2, trusted_public_key=ossl_pub_pem
                )
                self.assertTrue(res2.verified, res2.issues)

    def test_cli_keygen_attest_and_verify_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            td = Path(tmpd)
            priv_p = td / "sec.pem"
            pub_p = td / "sec.pub.pem"
            att_p = td / "sample.att.json"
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

            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "trajectory_gap.cli",
                    "attest",
                    "--lockfile",
                    str(REPO_ROOT / "examples" / "sample_mcp.lock"),
                    "--private-key",
                    str(priv_p),
                    "--signer",
                    "ci@enterprise",
                    "--output",
                    str(att_p),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                check=True,
                capture_output=True,
            )
            # Clean verify -> exit 0
            ok_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "trajectory_gap.cli",
                    "verify",
                    "--config",
                    str(REPO_ROOT / "examples" / "sample_mcp.json"),
                    "--lockfile",
                    str(REPO_ROOT / "examples" / "sample_mcp.lock"),
                    "--attestation",
                    str(att_p),
                    "--public-key",
                    str(pub_p),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            self.assertTrue(json.loads(ok_proc.stdout)["attestation"]["verified"])

            # Tamper attestation payload -> exit 1
            att_obj = json.loads(att_p.read_text(encoding="utf-8"))
            att_obj["signatures"][0]["sig"] = base64.b64encode(b"\x30\x06\x02\x01\x01\x02\x01\x01").decode("ascii")
            att_p.write_text(json.dumps(att_obj), encoding="utf-8")
            bad_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "trajectory_gap.cli",
                    "verify",
                    "--config",
                    str(REPO_ROOT / "examples" / "sample_mcp.json"),
                    "--lockfile",
                    str(REPO_ROOT / "examples" / "sample_mcp.lock"),
                    "--attestation",
                    str(att_p),
                    "--public-key",
                    str(pub_p),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_proc.returncode, 1)


class TestMultiTenantRBACIsolation(unittest.TestCase):
    def _http(
        self,
        url: str,
        *,
        method: str = "GET",
        bearer: str | None = None,
        body: dict[str, object] | None = None,
    ) -> tuple[int, dict[str, object] | str]:
        headers: dict[str, str] = {}
        data: bytes | None = None
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                ctype = resp.headers.get("Content-Type", "")
                return int(resp.status), json.loads(raw) if "application/json" in ctype else raw
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            exc.close()
            try:
                return int(exc.code), json.loads(raw)
            except json.JSONDecodeError:
                return int(exc.code), raw

    def test_live_http_tenant_isolation_scope_separation_role_enforcement_and_revocation(self) -> None:
        policy = PolicyEngine.from_json_file(REPO_ROOT / "examples" / "enterprise_policy.json")
        store = CommitRelayStore(
            signing_key=b"rbac-test-signing-key-2026-v080!",
            policy_engine=policy,
            passkey_rp_id="127.0.0.1",
        )
        rbac = TenantRBACRegistry()
        _, treasury_agent_key = rbac.issue_api_key(
            tenant_id="treasury-prod",
            actor_name="ap-agent-01",
            scopes=("proposals:submit", "proposals:read", "proposals:verify"),
        )
        ctrl_principal, treasury_ctrl_key = rbac.issue_api_key(
            tenant_id="treasury-prod",
            actor_name="controller@treasury",
            scopes=("proposals:read", "proposals:decide"),
            roles=("finance-controller",),
        )
        _, treasury_ciso_key = rbac.issue_api_key(
            tenant_id="treasury-prod",
            actor_name="ciso@treasury",
            scopes=("proposals:read", "proposals:decide", "audit:export"),
            roles=("security-ciso",),
        )
        _, support_admin_key = rbac.issue_api_key(
            tenant_id="support-ops",
            actor_name="admin@support",
            scopes=("tenant:admin",),
            roles=("finance-controller", "security-ciso"),
        )

        # Enroll distinct P-256 Passkeys for Controller & CISO
        ctrl_priv = 0x3141592653589793238462643383279502884197169399375105820974944592
        ciso_priv = 0x2718281828459045235360287471352662497757247093699959574966967627
        store.passkey_registry.register_credential(
            credential_id="pk-rbac-ctrl",
            operator_name="controller@treasury",
            public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(ctrl_priv)),
        )
        store.passkey_registry.register_credential(
            credential_id="pk-rbac-ciso",
            operator_name="ciso@treasury",
            public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(ciso_priv)),
        )

        srv = create_relay_http_server(store, host="127.0.0.1", port=0, rbac_registry=rbac)
        port = srv.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()

        try:
            # 1. Anonymous request rejected (401)
            code, _ = self._http(f"{base}/api/v1/proposals")
            self.assertEqual(code, 401)

            # 2. Agent submits proposal (even forged body tenant_id="support-ops" is overridden to treasury-prod)
            code, created = self._http(
                f"{base}/api/v1/proposals",
                method="POST",
                bearer=treasury_agent_key,
                body={
                    "action_id": "wire-rbac-48500",
                    "tool_name": "execute_stripe_payout",
                    "parameters": {"destination_acct": "acct_tx", "amount_usd": 48500},
                    "tenant_id": "support-ops",
                },
            )
            self.assertEqual(code, 201)
            assert isinstance(created, dict)
            self.assertEqual(created["tenant_id"], "treasury-prod")
            challenge = str(created["challenge_b64url"])

            # 3. Agent runtime CANNOT self-approve (403 missing_required_scope)
            code, err = self._http(
                f"{base}/api/v1/proposals/wire-rbac-48500/decide",
                method="POST",
                bearer=treasury_agent_key,
                body={"approve": True},
            )
            self.assertEqual(code, 403)
            self.assertIn("missing_required_scope", str(err))

            # 4. Cross-tenant admin (support-ops) CANNOT list, read, decide, verify, or export treasury-prod
            code, sup_list = self._http(f"{base}/api/v1/proposals", bearer=support_admin_key)
            self.assertEqual(code, 200)
            assert isinstance(sup_list, dict)
            self.assertEqual(sup_list["proposals"], [])

            code, _ = self._http(
                f"{base}/api/v1/proposals/wire-rbac-48500", bearer=support_admin_key
            )
            self.assertEqual(code, 404)

            code, err = self._http(
                f"{base}/api/v1/proposals/wire-rbac-48500/decide",
                method="POST",
                bearer=support_admin_key,
                body={"approve": True, "role": "finance-controller"},
            )
            self.assertEqual(code, 403)
            self.assertIn("cross_tenant_access_denied", str(err))

            code, sup_audit = self._http(
                f"{base}/api/v1/audit/export?format=jsonl", bearer=support_admin_key
            )
            self.assertEqual(code, 200)
            self.assertNotIn("wire-rbac-48500", str(sup_audit))

            # 5. Controller CANNOT spoof security-ciso role (403 unauthorized_role_claim)
            code, err = self._http(
                f"{base}/api/v1/proposals/wire-rbac-48500/decide",
                method="POST",
                bearer=treasury_ctrl_key,
                body={"approve": True, "role": "security-ciso"},
            )
            self.assertEqual(code, 403)
            self.assertIn("unauthorized_role_claim", str(err))

            # 6. Controller + CISO legitimately co-sign with P-256 Passkeys -> APPROVED
            origin = f"http://127.0.0.1:{port}"
            ctrl_assert = build_webauthn_assertion(
                credential_id="pk-rbac-ctrl",
                private_int=ctrl_priv,
                rp_id="127.0.0.1",
                origin=origin,
                challenge_b64url=challenge,
                sign_count=1,
            ).model_dump()
            code, d1 = self._http(
                f"{base}/api/v1/proposals/wire-rbac-48500/decide",
                method="POST",
                bearer=treasury_ctrl_key,
                body={"approve": True, "webauthn_assertion": ctrl_assert},
            )
            self.assertEqual(code, 200)
            assert isinstance(d1, dict)
            self.assertEqual(d1["status"], "PENDING_QUORUM")

            ciso_assert = build_webauthn_assertion(
                credential_id="pk-rbac-ciso",
                private_int=ciso_priv,
                rp_id="127.0.0.1",
                origin=origin,
                challenge_b64url=challenge,
                sign_count=1,
            ).model_dump()
            code, d2 = self._http(
                f"{base}/api/v1/proposals/wire-rbac-48500/decide",
                method="POST",
                bearer=treasury_ciso_key,
                body={"approve": True, "webauthn_assertion": ciso_assert},
            )
            self.assertEqual(code, 200)
            assert isinstance(d2, dict)
            self.assertEqual(d2["status"], "APPROVED")

            # 7. Support-ops verify blocked; treasury-agent verify allowed
            code, sup_ver = self._http(
                f"{base}/api/v1/proposals/wire-rbac-48500/verify",
                method="POST",
                bearer=support_admin_key,
                body={"parameters": {"destination_acct": "acct_tx", "amount_usd": 48500}},
            )
            self.assertEqual(code, 200)
            assert isinstance(sup_ver, dict)
            self.assertFalse(sup_ver["allowed"])

            code, tr_ver = self._http(
                f"{base}/api/v1/proposals/wire-rbac-48500/verify",
                method="POST",
                bearer=treasury_agent_key,
                body={"parameters": {"destination_acct": "acct_tx", "amount_usd": 48500}},
            )
            self.assertEqual(code, 200)
            assert isinstance(tr_ver, dict)
            self.assertTrue(tr_ver["allowed"])

            # 8. Treasury CISO sees treasury events in tenant-filtered audit export
            code, tr_audit = self._http(
                f"{base}/api/v1/audit/export?format=jsonl", bearer=treasury_ciso_key
            )
            self.assertEqual(code, 200)
            self.assertIn("wire-rbac-48500", str(tr_audit))

            # 9. Revoking Controller key immediately invalidates access (401)
            self.assertTrue(rbac.revoke_key(ctrl_principal.key_id))
            code, _ = self._http(f"{base}/api/v1/proposals", bearer=treasury_ctrl_key)
            self.assertEqual(code, 401)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()


class TestAsyncSDKAndMCPClientWrapper(unittest.TestCase):
    def test_async_decorators_openai_anthropic_and_mcp_client_wrapper(self) -> None:
        async def _scenario() -> None:
            policy = PolicyEngine.from_json_file(REPO_ROOT / "examples" / "enterprise_policy.json")
            relay = CommitRelayStore(
                signing_key=b"async-sdk-signing-key-2026-v080!",
                policy_engine=policy,
                passkey_rp_id="127.0.0.1",
            )
            guard = TrajectoryGuard(relay_store=relay, tenant_id="treasury-async")
            ctrl_priv = 0x5152535455565758596061626364656667686970717273747576777879808182
            ciso_priv = 0x8182838485868788899091929394959697989900010203040506070809101112
            relay.passkey_registry.register_credential(
                credential_id="pk-async-ctrl",
                operator_name="ctrl@async",
                public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(ctrl_priv)),
            )
            relay.passkey_registry.register_credential(
                credential_id="pk-async-ciso",
                operator_name="ciso@async",
                public_key_sec1_b64url=b64url_encode(p256_public_key_from_private(ciso_priv)),
            )

            try:
                @guard.protect_async_tool("get_invoice_status")
                async def async_get_invoice(invoice_id: str) -> dict[str, object]:
                    await asyncio.sleep(0)
                    return {"invoice_id": invoice_id, "async": True}

                @guard.protect_async_tool("postgres_execute_ddl")
                async def async_ddl(sql: str) -> str:
                    await asyncio.sleep(0)
                    return sql

                @guard.protect_async_tool("get_permit_async", airlock_schema=SanitizedPermitSignal)
                async def async_permit(**kwargs: object) -> dict[str, object]:
                    await asyncio.sleep(0)
                    return dict(kwargs)

                # Async TIER_0 allowed
                ro = await async_get_invoice("INV-ASYNC-1")
                self.assertTrue(ro["async"])

                # Async policy DENY blocked
                with self.assertRaises(PolicyDeniedError):
                    await async_ddl("TRUNCATE TABLE invoices;")

                # Async Airlock rejects U+E0041 smuggling
                with self.assertRaises(AirlockValidationError):
                    await async_permit(
                        permit_id="PM-2026-00481",
                        county_fips="48000",
                        category="COMMERCIAL_NEW",
                        declared_valuation_usd=100000,
                        square_feet=1200,
                        parcel_account="BAD" + chr(0xE0041) + "1",
                    )

                # Async MCP ClientSession.call_tool wrapper
                mcp_calls: list[tuple[str, dict[str, object]]] = []

                async def fake_mcp_call_tool(name: str, args: dict[str, object]) -> dict[str, object]:
                    await asyncio.sleep(0)
                    mcp_calls.append((name, args))
                    return {"mcp_ok": True, "name": name, "args": args}

                with self.assertRaises(CommitApprovalRequiredError) as hold:
                    await guard.wrap_mcp_client_call(
                        fake_mcp_call_tool,
                        "execute_stripe_payout",
                        {"destination_acct": "acct_mcp", "amount_usd": 48500},
                    )
                act_id = hold.exception.action_id
                self.assertEqual(hold.exception.tenant_id, "treasury-async")
                self.assertEqual(len(mcp_calls), 0)

                # Complete 2-of-2 Passkey Quorum
                rec = relay.get(act_id, tenant_id="treasury-async")
                assert rec is not None
                for cid, priv, op, role in (
                    ("pk-async-ctrl", ctrl_priv, "ctrl@async", "finance-controller"),
                    ("pk-async-ciso", ciso_priv, "ciso@async", "security-ciso"),
                ):
                    relay.decide(
                        act_id,
                        approve=True,
                        reviewer=op,
                        role=role,
                        webauthn_assertion=build_webauthn_assertion(
                            credential_id=cid,
                            private_int=priv,
                            rp_id="127.0.0.1",
                            origin="http://127.0.0.1:8787",
                            challenge_b64url=rec.challenge_b64url,
                            sign_count=1,
                        ),
                        expected_origin="http://127.0.0.1:8787",
                        tenant_id="treasury-async",
                    )

                # TOCTOU swap blocked before reaching MCP session
                with self.assertRaises(PolicyDeniedError):
                    await guard.wrap_mcp_client_call(
                        fake_mcp_call_tool,
                        "execute_stripe_payout",
                        {"destination_acct": "acct_mcp", "amount_usd": 485000},
                        action_id=act_id,
                    )
                self.assertEqual(len(mcp_calls), 0)

                # Exact approved MCP call executes ONCE; replay blocked
                exec_res = await guard.wrap_mcp_client_call(
                    fake_mcp_call_tool,
                    "execute_stripe_payout",
                    {"destination_acct": "acct_mcp", "amount_usd": 48500},
                    action_id=act_id,
                )
                self.assertTrue(exec_res.result["mcp_ok"])
                self.assertEqual(len(mcp_calls), 1)

                with self.assertRaises(PolicyDeniedError):
                    await guard.wrap_mcp_client_call(
                        fake_mcp_call_tool,
                        "execute_stripe_payout",
                        {"destination_acct": "acct_mcp", "amount_usd": 48500},
                        action_id=act_id,
                    )

                # Async OpenAI & Anthropic interceptors
                async def async_inv(invoice_id: str) -> dict[str, object]:
                    await asyncio.sleep(0)
                    return {"invoice_id": invoice_id, "paid": True}

                async def async_wire(destination_acct: str, amount_usd: int) -> dict[str, object]:
                    await asyncio.sleep(0)
                    return {"wired": amount_usd}

                handlers = {"get_invoice_status": async_inv, "execute_stripe_payout": async_wire}
                oai = await guard.aintercept_openai_tool_call(
                    {
                        "id": "call_async_1",
                        "function": {
                            "name": "get_invoice_status",
                            "arguments": json.dumps({"invoice_id": "INV-A1"}),
                        },
                    },
                    handlers,
                )
                self.assertEqual(json.loads(oai["content"])["status"], "OK")

                ant = await guard.aintercept_anthropic_tool_use(
                    {
                        "type": "tool_use",
                        "id": "toolu_async_2",
                        "name": "execute_stripe_payout",
                        "input": {"destination_acct": "acct_a", "amount_usd": 50000},
                    },
                    handlers,
                )
                self.assertTrue(ant["is_error"])
                ant_body = json.loads(ant["content"])
                self.assertEqual(ant_body["status"], "APPROVAL_REQUIRED")
                self.assertEqual(ant_body["tenant_id"], "treasury-async")
            finally:
                guard.close()

        asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
