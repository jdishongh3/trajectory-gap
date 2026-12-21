import hashlib
import json
import secrets
import sqlite3
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from trajectory_gap import __version__
from trajectory_gap.audit_ledger import SQLiteAuditLedger
from trajectory_gap.commit_relay import CommitRelayStore, create_relay_http_server
from trajectory_gap.passkey_auth import (
    b64url_encode,
    build_webauthn_assertion,
    extract_p256_from_attestation_object,
    p256_public_key_from_private,
)
from trajectory_gap.siem_exporter import (
    build_otlp_trace_payload,
    export_events_cef,
    export_events_jsonl,
)


def _cbor_uint(major: int, n: int) -> bytes:
    prefix = major << 5
    if n < 24:
        return bytes([prefix | n])
    if n < 256:
        return bytes([prefix | 24, n])
    if n < 65536:
        return bytes([prefix | 25]) + struct.pack(">H", n)
    return bytes([prefix | 26]) + struct.pack(">I", n)


def _cbor_encode(obj: object) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_uint(0, obj)
        return _cbor_uint(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_uint(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_uint(3, len(raw)) + raw
    if isinstance(obj, dict):
        out = _cbor_uint(5, len(obj))
        for k, v in obj.items():
            out += _cbor_encode(k) + _cbor_encode(v)
        return out
    raise TypeError(f"Unsupported CBOR test type: {type(obj)}")


def _make_fido2_attestation_object(
    *, rp_id: str, credential_id_raw: bytes, pub_sec1: bytes
) -> str:
    cose_key = _cbor_encode(
        {
            1: 2,  # kty: EC2
            3: -7,  # alg: ES256
            -1: 1,  # crv: P-256
            -2: pub_sec1[1:33],  # X
            -3: pub_sec1[33:65],  # Y
        }
    )
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    flags = 0x01 | 0x04 | 0x40  # UP | UV | AT
    aaguid = b"\x00" * 16
    auth_data = (
        rp_hash
        + bytes([flags])
        + struct.pack(">I", 0)
        + aaguid
        + struct.pack(">H", len(credential_id_raw))
        + credential_id_raw
        + cose_key
    )
    att_obj = _cbor_encode({"fmt": "none", "authData": auth_data, "attStmt": {}})
    return b64url_encode(att_obj)


class TestAuditLedgerFido2AndSiem(unittest.TestCase):
    def test_fido2_cbor_attestation_extraction_and_sqlite_wal_restart_persistence(self) -> None:
        key = b"durable-sqlite-wal-signing-secret-2026!"
        priv = secrets.randbelow(1 << 250) + 1
        pub_sec1 = p256_public_key_from_private(priv)
        raw_cred_id = b"yubikey-hw-cred-2026"
        att_b64 = _make_fido2_attestation_object(
            rp_id="127.0.0.1", credential_id_raw=raw_cred_id, pub_sec1=pub_sec1
        )

        # Direct CBOR/COSE extraction matches exact 65-byte SEC1 P-256 public key
        extracted_cid, extracted_sec1 = extract_p256_from_attestation_object(att_b64)
        self.assertEqual(extracted_cid, b64url_encode(raw_cred_id))
        self.assertEqual(extracted_sec1, pub_sec1)

        with tempfile.TemporaryDirectory() as tmpd:
            db_path = Path(tmpd) / "trajectorygate.db"

            # ---- Process Run #1 ----
            store1 = CommitRelayStore(
                signing_key=key,
                passkey_rp_id="127.0.0.1",
                require_passkey_for_approve=True,
                storage_path=db_path,
            )
            cred = store1.passkey_registry.register_attestation(
                operator_name="jacob-yubikey",
                attestation_object_b64url=att_b64,
            )
            params1 = {"recipient": "vendor@verified.example", "amount_usd": 2500}
            rec1 = store1.submit_proposal(
                action_id="wal-wire-2500",
                tool_name="execute_wire",
                parameters=params1,
            )
            assertion1 = build_webauthn_assertion(
                credential_id=cred.credential_id,
                private_int=priv,
                rp_id="127.0.0.1",
                origin="http://127.0.0.1:8787",
                challenge_b64url=rec1.challenge_b64url,
                sign_count=7,
                user_verified=True,
            )
            decided1 = store1.decide(
                "wal-wire-2500",
                approve=True,
                webauthn_assertion=assertion1,
                expected_origin="http://127.0.0.1:8787",
            )
            self.assertEqual(decided1.auth_method, "webauthn_p256")
            ok_exec, _ = store1.verify_execution("wal-wire-2500", params1)
            self.assertTrue(ok_exec)
            store1.close()

            # ---- Process Run #2 (Simulated Container Restart) ----
            store2 = CommitRelayStore(
                signing_key=key,
                passkey_rp_id="127.0.0.1",
                require_passkey_for_approve=True,
                storage_path=db_path,
            )
            try:
                # Persisted proposal cannot be replayed OR overwritten after restart
                replay_ok, replay_reason = store2.verify_execution("wal-wire-2500", params1)
                self.assertFalse(replay_ok)
                self.assertIn("replay", replay_reason.lower())

                with self.assertRaises(FileExistsError):
                    store2.submit_proposal(
                        action_id="wal-wire-2500",
                        tool_name="execute_wire",
                        parameters={"amount_usd": 1},
                    )

                # Enrolled hardware Passkey & signCount=7 survived restart!
                rec2 = store2.submit_proposal(
                    action_id="wal-wire-900",
                    tool_name="execute_wire",
                    parameters={"recipient": "vendor@verified.example", "amount_usd": 900},
                )
                # Cloned signCount=7 (<= 7) MUST fail across restart
                cloned = build_webauthn_assertion(
                    credential_id=cred.credential_id,
                    private_int=priv,
                    rp_id="127.0.0.1",
                    origin="http://127.0.0.1:8787",
                    challenge_b64url=rec2.challenge_b64url,
                    sign_count=7,
                    user_verified=True,
                )
                with self.assertRaises(PermissionError):
                    store2.decide(
                        "wal-wire-900",
                        approve=True,
                        webauthn_assertion=cloned,
                        expected_origin="http://127.0.0.1:8787",
                    )

                # Fresh signCount=8 SUCCEEDS across restart!
                fresh = build_webauthn_assertion(
                    credential_id=cred.credential_id,
                    private_int=priv,
                    rp_id="127.0.0.1",
                    origin="http://127.0.0.1:8787",
                    challenge_b64url=rec2.challenge_b64url,
                    sign_count=8,
                    user_verified=True,
                )
                decided2 = store2.decide(
                    "wal-wire-900",
                    approve=True,
                    webauthn_assertion=fresh,
                    expected_origin="http://127.0.0.1:8787",
                )
                self.assertEqual(decided2.status, "APPROVED")

                # Verify full SHA-256 + HMAC audit ledger chain intact
                chain_ok, issues = store2.ledger.verify_chain()
                self.assertTrue(chain_ok, issues)
                events = store2.ledger.list_events()
                self.assertGreaterEqual(len(events), 6)

                # Export SIEM CEF, JSONL, and OpenTelemetry OTLP spans
                cef_text = export_events_cef(events)
                self.assertIn(f"CEF:0|TrajectoryGate|trajectory-gap|{__version__}|", cef_text)
                self.assertIn("REPLAY_BLOCKED", cef_text)

                jsonl_lines = [
                    json.loads(line) for line in export_events_jsonl(events).strip().splitlines()
                ]
                self.assertEqual(jsonl_lines[0]["schema"], "trajectorygate.audit.v1")

                otlp = build_otlp_trace_payload(events)
                spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
                self.assertEqual(len(spans), len(events))
                self.assertEqual(len(spans[0]["traceId"]), 32)
                self.assertEqual(len(spans[0]["spanId"]), 16)
                self.assertTrue(any(s["status"]["code"] == 2 for s in spans))
            finally:
                store2.close()

            # Direct SQL tampering breaks audit chain verification immediately
            raw_conn = sqlite3.connect(str(db_path))
            raw_conn.execute("UPDATE audit_events SET detail = 'tampered' WHERE seq = 1")
            raw_conn.commit()
            raw_conn.close()

            ledger_check = SQLiteAuditLedger(db_path, signing_key=key)
            try:
                tampered_ok, tampered_issues = ledger_check.verify_chain()
                self.assertFalse(tampered_ok)
                self.assertTrue(any("event_hash_tampered" in i for i in tampered_issues))
                self.assertTrue(any("event_hmac_mismatch" in i for i in tampered_issues))
            finally:
                ledger_check.close()

    def test_http_relay_audit_export_endpoints_require_csrf_and_render_all_formats(self) -> None:
        store = CommitRelayStore(signing_key=b"audit-export-http-test-secret-2026!")
        store.submit_proposal(
            action_id="exp-wire-01",
            tool_name="execute_wire",
            parameters={"amount_usd": 4200},
        )
        store.decide("exp-wire-01", approve=False, reviewer="ciso")

        srv = create_relay_http_server(store, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"

        try:
            # Missing X-CSRF-Token returns 403
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base}/api/v1/audit/export?format=cef", timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            hdrs = {"X-CSRF-Token": srv.operator_token}
            for fmt, needle in (
                ("cef", f"CEF:0|TrajectoryGate|trajectory-gap|{__version__}|"),
                ("jsonl", "trajectorygate.audit.v1"),
                ("otlp", "resourceSpans"),
            ):
                req = urllib.request.Request(
                    f"{base}/api/v1/audit/export?format={fmt}", headers=hdrs, method="GET"
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    body = resp.read().decode("utf-8")
                    self.assertIn(needle, body)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()
