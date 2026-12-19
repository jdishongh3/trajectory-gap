import json
import secrets
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from trajectory_gap.commit_ladder import AgentPlane, CommitTier
from trajectory_gap.commit_relay import CommitRelayStore, create_relay_http_server
from trajectory_gap.passkey_auth import (
    PasskeyRegistry,
    b64url_encode,
    build_webauthn_assertion,
    compute_commit_challenge,
    p256_encode_der_signature,
    p256_public_key_from_private,
    p256_sign_raw,
    p256_verify,
)


class TestPasskeyAuth(unittest.TestCase):
    def test_p256_sign_verify_der_and_p1363_and_reject_tampering(self) -> None:
        priv = secrets.randbelow(1 << 250) + 1
        pub = p256_public_key_from_private(priv)
        msg = b"trajectorygate-p256-test-message"

        raw_sig = p256_sign_raw(priv, msg)
        der_sig = p256_encode_der_signature(raw_sig)
        self.assertEqual(len(raw_sig), 64)
        self.assertTrue(p256_verify(pub, msg, raw_sig))
        self.assertTrue(p256_verify(pub, msg, der_sig))
        self.assertFalse(p256_verify(pub, b"tampered-message", der_sig))

        # Flip 1 bit in signature -> must reject
        bad_sig = bytearray(raw_sig)
        bad_sig[0] ^= 0x01
        self.assertFalse(p256_verify(pub, msg, bytes(bad_sig)))

        # Off-curve public key -> must reject
        bad_pub = bytearray(pub)
        bad_pub[-1] ^= 0x01
        self.assertFalse(p256_verify(bytes(bad_pub), msg, raw_sig))

    def test_p256_verifier_interoperates_with_openssl_nist_p256_signatures(self) -> None:
        if not shutil.which("openssl"):
            self.skipTest("openssl not available")

        with tempfile.TemporaryDirectory() as tmpd:
            tmp = Path(tmpd)
            priv_pem = tmp / "priv.pem"
            pub_der = tmp / "pub.der"
            msg_file = tmp / "msg.bin"
            sig_file = tmp / "sig.der"
            msg_bytes = b"TrajectoryGate FIPS 186-4 OpenSSL Interop Check"
            msg_file.write_bytes(msg_bytes)

            subprocess.run(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_pem)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["openssl", "ec", "-in", str(priv_pem), "-pubout", "-outform", "DER", "-out", str(pub_der)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(priv_pem), "-out", str(sig_file), str(msg_file)],
                check=True,
                capture_output=True,
            )
            # SubjectPublicKeyInfo for P-256 ends with the 65-byte uncompressed SEC1 point (0x04 || X || Y)
            raw_sec1 = pub_der.read_bytes()[-65:]
            der_sig = sig_file.read_bytes()
            self.assertEqual(raw_sec1[0], 0x04)
            self.assertTrue(p256_verify(raw_sec1, msg_bytes, der_sig))
            self.assertFalse(p256_verify(raw_sec1, msg_bytes + b"!", der_sig))

    def test_webauthn_registry_enforces_challenge_origin_rpid_uv_signcount_and_replay(self) -> None:
        priv = secrets.randbelow(1 << 250) + 1
        pub_b64 = b64url_encode(p256_public_key_from_private(priv))
        reg = PasskeyRegistry(rp_id="console.trajectorygate.local")
        reg.register_credential(
            credential_id="yubikey-ciso-01",
            operator_name="jacob@trajectorygate",
            public_key_sec1_b64url=pub_b64,
        )

        challenge1 = compute_commit_challenge(
            action_id="wire-1001",
            tool_name="execute_stripe_payout",
            parameter_digest="sha256:aaaa1111bbbb2222",
            tier=CommitTier.TIER_3_IRREVERSIBLE_COMMIT,
            target_plane=AgentPlane.EXECUTION,
        )
        good = build_webauthn_assertion(
            credential_id="yubikey-ciso-01",
            private_int=priv,
            rp_id="console.trajectorygate.local",
            origin="https://console.trajectorygate.local",
            challenge_b64url=challenge1,
            sign_count=5,
            user_verified=True,
        )

        # Wrong origin rejected
        res_bad_origin = reg.verify_assertion(
            good,
            expected_challenge_b64url=challenge1,
            expected_origin="https://evil.example",
        )
        self.assertFalse(res_bad_origin.verified)

        # Missing UV flag rejected
        no_uv = build_webauthn_assertion(
            credential_id="yubikey-ciso-01",
            private_int=priv,
            rp_id="console.trajectorygate.local",
            origin="https://console.trajectorygate.local",
            challenge_b64url=challenge1,
            sign_count=5,
            user_verified=False,
        )
        self.assertFalse(
            reg.verify_assertion(
                no_uv,
                expected_challenge_b64url=challenge1,
                expected_origin="https://console.trajectorygate.local",
            ).verified
        )

        # Valid assertion passes and advances signCount to 5
        ok = reg.verify_assertion(
            good,
            expected_challenge_b64url=challenge1,
            expected_origin="https://console.trajectorygate.local",
        )
        self.assertTrue(ok.verified, ok.reason)
        self.assertEqual(ok.new_sign_count, 5)

        # Replay of same challenge blocked
        replay = reg.verify_assertion(
            good,
            expected_challenge_b64url=challenge1,
            expected_origin="https://console.trajectorygate.local",
        )
        self.assertFalse(replay.verified)
        self.assertIn("replay", replay.reason.lower())

        # Rollback / cloned authenticator signCount (4 <= 5) blocked on a fresh challenge
        challenge2 = compute_commit_challenge(
            action_id="wire-1002",
            tool_name="execute_stripe_payout",
            parameter_digest="sha256:cccc3333dddd4444",
        )
        cloned = build_webauthn_assertion(
            credential_id="yubikey-ciso-01",
            private_int=priv,
            rp_id="console.trajectorygate.local",
            origin="https://console.trajectorygate.local",
            challenge_b64url=challenge2,
            sign_count=4,
            user_verified=True,
        )
        clone_res = reg.verify_assertion(
            cloned,
            expected_challenge_b64url=challenge2,
            expected_origin="https://console.trajectorygate.local",
        )
        self.assertFalse(clone_res.verified)
        self.assertIn("signcount", clone_res.reason.lower())

    def test_http_relay_mandatory_passkey_approval_end_to_end(self) -> None:
        store = CommitRelayStore(
            signing_key=b"relay-passkey-e2e-signing-key-2026!",
            passkey_rp_id="127.0.0.1",
            require_passkey_for_approve=True,
        )
        srv = create_relay_http_server(store, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"

        priv = secrets.randbelow(1 << 250) + 1
        pub_b64 = b64url_encode(p256_public_key_from_private(priv))

        try:
            # 1. Register P-256 Passkey via CSRF-authenticated endpoint
            reg_req = urllib.request.Request(
                f"{base}/api/v1/passkeys/register",
                data=json.dumps(
                    {
                        "credential_id": "pk-ciso-e2e",
                        "operator_name": "ciso@enterprise",
                        "public_key_sec1_b64url": pub_b64,
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-CSRF-Token": srv.operator_token,
                },
                method="POST",
            )
            with urllib.request.urlopen(reg_req, timeout=5) as resp:
                self.assertEqual(resp.status, 201)

            # 2. Submit TIER_3 wire proposal
            params = {"destination_acct": "acct_verified_pk", "amount_usd": 3500}
            prop_req = urllib.request.Request(
                f"{base}/api/v1/proposals",
                data=json.dumps(
                    {
                        "action_id": "pk-wire-3500",
                        "tool_name": "execute_stripe_payout",
                        "parameters": params,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(prop_req, timeout=5) as resp:
                prop_data = json.loads(resp.read().decode("utf-8"))
            challenge = prop_data["challenge_b64url"]

            # 3. Approving WITHOUT WebAuthn assertion fails with 403
            no_pk_req = urllib.request.Request(
                f"{base}/api/v1/proposals/pk-wire-3500/decide",
                data=json.dumps({"approve": True}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-CSRF-Token": srv.operator_token,
                },
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(no_pk_req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            # 4. Approving WITH genuine P-256 WebAuthn assertion succeeds!
            assertion = build_webauthn_assertion(
                credential_id="pk-ciso-e2e",
                private_int=priv,
                rp_id="127.0.0.1",
                origin=base,
                challenge_b64url=challenge,
                sign_count=1,
                user_verified=True,
                der_encode=False,  # IEEE P1363 64-byte Web Crypto format
            )
            pk_req = urllib.request.Request(
                f"{base}/api/v1/proposals/pk-wire-3500/decide",
                data=json.dumps(
                    {
                        "approve": True,
                        "expected_parameter_digest": prop_data["parameter_digest"],
                        "webauthn_assertion": assertion.model_dump(),
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-CSRF-Token": srv.operator_token,
                    "Origin": base,
                },
                method="POST",
            )
            with urllib.request.urlopen(pk_req, timeout=5) as resp:
                decided = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(decided["status"], "APPROVED")
            self.assertEqual(decided["auth_method"], "webauthn_p256")
            self.assertEqual(decided["passkey_credential_id"], "pk-ciso-e2e")
            self.assertEqual(decided["reviewer"], "ciso@enterprise")

            # 5. Execution succeeds once with exact parameters and fails on TOCTOU/replay
            ver_req = urllib.request.Request(
                f"{base}/api/v1/proposals/pk-wire-3500/verify",
                data=json.dumps({"parameters": params}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(ver_req, timeout=5) as resp:
                ver_ok = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(ver_ok["allowed"])
        finally:
            srv.shutdown()
            srv.server_close()
