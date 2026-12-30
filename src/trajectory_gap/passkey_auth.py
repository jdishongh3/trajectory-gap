"""
Zero-Dependency W3C WebAuthn FIDO2 & NIST P-256 (`ES256`) Asymmetric Step-Up Verifier.

Replaces shared symmetric secrets with hardware-backed asymmetric Passkey / ECDSA P-256
(`secp256r1`) cryptographic signatures for out-of-band `TIER_3` agent commit approvals:
  - Cryptographically binds the WebAuthn challenge directly to the canonical commit tuple:
    `SHA-256(json([action_id, tool_name, parameter_digest, tier, target_plane]))`
  - Verifies full W3C WebAuthn Assertion structure:
      1. `clientDataJSON`: `type == "webauthn.get"`, exact `origin` match, exact `challenge` match
      2. `authenticatorData` (>= 37 bytes): `rpIdHash == SHA-256(rp_id)`, User Present (`UP`)
         and optional User Verified (`UV`) flags, and strictly monotonic `signCount` anti-clone check
      3. Strict ASN.1 DER (or raw 64-byte IEEE P1363) ECDSA P-256 signature verification over
         `authenticatorData || SHA-256(clientDataJSON)` against the operator's registered P-256 key
  - Zero external C/Rust dependencies (pure Python stdlib + Pydantic v2), verified against
    NIST FIPS 186-4 P-256 curve parameters (`secp256r1`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import threading
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap.commit_ladder import AgentPlane, CommitTier

if TYPE_CHECKING:
    from trajectory_gap.audit_ledger import SQLiteAuditLedger

# NIST FIPS 186-4 P-256 (secp256r1) Domain Parameters
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_G: tuple[int, int] = (_GX, _GY)

_WEBAUTHN_FLAG_UP = 0x01  # User Present
_WEBAUTHN_FLAG_UV = 0x04  # User Verified
_WEBAUTHN_FLAG_AT = 0x40  # Attested Credential Data Included

_MAX_CBOR_DEPTH = 16


def _cbor_read_arg(data: bytes, offset: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, offset
    if ai == 24:
        if offset + 1 > len(data):
            raise ValueError("Truncated CBOR 1-byte argument")
        return data[offset], offset + 1
    if ai == 25:
        if offset + 2 > len(data):
            raise ValueError("Truncated CBOR 2-byte argument")
        return struct.unpack(">H", data[offset : offset + 2])[0], offset + 2
    if ai == 26:
        if offset + 4 > len(data):
            raise ValueError("Truncated CBOR 4-byte argument")
        return struct.unpack(">I", data[offset : offset + 4])[0], offset + 4
    if ai == 27:
        if offset + 8 > len(data):
            raise ValueError("Truncated CBOR 8-byte argument")
        return struct.unpack(">Q", data[offset : offset + 8])[0], offset + 8
    raise ValueError(f"Unsupported CBOR additional info: {ai}")


def _cbor_decode(data: bytes, offset: int = 0, depth: int = 0) -> tuple[Any, int]:
    """Minimal zero-dependency RFC 8949 CBOR decoder for WebAuthn attestation & COSE keys."""
    if depth > _MAX_CBOR_DEPTH:
        raise ValueError("CBOR nesting depth exceeded")
    if offset >= len(data):
        raise ValueError("Unexpected end of CBOR input")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:  # unsigned int
        return _cbor_read_arg(data, offset, ai)
    if major == 1:  # negative int
        val, offset = _cbor_read_arg(data, offset, ai)
        return -1 - val, offset
    if major == 2:  # byte string
        length, offset = _cbor_read_arg(data, offset, ai)
        if offset + length > len(data):
            raise ValueError("Truncated CBOR byte string")
        return data[offset : offset + length], offset + length
    if major == 3:  # text string
        length, offset = _cbor_read_arg(data, offset, ai)
        if offset + length > len(data):
            raise ValueError("Truncated CBOR text string")
        return data[offset : offset + length].decode("utf-8"), offset + length
    if major == 4:  # array
        count, offset = _cbor_read_arg(data, offset, ai)
        if count > len(data) - offset:
            raise ValueError("CBOR array length exceeds remaining input bytes")
        items: list[Any] = []
        for _ in range(count):
            item, offset = _cbor_decode(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:  # map
        count, offset = _cbor_read_arg(data, offset, ai)
        if count * 2 > len(data) - offset:
            raise ValueError("CBOR map length exceeds remaining input bytes")
        mapping: dict[Any, Any] = {}
        for _ in range(count):
            k, offset = _cbor_decode(data, offset, depth + 1)
            if k in mapping:
                raise ValueError("Duplicate key in CBOR map")
            v, offset = _cbor_decode(data, offset, depth + 1)
            mapping[k] = v
        return mapping, offset
    if major == 7:
        if ai == 20:
            return False, offset
        if ai == 21:
            return True, offset
        if ai in (22, 23):
            return None, offset
    raise ValueError(f"Unsupported CBOR major type {major} (ai={ai})")


def extract_p256_from_cose_key(cose_bytes: bytes, *, allow_trailing: bool = False) -> bytes:
    """
    Parse a CBOR-encoded COSE_Key (RFC 8152 EC2 ES256 P-256) and return the validated
    65-byte uncompressed SEC1 public key (`0x04 || X || Y`).
    """
    cose_map, end_offset = _cbor_decode(cose_bytes, 0)
    if not allow_trailing and end_offset != len(cose_bytes):
        raise ValueError("Unexpected trailing bytes after COSE_Key CBOR map")
    if not isinstance(cose_map, dict):
        raise ValueError("COSE_Key must decode to a CBOR map")
    if cose_map.get(1) != 2:  # kty == EC2
        raise ValueError(f"Unsupported COSE key type (expected EC2=2, got {cose_map.get(1)})")
    if cose_map.get(3) != -7:  # alg == ES256
        raise ValueError(f"Unsupported COSE alg (expected ES256=-7, got {cose_map.get(3)})")
    if cose_map.get(-1) != 1:  # crv == P-256
        raise ValueError(f"Unsupported COSE curve (expected P-256=1, got {cose_map.get(-1)})")
    x = cose_map.get(-2)
    y = cose_map.get(-3)
    if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
        raise ValueError("COSE EC2 P-256 coordinates (-2, -3) must be 32-byte strings")
    sec1 = b"\x04" + x + y
    parse_p256_public_key(sec1)
    return sec1


def extract_p256_from_attestation_object(attestation_object_b64url: str) -> tuple[str, bytes]:
    """
    Extract `(credential_id_b64url, sec1_public_key_bytes)` from a W3C WebAuthn hardware
    `navigator.credentials.create()` CBOR `attestationObject` (`authData` -> `attestedCredentialData`).
    """
    raw = b64url_decode(attestation_object_b64url)
    att_obj, end_offset = _cbor_decode(raw, 0)
    if end_offset != len(raw):
        raise ValueError("Unexpected trailing bytes in WebAuthn attestationObject")
    if not isinstance(att_obj, dict) or not isinstance(att_obj.get("authData"), bytes):
        raise ValueError("Invalid WebAuthn attestationObject CBOR structure")
    auth_data: bytes = att_obj["authData"]
    if len(auth_data) < 55:
        raise ValueError("authData too short to contain attestedCredentialData")
    flags = auth_data[32]
    if not (flags & _WEBAUTHN_FLAG_AT):
        raise ValueError("WebAuthn authData missing AT (attestedCredentialData) flag")
    # 32B rpIdHash + 1B flags + 4B signCount + 16B AAGUID = 53 bytes
    cred_id_len = struct.unpack(">H", auth_data[53:55])[0]
    cred_end = 55 + cred_id_len
    if cred_id_len == 0 or cred_end >= len(auth_data):
        raise ValueError("Invalid WebAuthn credentialIdLength in attestedCredentialData")
    cred_id_bytes = auth_data[55:cred_end]
    cose_bytes = auth_data[cred_end:]
    has_extensions = bool(flags & 0x80)
    sec1 = extract_p256_from_cose_key(cose_bytes, allow_trailing=has_extensions)
    return b64url_encode(cred_id_bytes), sec1

_Point = tuple[int, int] | None


def _is_on_curve(pt: _Point) -> bool:
    if pt is None:
        return True
    x, y = pt
    if not (0 <= x < _P and 0 <= y < _P):
        return False
    return (y * y - (x * x * x + _A * x + _B)) % _P == 0


def _point_add(p1: _Point, p2: _Point) -> _Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = ((3 * x1 * x1 + _A) * pow(2 * y1, -1, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _scalar_mult(k: int, pt: _Point) -> _Point:
    if k % _N == 0 or pt is None:
        return None
    k = k % _N
    result: _Point = None
    addend: _Point = pt
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    cleaned = data.strip()
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + pad)


def p256_public_key_from_private(private_int: int) -> bytes:
    """Derive uncompressed 65-byte SEC1 P-256 public key (`0x04 || x || y`) from private scalar."""
    if not (1 <= private_int < _N):
        raise ValueError("P-256 private scalar out of range [1, n-1]")
    pt = _scalar_mult(private_int, _G)
    assert pt is not None
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def parse_p256_public_key(raw_sec1: bytes) -> tuple[int, int]:
    """Validate and parse a 65-byte uncompressed SEC1 P-256 public key (`0x04 || X || Y`)."""
    if len(raw_sec1) != 65 or raw_sec1[0] != 0x04:
        raise ValueError("Expected 65-byte uncompressed SEC1 P-256 public key starting with 0x04")
    x = int.from_bytes(raw_sec1[1:33], "big")
    y = int.from_bytes(raw_sec1[33:65], "big")
    if not _is_on_curve((x, y)):
        raise ValueError("Public key point is not on NIST P-256 curve")
    return (x, y)


def p256_sign_raw(private_int: int, message: bytes) -> bytes:
    """Sign `message` with SHA-256 + ECDSA P-256, returning 64-byte IEEE P1363 `r || s`."""
    if not (1 <= private_int < _N):
        raise ValueError("P-256 private scalar out of range [1, n-1]")
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        pt = _scalar_mult(k, _G)
        assert pt is not None
        r = pt[0] % _N
        if r == 0:
            continue
        s = (pow(k, -1, _N) * (z + r * private_int)) % _N
        if s == 0:
            continue
        # Low-S normalization for malleability resistance
        if s > _N // 2:
            s = _N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p256_encode_der_signature(raw_rs: bytes) -> bytes:
    """Encode 64-byte raw `r || s` into strict ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }."""
    if len(raw_rs) != 64:
        raise ValueError("Expected 64-byte raw r||s signature")

    def _der_int(val_bytes: bytes) -> bytes:
        trimmed = val_bytes.lstrip(b"\x00") or b"\x00"
        if trimmed[0] & 0x80:
            trimmed = b"\x00" + trimmed
        return bytes([0x02, len(trimmed)]) + trimmed

    body = _der_int(raw_rs[:32]) + _der_int(raw_rs[32:])
    return bytes([0x30, len(body)]) + body


def _parse_ecdsa_signature(sig: bytes) -> tuple[int, int]:
    """Parse either 64-byte IEEE P1363 `r || s` (Web Crypto) or ASN.1 DER (WebAuthn FIDO2)."""
    if len(sig) == 64:
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        return r, s

    if len(sig) < 8 or sig[0] != 0x30:
        raise ValueError("Invalid ECDSA signature encoding (expected 64-byte P1363 or ASN.1 DER)")
    seq_len = sig[1]
    if seq_len >= 0x80 or seq_len != len(sig) - 2:
        raise ValueError("Invalid ASN.1 DER SEQUENCE length")
    idx = 2
    if sig[idx] != 0x02:
        raise ValueError("Expected ASN.1 INTEGER for r")
    r_len = sig[idx + 1]
    idx += 2
    if r_len == 0 or r_len >= 0x80 or idx + r_len > len(sig):
        raise ValueError("Malformed ASN.1 r length")
    r_bytes = sig[idx : idx + r_len]
    if (r_bytes[0] & 0x80) or (r_len > 1 and r_bytes[0] == 0x00 and not (r_bytes[1] & 0x80)):
        raise ValueError("Non-canonical ASN.1 DER INTEGER encoding for r")
    r = int.from_bytes(r_bytes, "big")
    idx += r_len

    if idx + 2 > len(sig) or sig[idx] != 0x02:
        raise ValueError("Expected ASN.1 INTEGER for s")
    s_len = sig[idx + 1]
    idx += 2
    if s_len == 0 or s_len >= 0x80 or idx + s_len != len(sig):
        raise ValueError("Malformed ASN.1 s length")
    s_bytes = sig[idx : idx + s_len]
    if (s_bytes[0] & 0x80) or (s_len > 1 and s_bytes[0] == 0x00 and not (s_bytes[1] & 0x80)):
        raise ValueError("Non-canonical ASN.1 DER INTEGER encoding for s")
    s = int.from_bytes(s_bytes, "big")
    return r, s


def p256_verify(public_key_sec1: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a P-256 ECDSA SHA-256 signature (accepting both ASN.1 DER and 64-byte P1363)."""
    try:
        pub_pt = parse_p256_public_key(public_key_sec1)
        r, s = _parse_ecdsa_signature(signature)
    except ValueError:
        return False

    if not (1 <= r < _N and 1 <= s < _N):
        return False

    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    pt = _point_add(_scalar_mult(u1, _G), _scalar_mult(u2, pub_pt))
    if pt is None:
        return False
    return (pt[0] % _N) == r


def compute_commit_challenge(
    *,
    action_id: str,
    tool_name: str,
    parameter_digest: str,
    tier: CommitTier = CommitTier.TIER_3_IRREVERSIBLE_COMMIT,
    target_plane: AgentPlane = AgentPlane.EXECUTION,
) -> str:
    """
    Compute the deterministic base64url WebAuthn challenge cryptographically binding an
    operator's Passkey signature to the exact action, tool, parameter digest, tier, and plane.
    """
    canonical = json.dumps(
        [action_id, tool_name, parameter_digest, int(tier), target_plane.value],
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return b64url_encode(hashlib.sha256(canonical).digest())


class PasskeyCredentialRecord(BaseModel):
    """Registered operator Passkey / P-256 public key record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    credential_id: str = Field(..., min_length=4, max_length=256)
    operator_name: str = Field(..., min_length=1, max_length=128)
    public_key_sec1_b64url: str
    sign_count: int = Field(default=0, ge=0)


class WebAuthnAssertionPayload(BaseModel):
    """W3C WebAuthn / Web Crypto P-256 assertion submitted by the out-of-band operator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    credential_id: str
    authenticator_data_b64url: str
    client_data_json_b64url: str
    signature_b64url: str


class PasskeyVerificationResult(BaseModel):
    """Outcome of verifying a WebAuthn / P-256 commit-approval assertion."""

    model_config = ConfigDict(frozen=True)

    verified: bool
    operator_name: str | None = None
    credential_id: str | None = None
    new_sign_count: int | None = None
    reason: str


def build_webauthn_assertion(
    *,
    credential_id: str,
    private_int: int,
    rp_id: str,
    origin: str,
    challenge_b64url: str,
    sign_count: int = 1,
    user_verified: bool = True,
    der_encode: bool = True,
) -> WebAuthnAssertionPayload:
    """
    Helper constructing a spec-compliant W3C WebAuthn `webauthn.get` assertion signed by a
    NIST P-256 key (useful for CLI hardware-key emulation, SDK callers, and deterministic tests).
    """
    client_data = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": challenge_b64url,
            "origin": origin,
            "crossOrigin": False,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    flags = _WEBAUTHN_FLAG_UP | (_WEBAUTHN_FLAG_UV if user_verified else 0)
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    auth_data = rp_hash + bytes([flags]) + struct.pack(">I", sign_count)

    signed_payload = auth_data + hashlib.sha256(client_data).digest()
    raw_sig = p256_sign_raw(private_int, signed_payload)
    sig_bytes = p256_encode_der_signature(raw_sig) if der_encode else raw_sig

    return WebAuthnAssertionPayload(
        credential_id=credential_id,
        authenticator_data_b64url=b64url_encode(auth_data),
        client_data_json_b64url=b64url_encode(client_data),
        signature_b64url=b64url_encode(sig_bytes),
    )


class PasskeyRegistry:
    """
    Thread-safe registry of authorized operator P-256 Passkeys verifying W3C WebAuthn assertions
    against exact commit challenges with monotonic `signCount` clone/replay protection.
    """

    def __init__(
        self,
        *,
        rp_id: str = "localhost",
        expected_origins: set[str] | frozenset[str] | None = None,
        require_user_verification: bool = True,
        ledger: SQLiteAuditLedger | None = None,
    ) -> None:
        self._rp_id = rp_id.strip().lower()
        self._expected_rp_hash = hashlib.sha256(self._rp_id.encode("utf-8")).digest()
        self._expected_origins = frozenset(expected_origins) if expected_origins else None
        self._require_uv = require_user_verification
        self._ledger = ledger
        self._lock = threading.Lock()
        self._credentials: dict[str, PasskeyCredentialRecord] = {}
        self._used_challenges: set[str] = set()
        if self._ledger is not None:
            for row in self._ledger.load_all_passkeys():
                rec = PasskeyCredentialRecord(**row)
                self._credentials[rec.credential_id] = rec
            self._used_challenges |= self._ledger.load_used_challenges()

    @property
    def rp_id(self) -> str:
        return self._rp_id

    def register_credential(
        self,
        *,
        credential_id: str,
        operator_name: str,
        public_key_sec1_b64url: str,
        initial_sign_count: int = 0,
    ) -> PasskeyCredentialRecord:
        raw_pk = b64url_decode(public_key_sec1_b64url)
        parse_p256_public_key(raw_pk)  # validates point lies on NIST P-256 curve
        rec = PasskeyCredentialRecord(
            credential_id=credential_id,
            operator_name=operator_name,
            public_key_sec1_b64url=b64url_encode(raw_pk),
            sign_count=initial_sign_count,
        )
        with self._lock:
            if credential_id in self._credentials:
                raise FileExistsError(f"Passkey credential already registered: {credential_id}")
            if self._ledger is not None:
                self._ledger.insert_passkey(
                    rec.credential_id,
                    rec.operator_name,
                    rec.public_key_sec1_b64url,
                    rec.sign_count,
                )
            self._credentials[credential_id] = rec
        return rec

    def register_attestation(
        self,
        *,
        operator_name: str,
        attestation_object_b64url: str,
    ) -> PasskeyCredentialRecord:
        """Register a hardware FIDO2 Passkey directly from WebAuthn `attestationObject` CBOR."""
        cred_id_b64url, sec1 = extract_p256_from_attestation_object(attestation_object_b64url)
        return self.register_credential(
            credential_id=cred_id_b64url,
            operator_name=operator_name,
            public_key_sec1_b64url=b64url_encode(sec1),
        )

    def list_credentials(self) -> list[PasskeyCredentialRecord]:
        with self._lock:
            return list(self._credentials.values())

    def verify_assertion(
        self,
        assertion: WebAuthnAssertionPayload,
        *,
        expected_challenge_b64url: str,
        expected_origin: str | None = None,
    ) -> PasskeyVerificationResult:
        with self._lock:
            cred = self._credentials.get(assertion.credential_id)
            if cred is None:
                return PasskeyVerificationResult(
                    verified=False, reason="Unknown Passkey credential_id"
                )

            challenge_key = f"{cred.credential_id}:{expected_challenge_b64url}"
            if challenge_key in self._used_challenges:
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason="WebAuthn commit challenge already consumed by this Passkey (replay blocked)",
                )

            try:
                auth_data = b64url_decode(assertion.authenticator_data_b64url)
                client_data_raw = b64url_decode(assertion.client_data_json_b64url)
                sig_bytes = b64url_decode(assertion.signature_b64url)
                client_data = json.loads(client_data_raw.decode("utf-8"))
            except Exception as exc:  # noqa: BLE001
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason=f"Malformed WebAuthn assertion encoding: {exc}",
                )

            if not isinstance(client_data, dict):
                return PasskeyVerificationResult(
                    verified=False, reason="clientDataJSON must be a JSON object"
                )

            if client_data.get("type") != "webauthn.get":
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason=f"Unexpected WebAuthn clientData type: {client_data.get('type')}",
                )

            actual_challenge = str(client_data.get("challenge") or "")
            if not hmac.compare_digest(actual_challenge, expected_challenge_b64url):
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason="WebAuthn challenge mismatch against parameter-bound commit digest",
                )

            if client_data.get("crossOrigin") is True:
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason="Cross-origin WebAuthn assertions are not permitted",
                )

            actual_origin = str(client_data.get("origin") or "").strip().lower()
            if self._expected_origins is not None:
                configured = {o.strip().lower() for o in self._expected_origins}
                if actual_origin not in configured:
                    return PasskeyVerificationResult(
                        verified=False,
                        credential_id=cred.credential_id,
                        reason=f"WebAuthn origin mismatch: {actual_origin}",
                    )
            if expected_origin is not None and actual_origin != expected_origin.strip().lower():
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason=f"WebAuthn origin mismatch: {actual_origin}",
                )

            if len(auth_data) < 37:
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason="authenticatorData shorter than mandatory 37-byte WebAuthn header",
                )

            rp_hash = auth_data[:32]
            if not hmac.compare_digest(rp_hash, self._expected_rp_hash):
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason="WebAuthn rpIdHash mismatch",
                )

            flags = auth_data[32]
            if not (flags & _WEBAUTHN_FLAG_UP):
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason="WebAuthn User Present (UP) flag missing",
                )
            if self._require_uv and not (flags & _WEBAUTHN_FLAG_UV):
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason="WebAuthn User Verified (UV) flag required",
                )

            sign_count = struct.unpack(">I", auth_data[33:37])[0]
            if cred.sign_count > 0 and sign_count <= cred.sign_count:
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason=(
                        f"WebAuthn signCount rollback/clone detected "
                        f"({sign_count} <= {cred.sign_count})"
                    ),
                )

            signed_msg = auth_data + hashlib.sha256(client_data_raw).digest()
            raw_pk = b64url_decode(cred.public_key_sec1_b64url)
            if not p256_verify(raw_pk, signed_msg, sig_bytes):
                return PasskeyVerificationResult(
                    verified=False,
                    credential_id=cred.credential_id,
                    reason="ECDSA P-256 (ES256) WebAuthn signature verification failed",
                )

            self._credentials[cred.credential_id] = cred.model_copy(
                update={"sign_count": sign_count}
            )
            self._used_challenges.add(challenge_key)
            if self._ledger is not None:
                self._ledger.update_passkey_sign_count(cred.credential_id, sign_count)
                self._ledger.mark_challenge_used(challenge_key)
            return PasskeyVerificationResult(
                verified=True,
                operator_name=cred.operator_name,
                credential_id=cred.credential_id,
                new_sign_count=sign_count,
                reason=f"Verified P-256 Passkey assertion for {cred.operator_name} (signCount={sign_count})",
            )
