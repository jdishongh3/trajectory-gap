"""
Asymmetric NIST P-256 (`ES256`) `mcp.lock` Attestation & In-Toto / SLSA v1.0 Provenance.

Prevents dual-file supply-chain tampering where a compromised contributor or CI token edits
BOTH `mcp.json` and `mcp.lock` in the same pull request. Every signed `mcp.lock` carries:
  - A canonical **in-toto v1 Statement** (`https://in-toto.io/Statement/v1`) with
    **SLSA v1.0 Provenance** (`https://slsa.dev/provenance/v1`) binding `overall_sha256` and
    every individual server's `entry_sha256` / `tools_sha256` in `resolvedDependencies`
  - A **DSSE v1 Envelope** (`DSSEv1` Pre-Authentication Encoding) signed with **NIST P-256
    ECDSA (SHA-256, ASN.1 DER)** — zero external dependencies and directly interoperable with
    standard OpenSSL `SPKI` / `SEC1` / `PKCS#8` PEM keys (`openssl dgst -sha256 -verify`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap._version import __version__
from trajectory_gap.mcp_lock import MCPLockDocument, _compute_entry_sha256
from trajectory_gap.passkey_auth import (
    _N as _P256_N,
    b64url_decode,
    b64url_encode,
    p256_encode_der_signature,
    p256_public_key_from_private,
    p256_sign_raw,
    p256_verify,
    parse_p256_public_key,
)

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PROVENANCE_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"

# Exact DER SPKI prefix for NIST P-256 (id-ecPublicKey + prime256v1 + BIT STRING 65B)
_P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
)
_P256_OID_BYTES = bytes.fromhex("06082a8648ce3d030107")


class DSSESignature(BaseModel):
    """Single DSSE signature entry binding signer key ID and ASN.1 DER P-256 signature."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    keyid: str
    alg: str = "ES256"
    sig: str  # standard base64 of ASN.1 DER ECDSA signature


class MCPLockAttestationBundle(BaseModel):
    """DSSE v1 envelope wrapping a signed in-toto / SLSA v1.0 `mcp.lock` provenance statement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    envelope_version: str = "1.0"
    payloadType: str = DSSE_PAYLOAD_TYPE
    payload: str  # standard base64 of canonical UTF-8 in-toto Statement JSON
    signatures: tuple[DSSESignature, ...] = Field(..., min_length=1)


class AttestationVerificationResult(BaseModel):
    """Structured result of verifying a signed `mcp.lock` DSSE/SLSA v1.0 attestation."""

    model_config = ConfigDict(frozen=True)

    verified: bool
    signer_keyid: str | None = None
    subject_sha256: str | None = None
    lock_overall_sha256: str
    statement_predicate_type: str | None = None
    issues: tuple[str, ...] = ()


def _pem_wrap(label: str, der_bytes: bytes) -> str:
    b64 = base64.b64encode(der_bytes).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _pem_unwrap(pem_text: str) -> bytes:
    lines = [
        line.strip()
        for line in pem_text.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    if not lines:
        raise ValueError("Empty PEM payload")
    try:
        return base64.b64decode("".join(lines), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"Invalid PEM base64 encoding: {exc}") from exc


def encode_p256_public_pem(public_key_sec1: bytes) -> str:
    """Encode a 65-byte uncompressed SEC1 P-256 public key into standard SPKI PEM."""
    parse_p256_public_key(public_key_sec1)
    return _pem_wrap("PUBLIC KEY", _P256_SPKI_PREFIX + public_key_sec1)


def encode_p256_private_pem(private_int: int) -> str:
    """Encode a NIST P-256 private scalar into RFC 5915 SEC1 `EC PRIVATE KEY` PEM."""
    if not (1 <= private_int < _P256_N):
        raise ValueError("P-256 private scalar out of range [1, n-1]")
    pub_sec1 = p256_public_key_from_private(private_int)
    priv_bytes = private_int.to_bytes(32, "big")
    inner = (
        b"\x02\x01\x01"  # version = 1
        + b"\x04\x20"
        + priv_bytes  # privateKey OCTET STRING (32)
        + b"\xa0\x0a"
        + _P256_OID_BYTES  # [0] prime256v1
        + b"\xa1\x44\x03\x42\x00"
        + pub_sec1  # [1] BIT STRING publicKey
    )
    der = bytes([0x30, len(inner)]) + inner
    return _pem_wrap("EC PRIVATE KEY", der)


def generate_p256_keypair_pem() -> tuple[int, str, str, str]:
    """
    Generate a fresh cryptographically secure NIST P-256 signing keypair.
    Returns `(private_int, private_pem, public_pem, key_fingerprint_sha256)`.
    """
    priv_int = secrets.randbelow(_P256_N - 1) + 1
    pub_sec1 = p256_public_key_from_private(priv_int)
    pub_pem = encode_p256_public_pem(pub_sec1)
    priv_pem = encode_p256_private_pem(priv_int)
    key_fp = "sha256:" + hashlib.sha256(pub_sec1).hexdigest()[:32]
    return priv_int, priv_pem, pub_pem, key_fp


def load_p256_public_key(key_material: str | bytes) -> bytes:
    """
    Parse a NIST P-256 public key from standard SPKI PEM (`-----BEGIN PUBLIC KEY-----`),
    raw 65-byte SEC1 bytes, or base64url-encoded 65-byte SEC1 string.
    """
    if isinstance(key_material, bytes):
        if key_material.startswith(b"-----BEGIN"):
            key_material = key_material.decode("utf-8")
        elif len(key_material) == 65 and key_material[0] == 0x04:
            parse_p256_public_key(key_material)
            return key_material
        elif key_material.startswith(_P256_SPKI_PREFIX) and len(key_material) == len(
            _P256_SPKI_PREFIX
        ) + 65:
            sec1 = key_material[len(_P256_SPKI_PREFIX) :]
            parse_p256_public_key(sec1)
            return sec1
        else:
            raise ValueError("Unsupported binary P-256 public key format")

    text = key_material.strip()
    if "-----BEGIN PUBLIC KEY-----" in text:
        der = _pem_unwrap(text)
        if not der.startswith(_P256_SPKI_PREFIX) or len(der) != len(_P256_SPKI_PREFIX) + 65:
            raise ValueError("Invalid NIST P-256 SPKI PEM structure")
        sec1 = der[len(_P256_SPKI_PREFIX) :]
        parse_p256_public_key(sec1)
        return sec1

    raw = b64url_decode(text)
    parse_p256_public_key(raw)
    return raw


def load_p256_private_key(key_material: str | bytes) -> int:
    """
    Parse a NIST P-256 private scalar from RFC 5915 SEC1 PEM (`EC PRIVATE KEY`),
    PKCS#8 PEM (`PRIVATE KEY`), 64-char hex, or 32-byte base64url scalar.
    """
    text = key_material.decode("utf-8").strip() if isinstance(key_material, bytes) else key_material.strip()

    if "-----BEGIN" in text:
        der = _pem_unwrap(text)
        # Both SEC1 ECPrivateKey and PKCS#8-wrapped P-256 private keys embed
        # `02 01 01 04 20 <32-byte private scalar>` paired with the prime256v1 OID.
        if _P256_OID_BYTES not in der:
            raise ValueError("Private key PEM is not a NIST P-256 (prime256v1) key")
        marker = b"\x02\x01\x01\x04\x20"
        idx = der.find(marker)
        if idx == -1 or idx + len(marker) + 32 > len(der):
            raise ValueError("Could not locate 32-byte P-256 scalar in PEM")
        scalar = int.from_bytes(der[idx + len(marker) : idx + len(marker) + 32], "big")
    elif len(text) == 64 and all(c in "0123456789abcdefABCDEF" for c in text):
        scalar = int(text, 16)
    else:
        raw = b64url_decode(text)
        if len(raw) != 32:
            raise ValueError("Expected 32-byte P-256 private scalar")
        scalar = int.from_bytes(raw, "big")

    if not (1 <= scalar < _P256_N):
        raise ValueError("P-256 private scalar out of curve order range")
    return scalar


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Compute DSSE v1 Pre-Authentication Encoding (`PAE(type, body)`)."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def sign_mcp_lock_attestation(
    lock_doc: MCPLockDocument,
    private_key: int | str | bytes,
    *,
    signer_id: str = "security-engineering@enterprise",
    repository: str | None = None,
    git_commit: str | None = None,
) -> MCPLockAttestationBundle:
    """
    Generate a signed DSSE v1 + in-toto / SLSA v1.0 provenance attestation binding
    `lock_doc.overall_sha256` and every individual server digest to a NIST P-256 key.
    """
    priv_int = private_key if isinstance(private_key, int) else load_p256_private_key(private_key)
    pub_sec1 = p256_public_key_from_private(priv_int)
    pub_fp = "sha256:" + hashlib.sha256(pub_sec1).hexdigest()[:32]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    resolved_deps: list[dict[str, Any]] = []
    for sid, entry in sorted(lock_doc.servers.items()):
        digests: dict[str, str] = {"sha256": entry.entry_sha256}
        if entry.tools_sha256:
            digests["tools_sha256"] = entry.tools_sha256
        resolved_deps.append(
            {
                "uri": f"mcp://{sid}",
                "digest": digests,
                "name": sid,
                "annotations": {
                    "transport": entry.transport,
                    "version_pinned": entry.version_pinned,
                },
            }
        )

    statement: dict[str, Any] = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [
            {
                "name": "mcp.lock",
                "digest": {"sha256": lock_doc.overall_sha256},
            }
        ],
        "predicateType": SLSA_PROVENANCE_PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": "https://jdishongh3.github.io/trajectory-gap/slsa/mcp-lock/v1",
                "externalParameters": {
                    "lockfile_version": lock_doc.lockfile_version,
                    "generator": lock_doc.generator,
                    "repository": repository,
                    "git_commit": git_commit,
                    "signer_id": signer_id,
                },
                "resolvedDependencies": resolved_deps,
            },
            "runDetails": {
                "builder": {
                    "id": "https://github.com/jdishongh3/trajectory-gap",
                    "version": {"trajectory-gap": __version__},
                },
                "metadata": {
                    "invocationId": f"tg-attest-{secrets.token_hex(8)}",
                    "startedOn": now,
                    "finishedOn": now,
                    "publicKeyFingerprint": pub_fp,
                    "publicKeySec1B64url": b64url_encode(pub_sec1),
                },
            },
        },
    }

    payload_bytes = json.dumps(
        statement, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    pae_bytes = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
    raw_rs = p256_sign_raw(priv_int, pae_bytes)
    der_sig = p256_encode_der_signature(raw_rs)

    return MCPLockAttestationBundle(
        payloadType=DSSE_PAYLOAD_TYPE,
        payload=base64.b64encode(payload_bytes).decode("ascii"),
        signatures=(
            DSSESignature(
                keyid=f"{signer_id}#{pub_fp}",
                alg="ES256",
                sig=base64.b64encode(der_sig).decode("ascii"),
            ),
        ),
    )


def verify_mcp_lock_attestation(
    lock_doc: MCPLockDocument,
    attestation: MCPLockAttestationBundle,
    *,
    trusted_public_key: str | bytes,
) -> AttestationVerificationResult:
    """
    Cryptographically verify a DSSE v1 / SLSA v1.0 attestation against `lock_doc` and a
    trusted NIST P-256 public key (SPKI PEM or SEC1 base64url).
    """
    issues: list[str] = []
    try:
        pub_sec1 = load_p256_public_key(trusted_public_key)
    except ValueError as exc:
        return AttestationVerificationResult(
            verified=False,
            lock_overall_sha256=lock_doc.overall_sha256,
            issues=(f"invalid_trusted_public_key:{exc}",),
        )

    # 1. Verify internal self-consistency of lock_doc
    for sid, entry in sorted(lock_doc.servers.items()):
        recomputed = _compute_entry_sha256(
            server_id=entry.server_id,
            transport=entry.transport,
            command=entry.command,
            args=entry.args,
            remote_url=entry.remote_url,
            cwd=entry.cwd,
            env_file=entry.env_file,
            auto_approve=entry.auto_approve,
            env_keys=entry.env_keys,
            env_sha256=entry.env_sha256,
            header_keys=entry.header_keys,
            headers_sha256=entry.headers_sha256,
            tools_sha256=entry.tools_sha256,
        )
        if entry.server_id != sid or not hmac.compare_digest(recomputed, entry.entry_sha256):
            issues.append(f"lockfile_entry_digest_mismatch:{sid}")

    expected_overall = hashlib.sha256(
        json.dumps(
            {sid: lock_doc.servers[sid].entry_sha256 for sid in sorted(lock_doc.servers.keys())},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    if not hmac.compare_digest(expected_overall, lock_doc.overall_sha256):
        issues.append("lockfile_overall_digest_mismatch")

    # 2. Decode DSSE payload and verify ECDSA P-256 signature over DSSE PAE
    if attestation.payloadType != DSSE_PAYLOAD_TYPE:
        issues.append(f"unexpected_dsse_payload_type:{attestation.payloadType}")

    try:
        payload_bytes = base64.b64decode(attestation.payload, validate=True)
        statement = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return AttestationVerificationResult(
            verified=False,
            lock_overall_sha256=lock_doc.overall_sha256,
            issues=(f"invalid_dsse_payload:{exc}",),
        )
    if not isinstance(statement, dict):
        return AttestationVerificationResult(
            verified=False,
            lock_overall_sha256=lock_doc.overall_sha256,
            issues=("invalid_dsse_payload:statement_must_be_json_object",),
        )

    pae_bytes = dsse_pae(attestation.payloadType, payload_bytes)
    matched_keyid: str | None = None
    for sig_entry in attestation.signatures:
        if sig_entry.alg != "ES256":
            continue
        try:
            sig_bytes = base64.b64decode(sig_entry.sig, validate=True)
        except Exception:  # noqa: BLE001
            continue
        if p256_verify(pub_sec1, pae_bytes, sig_bytes):
            matched_keyid = sig_entry.keyid
            break

    if matched_keyid is None:
        issues.append("dsse_p256_signature_verification_failed")

    # 3. Validate in-toto v1 + SLSA v1.0 statement bindings
    if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
        issues.append("invalid_in_toto_statement_type")
    pred_type = statement.get("predicateType")
    if pred_type != SLSA_PROVENANCE_PREDICATE_TYPE:
        issues.append(f"unexpected_predicate_type:{pred_type}")

    subjects = statement.get("subject")
    subject_sha: str | None = None
    if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], dict):
        issues.append("missing_in_toto_subject")
    else:
        subj_digest = subjects[0].get("digest")
        if not isinstance(subj_digest, dict):
            issues.append("attested_subject_sha256_mismatch")
        else:
            subject_sha = str(subj_digest.get("sha256") or "")
            if not hmac.compare_digest(subject_sha, lock_doc.overall_sha256):
                issues.append("attested_subject_sha256_mismatch")

    # 4. Cross-check every server digest in predicate.buildDefinition.resolvedDependencies
    predicate_obj = statement.get("predicate")
    build_def = predicate_obj.get("buildDefinition") if isinstance(predicate_obj, dict) else None
    deps = build_def.get("resolvedDependencies") if isinstance(build_def, dict) else None
    dep_map: dict[str, dict[str, Any]] = {}
    duplicate_dep = False
    if isinstance(deps, list):
        for item in deps:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                dep_name = item["name"]
                if dep_name in dep_map:
                    duplicate_dep = True
                dep_map[dep_name] = item
    if duplicate_dep:
        issues.append("duplicate_attested_server_dependency")
    if set(dep_map.keys()) != set(lock_doc.servers.keys()):
        issues.append("attested_server_set_mismatch")
    else:
        for sid, entry in sorted(lock_doc.servers.items()):
            dep_digest = dep_map[sid].get("digest")
            if not isinstance(dep_digest, dict):
                issues.append(f"attested_server_digest_mismatch:{sid}")
                continue
            att_sha = str(dep_digest.get("sha256") or "")
            if not hmac.compare_digest(att_sha, entry.entry_sha256):
                issues.append(f"attested_server_digest_mismatch:{sid}")
            if entry.tools_sha256 is not None:
                att_tools_sha = str(dep_digest.get("tools_sha256") or "")
                if att_tools_sha and not hmac.compare_digest(att_tools_sha, entry.tools_sha256):
                    issues.append(f"attested_server_tools_digest_mismatch:{sid}")

    return AttestationVerificationResult(
        verified=(len(issues) == 0),
        signer_keyid=matched_keyid,
        subject_sha256=subject_sha,
        lock_overall_sha256=lock_doc.overall_sha256,
        statement_predicate_type=str(pred_type) if pred_type is not None else None,
        issues=tuple(issues),
    )
