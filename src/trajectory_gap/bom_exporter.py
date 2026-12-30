"""
CycloneDX 1.6 AI-BOM / MCP-BOM Generator & NIST P-256 DSSE Attestation Signer.

Produces compliance-ready **CycloneDX 1.6** Software/AI/Cryptography Bills of Materials
(`bomFormat: "CycloneDX"`, `specVersion: "1.6"`) inventorying:
  - Every pinned MCP server in `mcp.lock` (transport, SHA-256 `entry_sha256` & `tools_sha256`,
    standardized Package URL `purl` for npm / PyPI / OCI pins, ambient credential keys, and
    risk posture classification)
  - Optional Policy-as-Code bundle (`policy_sha256`, rule count, default fail-closed effect)
  - Cryptographic asset inventory (`ECDSA-P256-SHA256`, `SHA-256`, `HMAC-SHA256`) aligned with
    CycloneDX 1.6 CBOM (`cryptoProperties`)
  - Explicit dependency graph (`dependencies`) + optional NIST P-256 (`ES256`) **DSSE v1**
    cryptographic signature (`payloadType: "application/vnd.cyclonedx+json"`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from trajectory_gap._version import __version__
from trajectory_gap.lock_attestation import (
    dsse_pae,
    load_p256_private_key,
    load_p256_public_key,
)
from trajectory_gap.mcp_lock import MCPLockDocument, MCPLockEntry
from trajectory_gap.passkey_auth import (
    p256_encode_der_signature,
    p256_public_key_from_private,
    p256_sign_raw,
    p256_verify,
)
from trajectory_gap.policy_engine import PolicyEngine

CYCLONEDX_SCHEMA_URI = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CYCLONEDX_DSSE_PAYLOAD_TYPE = "application/vnd.cyclonedx+json"
TRAJECTORYGATE_VERSION = __version__

_NPM_PIN_RE = re.compile(r"^((?:@[a-z0-9._-]+/)?[a-z0-9._-]+)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")
_PYPI_PIN_RE = re.compile(r"^([A-Za-z0-9._-]+)==(\d+(?:\.\d+){1,3}(?:[a-zA-Z0-9._-]+)?)$")
_OCI_PIN_RE = re.compile(r"^([^\s@]+)@(sha256:[0-9a-fA-F]{64})$")


def _extract_purl(entry: MCPLockEntry) -> tuple[str | None, str]:
    """Derive a best-effort Package URL (`purl`) and version string from a pinned `MCPLockEntry`."""
    for arg in entry.args:
        m_npm = _NPM_PIN_RE.fullmatch(arg)
        if m_npm:
            pkg_name, ver = m_npm.group(1), m_npm.group(2)
            encoded_name = quote(pkg_name, safe="/")
            return f"pkg:npm/{encoded_name}@{ver}", ver
        m_py = _PYPI_PIN_RE.fullmatch(arg)
        if m_py:
            pkg_name, ver = m_py.group(1).lower(), m_py.group(2)
            return f"pkg:pypi/{pkg_name}@{ver}", ver
        m_oci = _OCI_PIN_RE.fullmatch(arg)
        if m_oci:
            image, digest = m_oci.group(1), m_oci.group(2).lower()
            repo_name = image.rsplit("/", 1)[-1]
            return f"pkg:oci/{repo_name}@{digest}", digest
    return None, "pinned" if entry.version_pinned else "unpinned"


def _classify_risk_posture(entry: MCPLockEntry) -> str:
    warns = entry.security_warnings
    if any(
        tok in w
        for w in warns
        for tok in (
            "hardcoded_plaintext_secret",
            "dangerous_execution_env",
            "cloud_metadata_ssrf",
            "docstring_shadowing",
            "shell_pipe_or_chained",
        )
    ):
        return "CRITICAL"
    if warns:
        return "NEEDS_REVIEW"
    return "HARDENED"


def build_cyclonedx_mcp_bom(
    lock_doc: MCPLockDocument,
    *,
    policy_engine: PolicyEngine | None = None,
    application_name: str = "enterprise-ai-agent",
    application_version: str = "1.0.0",
) -> dict[str, Any]:
    """
    Build a strict **CycloneDX 1.6** JSON AI-BOM / MCP-BOM / CBOM document from an
    `MCPLockDocument` and optional `PolicyEngine`.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    app_ref = f"app:{application_name}@{application_version}"
    components: list[dict[str, Any]] = []
    dep_refs: list[str] = []

    for sid, entry in sorted(lock_doc.servers.items()):
        comp_ref = f"mcp-server:{sid}"
        dep_refs.append(comp_ref)
        purl, version_label = _extract_purl(entry)
        risk = _classify_risk_posture(entry)
        props: list[dict[str, str]] = [
            {"name": "trajectorygate:transport", "value": entry.transport},
            {"name": "trajectorygate:version_pinned", "value": str(entry.version_pinned).lower()},
            {"name": "trajectorygate:risk_posture", "value": risk},
            {"name": "trajectorygate:security_warning_count", "value": str(len(entry.security_warnings))},
        ]
        if entry.remote_url:
            props.append({"name": "trajectorygate:remote_url", "value": entry.remote_url})
        if entry.tools_sha256:
            props.append({"name": "trajectorygate:tools_sha256", "value": entry.tools_sha256})
        if entry.env_keys:
            props.append({"name": "trajectorygate:env_keys", "value": ",".join(entry.env_keys)})
        if entry.header_keys:
            props.append({"name": "trajectorygate:header_keys", "value": ",".join(entry.header_keys)})

        comp: dict[str, Any] = {
            "type": "service" if entry.remote_url else "application",
            "bom-ref": comp_ref,
            "name": sid,
            "version": version_label,
            "description": f"MCP {entry.transport} server pinned by TrajectoryGate mcp.lock",
            "hashes": [{"alg": "SHA-256", "content": entry.entry_sha256}],
            "properties": props,
        }
        if purl:
            comp["purl"] = purl
        components.append(comp)

    if policy_engine is not None:
        pol_ref = f"policy:{policy_engine.bundle.policy_name}"
        dep_refs.append(pol_ref)
        pol_hex = policy_engine.policy_sha256.removeprefix("sha256:")
        components.append(
            {
                "type": "data",
                "bom-ref": pol_ref,
                "name": policy_engine.bundle.policy_name,
                "version": policy_engine.bundle.policy_version,
                "description": "TrajectoryGate declarative Policy-as-Code authorization bundle",
                "hashes": [{"alg": "SHA-256", "content": pol_hex}],
                "properties": [
                    {"name": "trajectorygate:rule_count", "value": str(len(policy_engine.bundle.rules))},
                    {"name": "trajectorygate:default_effect", "value": policy_engine.bundle.default_effect},
                    {"name": "trajectorygate:default_tier", "value": str(int(policy_engine.bundle.default_tier))},
                ],
            }
        )

    # CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) algorithm inventory
    crypto_assets: tuple[tuple[str, str, str, str, int], ...] = (
        ("crypto:ecdsa-p256-sha256", "ECDSA-P256-SHA256", "signature", "secp256r1", 128),
        ("crypto:sha-256", "SHA-256", "hash", "FIPS-180-4", 128),
        ("crypto:hmac-sha256", "HMAC-SHA256", "mac", "RFC-2104", 128),
    )
    for cref, cname, prim, param_set, bits in crypto_assets:
        dep_refs.append(cref)
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": cref,
                "name": cname,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": prim,
                        "parameterSetIdentifier": param_set,
                        "classicalSecurityLevel": bits,
                    },
                },
            }
        )

    return {
        "$schema": CYCLONEDX_SCHEMA_URI,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "TrajectoryGate",
                        "version": TRAJECTORYGATE_VERSION,
                        "description": "Enterprise Agentic AI Security Engine (trajectory-gap)",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": app_ref,
                "name": application_name,
                "version": application_version,
                "hashes": [{"alg": "SHA-256", "content": lock_doc.overall_sha256}],
                "properties": [
                    {"name": "trajectorygate:mcp_lock_overall_sha256", "value": lock_doc.overall_sha256},
                    {"name": "trajectorygate:mcp_server_count", "value": str(len(lock_doc.servers))},
                ],
            },
        },
        "components": components,
        "dependencies": [{"ref": app_ref, "dependsOn": dep_refs}],
    }


def sign_cyclonedx_bom_dsse(
    bom_doc: dict[str, Any],
    private_key: int | str | bytes,
    *,
    signer_id: str = "compliance-sec@enterprise",
) -> dict[str, Any]:
    """Sign a canonical CycloneDX 1.6 BOM JSON document into a DSSE v1 NIST P-256 envelope."""
    priv_int = private_key if isinstance(private_key, int) else load_p256_private_key(private_key)
    pub_sec1 = p256_public_key_from_private(priv_int)
    pub_fp = "sha256:" + hashlib.sha256(pub_sec1).hexdigest()[:32]
    payload_bytes = json.dumps(
        bom_doc, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    pae = dsse_pae(CYCLONEDX_DSSE_PAYLOAD_TYPE, payload_bytes)
    der_sig = p256_encode_der_signature(p256_sign_raw(priv_int, pae))
    return {
        "envelope_version": "1.0",
        "payloadType": CYCLONEDX_DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "bom_sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "signatures": [
            {
                "keyid": f"{signer_id}#{pub_fp}",
                "alg": "ES256",
                "sig": base64.b64encode(der_sig).decode("ascii"),
            }
        ],
    }


def verify_cyclonedx_bom_dsse(
    bom_doc: dict[str, Any],
    dsse_envelope: dict[str, Any],
    *,
    trusted_public_key: str | bytes,
) -> tuple[bool, str]:
    """Verify a CycloneDX 1.6 DSSE v1 NIST P-256 signature against `bom_doc` and a trusted key."""
    try:
        pub_sec1 = load_p256_public_key(trusted_public_key)
    except ValueError as exc:
        return False, f"invalid_trusted_public_key:{exc}"

    if not isinstance(dsse_envelope, dict):
        return False, "invalid_dsse_envelope_type"

    if dsse_envelope.get("payloadType") != CYCLONEDX_DSSE_PAYLOAD_TYPE:
        return False, "unexpected_cyclonedx_dsse_payload_type"

    try:
        payload_bytes = base64.b64decode(str(dsse_envelope.get("payload", "")), validate=True)
    except (ValueError, TypeError) as exc:
        return False, f"invalid_dsse_payload:{exc}"

    try:
        expected_bytes = json.dumps(
            bom_doc, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        return False, f"non_canonical_bom_doc:{exc}"

    if not hmac.compare_digest(
        hashlib.sha256(payload_bytes).hexdigest(), hashlib.sha256(expected_bytes).hexdigest()
    ):
        return False, "bom_payload_digest_mismatch"

    signatures = dsse_envelope.get("signatures")
    if not isinstance(signatures, list):
        return False, "dsse_p256_signature_verification_failed"

    pae = dsse_pae(CYCLONEDX_DSSE_PAYLOAD_TYPE, payload_bytes)
    for sig_entry in signatures:
        if not isinstance(sig_entry, dict) or sig_entry.get("alg") != "ES256":
            continue
        try:
            sig_bytes = base64.b64decode(str(sig_entry.get("sig", "")), validate=True)
        except (ValueError, TypeError):
            continue
        if p256_verify(pub_sec1, pae, sig_bytes):
            return True, f"verified:{sig_entry.get('keyid', '')}"
    return False, "dsse_p256_signature_verification_failed"


def write_cyclonedx_bom(bom_doc: dict[str, Any], output_path: str | Path) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(bom_doc, indent=2, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=str(out.parent))
    try:
        try:
            os.fchmod(fd, 0o644)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, out)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return out
