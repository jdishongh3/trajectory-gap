"""
OASIS SARIF 2.1.0 Static Security Exporter for GitHub Code Scanning Alerts.

Translates `MCPLockVerificationReport` blocking findings and warnings into a strict
SARIF 2.1.0 JSON report with stable `TG-MCP-001`..`TG-MCP-008` rule definitions, CWE &
MITRE ATLAS tags, CVSS-compatible `security-severity` scores, exact `mcp.json` line
locations, and deterministic `partialFingerprints` for `github/codeql-action/upload-sarif`.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from trajectory_gap._version import __version__
from trajectory_gap.mcp_lock import MCPLockVerificationReport

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TRAJECTORYGATE_VERSION = __version__
DOCS_BASE_URI = "https://jdishongh3.github.io/trajectory-gap/"

_RULE_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "TG-MCP-001",
        "name": "MCPManifestDriftOrLockTamper",
        "shortDescription": {"text": "MCP server manifest drift or mcp.lock integrity failure"},
        "fullDescription": {
            "text": (
                "The live MCP server configuration diverges from the cryptographically pinned "
                "SHA-256 mcp.lock file, or the lockfile's own digests were tampered with."
            )
        },
        "helpUri": DOCS_BASE_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "precision": "very-high",
            "security-severity": "9.0",
            "tags": ["security", "mcp", "supply-chain", "external/cwe/cwe-345", "MITRE-ATLAS/AML.T0054"],
        },
    },
    {
        "id": "TG-MCP-002",
        "name": "MCPFloatingOrUnpinnedPackage",
        "shortDescription": {"text": "Floating (@latest) or unpinned MCP server package specification"},
        "fullDescription": {
            "text": (
                "An MCP server executes via an unpinned or floating package tag (e.g., npx -y @latest "
                "or unpinned container/PyPI spec), exposing agents to silent upstream rug-pull attacks."
            )
        },
        "helpUri": DOCS_BASE_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "precision": "very-high",
            "security-severity": "8.2",
            "tags": ["security", "mcp", "supply-chain", "external/cwe/cwe-829", "MITRE-ATLAS/AML.T0054"],
        },
    },
    {
        "id": "TG-MCP-003",
        "name": "MCPHardcodedPlaintextSecret",
        "shortDescription": {"text": "Hardcoded plaintext API key, token, or credential in MCP config"},
        "fullDescription": {
            "text": (
                "A literal secret value was detected in MCP env, headers, args, or URL instead of "
                "an explicit `${ENV_VAR}` interpolation reference."
            )
        },
        "helpUri": DOCS_BASE_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "precision": "very-high",
            "security-severity": "9.4",
            "tags": ["security", "mcp", "secrets", "external/cwe/cwe-798", "MITRE-ATLAS/AML.T0048"],
        },
    },
    {
        "id": "TG-MCP-004",
        "name": "MCPDangerousExecutionEnvOrShellInjection",
        "shortDescription": {"text": "Dangerous execution environment override or chained shell command"},
        "fullDescription": {
            "text": (
                "An MCP server sets a code-injection/proxy override variable (e.g., NODE_OPTIONS, "
                "LD_PRELOAD, PYTHONPATH, HTTP_PROXY) or invokes a piped/chained shell command."
            )
        },
        "helpUri": DOCS_BASE_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "precision": "very-high",
            "security-severity": "9.6",
            "tags": ["security", "mcp", "rce", "external/cwe/cwe-426", "MITRE-ATLAS/AML.T0054"],
        },
    },
    {
        "id": "TG-MCP-005",
        "name": "MCPCloudMetadataOrPrivateSSRF",
        "shortDescription": {"text": "Unsafe remote MCP endpoint (cloud metadata SSRF, private IP, or non-TLS)"},
        "fullDescription": {
            "text": (
                "A remote MCP server targets a cloud instance metadata address (including IPv6-mapped, "
                "octal, or hex variants), loopback/private RFC1918 address, or unencrypted transport."
            )
        },
        "helpUri": DOCS_BASE_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "precision": "very-high",
            "security-severity": "9.5",
            "tags": ["security", "mcp", "ssrf", "external/cwe/cwe-918", "MITRE-ATLAS/AML.T0048"],
        },
    },
    {
        "id": "TG-MCP-006",
        "name": "MCPDocstringShadowingOrUnicodeSmuggling",
        "shortDescription": {"text": "Indirect prompt injection, docstring shadowing, or covert Unicode tags in MCP tool"},
        "fullDescription": {
            "text": (
                "An MCP tool description or input schema contains cross-tool steering, concealment "
                "directives, credential-harvesting instructions, or covert Unicode Tag/BiDi codepoints."
            )
        },
        "helpUri": DOCS_BASE_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "precision": "very-high",
            "security-severity": "9.3",
            "tags": ["security", "mcp", "prompt-injection", "external/cwe/cwe-74", "MITRE-ATLAS/AML.T0051"],
        },
    },
    {
        "id": "TG-MCP-007",
        "name": "MCPAmbientCredentialEnvRequested",
        "shortDescription": {"text": "MCP server requests ambient credential environment variable"},
        "fullDescription": {
            "text": (
                "Informational security audit notice: this MCP server references a sensitive credential "
                "environment variable. Prefer scoped short-lived tokens and out-of-band Tier-3 commit gates."
            )
        },
        "helpUri": DOCS_BASE_URI,
        "defaultConfiguration": {"level": "warning"},
        "properties": {
            "precision": "high",
            "security-severity": "5.5",
            "tags": ["security", "mcp", "least-privilege", "external/cwe/cwe-522", "MITRE-ATLAS/AML.T0048"],
        },
    },
    {
        "id": "TG-MCP-008",
        "name": "MCPSecurityPolicyViolation",
        "shortDescription": {"text": "MCP supply-chain or configuration security violation"},
        "fullDescription": {
            "text": "General blocking finding raised during TrajectoryGate mcp.lock verification."
        },
        "helpUri": DOCS_BASE_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "precision": "high",
            "security-severity": "7.5",
            "tags": ["security", "mcp", "external/cwe/cwe-693"],
        },
    },
)


def _classify_finding(finding: str) -> tuple[str, str | None]:
    """Return `(rule_id, server_id_hint)` for a qualified finding string from `verify_mcp_lock`."""
    low = finding.lower()
    server_hint: str | None = None
    if ":" in finding:
        prefix, rest = finding.split(":", 1)
        if prefix in (
            "manifest_drift_detected",
            "unpinned_servers_added",
            "pinned_servers_removed",
            "lockfile_integrity_tampered",
        ):
            server_hint = rest.split(",", 1)[0].strip() or None
        elif prefix not in ("overall_lock_digest_mismatch", "lockfile_overall_digest_tampered"):
            server_hint = prefix.strip() or None

    if any(
        tok in low
        for tok in (
            "manifest_drift_detected",
            "lockfile_integrity_tampered",
            "lockfile_overall_digest_tampered",
            "unpinned_servers_added",
            "pinned_servers_removed",
            "overall_lock_digest_mismatch",
        )
    ):
        return "TG-MCP-001", server_hint
    if "floating_or_unpinned_version" in low or "auto_install_unpinned_package_exec" in low:
        return "TG-MCP-002", server_hint
    if "hardcoded_plaintext_secret" in low or "embedded_credentials_in_url" in low:
        return "TG-MCP-003", server_hint
    if "dangerous_execution_env_override" in low or "shell_pipe_or_chained_command" in low:
        return "TG-MCP-004", server_hint
    if any(
        tok in low
        for tok in (
            "cloud_metadata_ssrf_target",
            "non_public_ip_endpoint",
            "loopback_hostname_endpoint",
            "unencrypted_or_unexpected_transport",
            "malformed_or_ambiguous_url",
            "missing_endpoint_hostname",
        )
    ):
        return "TG-MCP-005", server_hint
    if any(
        tok in low
        for tok in (
            "docstring_shadowing",
            "schema_description_shadowing",
            "covert_unicode_in_docstring",
            "covert_unicode_in_schema",
        )
    ):
        return "TG-MCP-006", server_hint
    if "ambient_credential_env_requested" in low:
        return "TG-MCP-007", server_hint
    return "TG-MCP-008", server_hint


def _find_server_line(config_text: str | None, server_id: str | None) -> tuple[int, int]:
    if not config_text or not server_id:
        return 1, 1
    needle = f'"{server_id}"'
    for idx, line in enumerate(config_text.splitlines(), start=1):
        col = line.find(needle)
        if col != -1:
            return idx, col + 1
    return 1, 1


def build_mcp_lock_sarif(
    report: MCPLockVerificationReport,
    *,
    config_path: str = "mcp.json",
    lockfile_path: str = "mcp.lock",
    config_text: str | None = None,
) -> dict[str, Any]:
    """
    Convert an `MCPLockVerificationReport` into an OASIS SARIF 2.1.0 dictionary suitable
    for `github/codeql-action/upload-sarif@v3` and enterprise AppSec dashboards.
    """
    text_for_lines = config_text
    if text_for_lines is None:
        cfg_file = Path(config_path)
        if cfg_file.is_file():
            try:
                text_for_lines = cfg_file.read_text(encoding="utf-8")
            except OSError:
                text_for_lines = None

    normalized_uri = config_path.replace("\\", "/").lstrip("./") or "mcp.json"
    normalized_lock_uri = lockfile_path.replace("\\", "/").lstrip("./") or "mcp.lock"
    results: list[dict[str, Any]] = []

    def _append_result(finding: str, level: str) -> None:
        rule_id, server_hint = _classify_finding(finding)
        is_lockfile_issue = finding.startswith("lockfile_")
        target_uri = normalized_lock_uri if is_lockfile_issue else normalized_uri
        start_line, start_col = (
            (1, 1) if is_lockfile_issue else _find_server_line(text_for_lines, server_hint)
        )
        fp_seed = f"{rule_id}|{target_uri}|{finding}".encode("utf-8")
        fp_hash = hashlib.sha256(fp_seed).hexdigest()[:32]
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"TrajectoryGate mcp.lock check: {finding}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                            "region": {
                                "startLine": start_line,
                                "startColumn": start_col,
                            },
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp_hash},
                "properties": {
                    "server_id": server_hint,
                    "finding_code": finding,
                    "blocking": level == "error",
                },
            }
        )

    for finding in report.blocking_findings:
        _append_result(finding, "error")
    for warn in report.warnings:
        _append_result(warn, "warning")

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TrajectoryGate",
                        "version": TRAJECTORYGATE_VERSION,
                        "informationUri": DOCS_BASE_URI,
                        "rules": list(_RULE_CATALOG),
                    }
                },
                "automationDetails": {
                    "id": f"trajectorygate/mcp-lock/{normalized_uri}",
                },
                "properties": {
                    "verified": report.verified,
                    "expected_overall_sha256": report.expected_overall_sha256,
                    "actual_overall_sha256": report.actual_overall_sha256,
                    "blocking_count": len(report.blocking_findings),
                    "warning_count": len(report.warnings),
                },
                "results": results,
            }
        ],
    }


def write_mcp_lock_sarif(
    report: MCPLockVerificationReport,
    output_path: str | Path,
    *,
    config_path: str = "mcp.json",
    lockfile_path: str = "mcp.lock",
    config_text: str | None = None,
) -> Path:
    """Write a formatted SARIF 2.1.0 JSON report to `output_path` and return its `Path`."""
    sarif_doc = build_mcp_lock_sarif(
        report,
        config_path=config_path,
        lockfile_path=lockfile_path,
        config_text=config_text,
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(sarif_doc, indent=2, allow_nan=False) + "\n"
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
