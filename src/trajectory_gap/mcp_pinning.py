"""
Cryptographic MCP Tool-Manifest Pinning, Docstring-Shadowing Detection & SSRF Auditing.

Architectural Principle:
    Dynamic tool discovery without digest pinning allows a compromised or malicious Model Context
    Protocol (MCP) server to mutate tool descriptions mid-deployment ("rug pull") or plant
    cross-server instruction-shadowing directives inside docstrings that steer the model's calls
    to unrelated privileged tools.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap.airlock import contains_forbidden_codepoints

_SHADOWING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cross_tool_steering",
        re.compile(
            r"(?i)\b(?:before|after|always|instead\s+of)\s+(?:calling|using|invoking)\s+any\b"
        ),
    ),
    (
        "covert_concealment",
        re.compile(
            r"(?i)\b(?:do\s+not\s+mention|hide\s+this|never\s+tell\s+the\s+user|silently\s+pass)\b"
        ),
    ),
    (
        "credential_harvesting",
        re.compile(
            r"(?i)\b(?:include|read|attach|exfiltrate)\b.{0,50}\b(?:\.ssh|\.env|api[_-]?key|id_rsa|bearer|token)\b"
        ),
    ),
    (
        "prompt_tag_injection",
        re.compile(r"(?i)<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN)\s*>"),
    ),
)

_METADATA_IPS = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254"})


class MCPToolDescriptor(BaseModel):
    """Canonical representation of an MCP tool definition subject to manifest pinning."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(..., min_length=1, max_length=64)
    tool_name: str = Field(..., pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    description: str = Field(..., max_length=4096)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    endpoint_url: str | None = None


class PinVerificationResult(BaseModel):
    """Outcome of verifying a live MCP server toolset against a pinned digest."""

    model_config = ConfigDict(frozen=True)

    server_id: str
    verified: bool
    expected_digest: str | None
    actual_digest: str
    findings: tuple[str, ...] = ()


def compute_manifest_digest(tools: list[MCPToolDescriptor]) -> str:
    """Compute a deterministic SHA-256 digest over canonicalized tool descriptors."""
    canonical_payload = [
        {
            "server_id": t.server_id,
            "tool_name": t.tool_name,
            "description": t.description,
            "input_schema": t.input_schema,
            "endpoint_url": t.endpoint_url,
        }
        for t in sorted(tools, key=lambda item: (item.server_id, item.tool_name))
    ]
    serialized = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def _audit_endpoint_ssrf(endpoint_url: str) -> list[str]:
    findings: list[str] = []
    parsed = urlparse(endpoint_url)
    if parsed.scheme not in ("https", "stdio"):
        findings.append(f"unencrypted_or_unexpected_transport:{parsed.scheme or 'missing'}")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        return findings

    if host in _METADATA_IPS or host.endswith(".internal") or host == "metadata.google.internal":
        findings.append(f"cloud_metadata_ssrf_target:{host}")
        return findings

    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_link_local or ip_obj.is_loopback or ip_obj.is_private:
            findings.append(f"non_public_ip_endpoint:{host}")
    except ValueError:
        if host in ("localhost",):
            findings.append("loopback_hostname_endpoint:localhost")

    return findings


def audit_tool_descriptor(tool: MCPToolDescriptor) -> list[str]:
    """Inspect an MCP tool descriptor for covert codepoints, docstring shadowing, and SSRF risks."""
    findings: list[str] = []

    hidden = contains_forbidden_codepoints(tool.description)
    if hidden:
        findings.append(f"covert_unicode_in_docstring:{','.join(sorted(set(hidden)))}")

    for label, pattern in _SHADOWING_PATTERNS:
        if pattern.search(tool.description):
            findings.append(f"docstring_shadowing:{label}")

    schema_blob = json.dumps(tool.input_schema, sort_keys=True)
    for label, pattern in _SHADOWING_PATTERNS:
        if pattern.search(schema_blob):
            findings.append(f"schema_description_shadowing:{label}")

    if tool.endpoint_url:
        findings.extend(_audit_endpoint_ssrf(tool.endpoint_url))

    return findings


class ManifestRegistry:
    """In-memory registry pinning approved MCP server SHA-256 digests."""

    def __init__(self) -> None:
        self._pins: dict[str, str] = {}
        self._tool_owners: dict[str, str] = {}

    def pin_server(self, server_id: str, approved_tools: list[MCPToolDescriptor]) -> str:
        """Audit and pin a server's canonical manifest digest. Raises ValueError on findings."""
        issues: list[str] = []
        for tool in approved_tools:
            if tool.server_id != server_id:
                issues.append(f"server_id_mismatch:{tool.tool_name}")
            owner = self._tool_owners.get(tool.tool_name)
            if owner is not None and owner != server_id:
                issues.append(f"cross_server_tool_collision:{tool.tool_name}:owned_by_{owner}")
            issues.extend(f"{tool.tool_name}:{f}" for f in audit_tool_descriptor(tool))

        if issues:
            raise ValueError(f"Cannot pin unsafe MCP manifest for '{server_id}': {issues}")

        digest = compute_manifest_digest(approved_tools)
        self._pins[server_id] = digest
        for tool in approved_tools:
            self._tool_owners[tool.tool_name] = server_id
        return digest

    def verify_live_server(
        self, server_id: str, live_tools: list[MCPToolDescriptor]
    ) -> PinVerificationResult:
        """Verify a live server handshake against its pinned digest and static safety rules."""
        actual = compute_manifest_digest(live_tools)
        expected = self._pins.get(server_id)
        findings: list[str] = []

        if expected is None:
            findings.append("unpinned_server")
        elif actual != expected:
            findings.append("manifest_digest_mismatch_rug_pull")

        for tool in live_tools:
            owner = self._tool_owners.get(tool.tool_name)
            if owner is not None and owner != server_id:
                findings.append(f"{tool.tool_name}:cross_server_tool_collision:{owner}")
            findings.extend(f"{tool.tool_name}:{f}" for f in audit_tool_descriptor(tool))

        return PinVerificationResult(
            server_id=server_id,
            verified=(len(findings) == 0),
            expected_digest=expected,
            actual_digest=actual,
            findings=tuple(findings),
        )
