"""
Cryptographic MCP Tool-Manifest Pinning, Docstring-Shadowing Detection & SSRF Auditing.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import socket
import unicodedata
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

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
            r"(?is)\b(?:include|read|attach|exfiltrate)\b.{0,50}\b(?:\.ssh|\.env|api[_-]?key|id_rsa|bearer|token)\b"
        ),
    ),
    (
        "prompt_tag_injection",
        re.compile(r"(?i)<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN)\s*>"),
    ),
)

_METADATA_IP_OBJS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_SIIT_NET = ipaddress.ip_network("::ffff:0:0:0/96")
_IPV4_COMPAT_NET = ipaddress.ip_network("::/96")
_IDNA_DOT_TRANSLATION = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_LOOPBACK_HOSTS = frozenset(
    {"localhost", "ip6-localhost", "ip6-loopback", "localhost.localdomain"}
)
_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata", "instance-data"})


def _clone_json_dict(value: dict[str, Any]) -> dict[str, Any]:
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    cloned = json.loads(blob)
    if not isinstance(cloned, dict):
        raise ValueError("input_schema must be a JSON object")
    return cloned


def _iter_strings(obj: Any) -> Iterator[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield k
            yield from _iter_strings(v)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            yield from _iter_strings(item)


class MCPToolDescriptor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(..., min_length=1, max_length=64)
    tool_name: str = Field(..., pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    description: str = Field(..., max_length=4096)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    endpoint_url: str | None = None

    @field_validator("input_schema")
    @classmethod
    def _snapshot_input_schema(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _clone_json_dict(value)


class PinVerificationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    server_id: str
    verified: bool
    expected_digest: str | None
    actual_digest: str
    findings: tuple[str, ...] = ()


def compute_manifest_digest(tools: list[MCPToolDescriptor]) -> str:
    canonical_items = [
        {
            "server_id": t.server_id,
            "tool_name": t.tool_name,
            "description": t.description,
            "input_schema": t.input_schema,
            "endpoint_url": t.endpoint_url,
        }
        for t in tools
    ]
    canonical_items.sort(
        key=lambda item: (
            item["server_id"],
            item["tool_name"],
            json.dumps(item, sort_keys=True, separators=(",", ":"), allow_nan=False),
        )
    )
    serialized = json.dumps(
        canonical_items, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def _parse_ip_any(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    zone_stripped = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(zone_stripped)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(zone_stripped))
    except OSError:
        return None


def _unwrap_embedded_v4(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address]:
    embedded: list[ipaddress.IPv4Address] = []
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            embedded.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            embedded.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            embedded.extend(ip_obj.teredo)
        if ip_obj in _NAT64_WELL_KNOWN_NET or ip_obj in _NAT64_LOCAL_NET or ip_obj in _SIIT_NET:
            embedded.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
        elif ip_obj in _IPV4_COMPAT_NET and int(ip_obj) > 1:
            embedded.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
    return embedded


def audit_endpoint_ssrf(endpoint_url: str) -> list[str]:
    findings: list[str] = []
    if (
        not endpoint_url
        or any(c in endpoint_url for c in ("\\", "\r", "\n", "\t", " "))
        or contains_forbidden_codepoints(endpoint_url)
    ):
        findings.append("malformed_or_ambiguous_url")

    try:
        parsed = urlparse(endpoint_url)
        _ = parsed.port
    except ValueError:
        findings.append("malformed_or_ambiguous_url")
        return list(dict.fromkeys(findings))

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "stdio"):
        findings.append(f"unencrypted_or_unexpected_transport:{scheme or 'missing'}")

    if parsed.username is not None or parsed.password is not None:
        findings.append("embedded_credentials_in_url")

    raw_host = (parsed.hostname or "").strip().lower()
    host = raw_host.rstrip(".")
    norm_host = (
        unicodedata.normalize("NFKC", raw_host.translate(_IDNA_DOT_TRANSLATION))
        .strip()
        .lower()
        .rstrip(".")
    )
    if not host and not norm_host:
        if scheme != "stdio":
            findings.append("missing_endpoint_hostname")
        elif parsed.path:
            findings.append("unexpected_stdio_url_path")
        return list(dict.fromkeys(findings))

    if norm_host != host:
        findings.append("malformed_or_ambiguous_url")

    host_variants = tuple(dict.fromkeys(h for h in (host, norm_host) if h))
    for candidate_host in host_variants:
        if (
            candidate_host in _METADATA_HOSTS
            or candidate_host.endswith(".internal")
            or candidate_host.endswith(".local")
        ):
            findings.append(f"cloud_metadata_ssrf_target:{candidate_host}")
            return list(dict.fromkeys(findings))

        ip_obj = _parse_ip_any(candidate_host)
        if ip_obj is not None:
            candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [
                ip_obj,
                *_unwrap_embedded_v4(ip_obj),
            ]
            if any(c in _METADATA_IP_OBJS for c in candidates):
                findings.append(f"cloud_metadata_ssrf_target:{candidate_host}")
                return list(dict.fromkeys(findings))
            if any(
                (not c.is_global)
                or c.is_private
                or c.is_loopback
                or c.is_link_local
                or c.is_unspecified
                or c.is_multicast
                or c.is_reserved
                for c in candidates
            ):
                findings.append(f"non_public_ip_endpoint:{candidate_host}")
            return list(dict.fromkeys(findings))

        if candidate_host in _LOOPBACK_HOSTS or candidate_host.endswith(".localhost"):
            findings.append(f"loopback_hostname_endpoint:{candidate_host}")

    return list(dict.fromkeys(findings))


def audit_tool_descriptor(tool: MCPToolDescriptor) -> list[str]:
    findings: list[str] = []

    hidden = contains_forbidden_codepoints(tool.description)
    if hidden:
        findings.append(f"covert_unicode_in_docstring:{','.join(sorted(set(hidden)))}")

    normalized_desc = unicodedata.normalize("NFKC", tool.description)
    for label, pattern in _SHADOWING_PATTERNS:
        if pattern.search(normalized_desc):
            findings.append(f"docstring_shadowing:{label}")

    schema_hidden: list[str] = []
    for raw_str in _iter_strings(tool.input_schema):
        schema_hidden.extend(contains_forbidden_codepoints(raw_str))
        norm_str = unicodedata.normalize("NFKC", raw_str)
        for label, pattern in _SHADOWING_PATTERNS:
            if pattern.search(norm_str):
                findings.append(f"schema_description_shadowing:{label}")
    if schema_hidden:
        findings.append(f"covert_unicode_in_schema:{','.join(sorted(set(schema_hidden)))}")

    if tool.endpoint_url:
        findings.extend(audit_endpoint_ssrf(tool.endpoint_url))

    return list(dict.fromkeys(findings))


class ManifestRegistry:
    def __init__(self) -> None:
        self._pins: dict[str, str] = {}
        self._tool_owners: dict[str, str] = {}

    def pin_server(self, server_id: str, approved_tools: list[MCPToolDescriptor]) -> str:
        issues: list[str] = []
        seen_names: set[str] = set()
        for tool in approved_tools:
            if tool.server_id != server_id:
                issues.append(f"server_id_mismatch:{tool.tool_name}")
            if tool.tool_name in seen_names:
                issues.append(f"duplicate_tool_name:{tool.tool_name}")
            seen_names.add(tool.tool_name)
            owner = self._tool_owners.get(tool.tool_name)
            if owner is not None and owner != server_id:
                issues.append(f"cross_server_tool_collision:{tool.tool_name}:owned_by_{owner}")
            issues.extend(f"{tool.tool_name}:{f}" for f in audit_tool_descriptor(tool))

        if issues:
            raise ValueError(f"Cannot pin unsafe MCP manifest for '{server_id}': {issues}")

        digest = compute_manifest_digest(approved_tools)
        self._pins[server_id] = digest
        stale_names = [t_name for t_name, owner in self._tool_owners.items() if owner == server_id]
        for stale in stale_names:
            del self._tool_owners[stale]
        for tool in approved_tools:
            self._tool_owners[tool.tool_name] = server_id
        return digest

    def verify_live_server(
        self, server_id: str, live_tools: list[MCPToolDescriptor]
    ) -> PinVerificationResult:
        actual = compute_manifest_digest(live_tools)
        expected = self._pins.get(server_id)
        findings: list[str] = []

        if expected is None:
            findings.append("unpinned_server")
        elif not hmac.compare_digest(actual, expected):
            findings.append("manifest_digest_mismatch_rug_pull")

        seen_names: set[str] = set()
        for tool in live_tools:
            if tool.server_id != server_id:
                findings.append(f"server_id_mismatch:{tool.tool_name}")
            if tool.tool_name in seen_names:
                findings.append(f"duplicate_tool_name:{tool.tool_name}")
            seen_names.add(tool.tool_name)
            owner = self._tool_owners.get(tool.tool_name)
            if owner is not None and owner != server_id:
                findings.append(f"{tool.tool_name}:cross_server_tool_collision:{owner}")
            findings.extend(f"{tool.tool_name}:{f}" for f in audit_tool_descriptor(tool))

        return PinVerificationResult(
            server_id=server_id,
            verified=(len(findings) == 0),
            expected_digest=expected,
            actual_digest=actual,
            findings=tuple(dict.fromkeys(findings)),
        )
