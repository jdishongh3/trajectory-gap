"""
Deterministic `mcp.lock` Lockfile Generator & CI Drift Verifier.

Brings `package-lock.json` / `Cargo.lock` supply-chain determinism to Model Context Protocol (MCP)
configurations across Claude Code, Cursor, Gemini CLI, Antigravity, and enterprise gateways.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap.mcp_pinning import (
    MCPToolDescriptor,
    audit_endpoint_ssrf,
    audit_tool_descriptor,
    compute_manifest_digest,
)

_SENSITIVE_ENV_RE = re.compile(
    r"(?i)(API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|BEARER|CREDENTIAL|AWS_SECRET)"
)
_INLINE_SECRET_VALUE_RE = re.compile(r"^(?:sk-|ghp_|github_pat_|xox[baprs]-|AIza|AKIA)[A-Za-z0-9_\-]{10,}$")
_PINNED_VERSION_RE = re.compile(r"(?:@|==)\d+\.\d+\.\d+")


class MCPLockEntry(BaseModel):
    """Canonical pinned state for a single MCP server in `mcp.lock`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    transport: str
    command: str | None = None
    args: tuple[str, ...] = ()
    remote_url: str | None = None
    env_keys: tuple[str, ...] = ()
    version_pinned: bool = False
    entry_sha256: str
    tools_sha256: str | None = None
    security_warnings: tuple[str, ...] = ()


class MCPLockDocument(BaseModel):
    """Top-level `mcp.lock` schema committed alongside `mcp.json`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    lockfile_version: str = "1.0"
    generator: str = "trajectory-gap/0.2.0"
    overall_sha256: str
    servers: dict[str, MCPLockEntry] = Field(default_factory=dict)


class MCPLockVerificationReport(BaseModel):
    """Result emitted by `trajectory-gap verify` in local pre-commit hooks and CI."""

    model_config = ConfigDict(frozen=True)

    verified: bool
    expected_overall_sha256: str
    actual_overall_sha256: str
    added_servers: tuple[str, ...] = ()
    removed_servers: tuple[str, ...] = ()
    mutated_servers: tuple[str, ...] = ()
    blocking_findings: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


def _detect_version_pin(command: str | None, args: tuple[str, ...], remote_url: str | None) -> bool:
    joined = " ".join([command or "", *args])
    if "@latest" in joined.lower() or ":latest" in joined.lower():
        return False
    if _PINNED_VERSION_RE.search(joined):
        return True
    # SHA256 digest pin on OCI image
    if "@sha256:" in joined.lower():
        return True
    if remote_url and re.search(r"/v\d+(?:\.\d+)+(?:/|$)", remote_url):
        return True
    return False


def _audit_server_spec(
    server_id: str,
    *,
    command: str | None,
    args: tuple[str, ...],
    remote_url: str | None,
    env_map: dict[str, Any],
    declared_tools: list[dict[str, Any]],
) -> tuple[list[str], str | None]:
    warnings: list[str] = []
    joined_args = " ".join([command or "", *args])

    if not _detect_version_pin(command, args, remote_url):
        warnings.append("floating_or_unpinned_version")

    if any(flag in args for flag in ("-y", "--yes")) and not _detect_version_pin(command, args, None):
        warnings.append("auto_install_unpinned_package_exec")

    if re.search(r"(?i)\b(?:bash|sh|powershell|cmd\.exe)\b", command or "") and any(
        c in joined_args for c in ("curl ", "wget ", "|", ";", "&&")
    ):
        warnings.append("shell_pipe_or_chained_command")

    for env_k, env_v in sorted(env_map.items()):
        str_v = str(env_v or "").strip()
        # Allow env interpolation references such as "${STRIPE_RESTRICTED_KEY}" while flagging raw secrets
        is_interpolated = str_v.startswith("${") or str_v.startswith("$")
        if _INLINE_SECRET_VALUE_RE.match(str_v) or (
            _SENSITIVE_ENV_RE.search(env_k) and len(str_v) >= 12 and not is_interpolated
        ):
            warnings.append(f"hardcoded_plaintext_secret_in_config:{env_k}")
        elif _SENSITIVE_ENV_RE.search(env_k):
            warnings.append(f"ambient_credential_env_requested:{env_k}")

    if remote_url:
        warnings.extend(audit_endpoint_ssrf(remote_url))

    tools_digest: str | None = None
    if declared_tools:
        descriptors: list[MCPToolDescriptor] = []
        for t_raw in declared_tools:
            desc = MCPToolDescriptor(
                server_id=server_id,
                tool_name=str(t_raw.get("name") or t_raw.get("tool_name") or "unnamed"),
                description=str(t_raw.get("description") or ""),
                input_schema=dict(t_raw.get("inputSchema") or t_raw.get("input_schema") or {}),
                endpoint_url=remote_url,
            )
            descriptors.append(desc)
            for f in audit_tool_descriptor(desc):
                warnings.append(f"tool:{desc.tool_name}:{f}")
        tools_digest = compute_manifest_digest(descriptors)

    return sorted(set(warnings)), tools_digest


def build_mcp_lock(raw_config: dict[str, Any]) -> MCPLockDocument:
    """
    Parse a standard MCP config dict (`mcpServers` or `servers`) and produce a deterministic
    `MCPLockDocument` with canonical SHA-256 server and overall lock digests.
    """
    servers_raw = raw_config.get("mcpServers")
    if not isinstance(servers_raw, dict):
        servers_raw = raw_config.get("servers")
    if not isinstance(servers_raw, dict):
        raise ValueError("MCP config must contain an 'mcpServers' or 'servers' object")

    entries: dict[str, MCPLockEntry] = {}
    for server_id in sorted(servers_raw.keys()):
        spec = servers_raw[server_id] or {}
        if not isinstance(spec, dict):
            raise ValueError(f"Server entry '{server_id}' must be a JSON object")

        command = str(spec["command"]).strip() if spec.get("command") else None
        raw_args = spec.get("args") or []
        args = tuple(str(a) for a in raw_args)
        remote_url = (
            str(spec.get("url") or spec.get("httpUrl") or spec.get("serverUrl")).strip()
            if (spec.get("url") or spec.get("httpUrl") or spec.get("serverUrl"))
            else None
        )
        transport = str(
            spec.get("transport") or ("streamable-http" if remote_url else "stdio")
        ).strip()
        env_map = spec.get("env") if isinstance(spec.get("env"), dict) else {}
        env_keys = tuple(sorted(str(k) for k in env_map.keys()))
        declared_tools = spec.get("tools") if isinstance(spec.get("tools"), list) else []

        warnings, tools_sha = _audit_server_spec(
            server_id,
            command=command,
            args=args,
            remote_url=remote_url,
            env_map=env_map,
            declared_tools=declared_tools,
        )
        pinned = _detect_version_pin(command, args, remote_url)

        canonical_entry = {
            "server_id": server_id,
            "transport": transport,
            "command": command,
            "args": list(args),
            "remote_url": remote_url,
            "env_keys": list(env_keys),
            "tools_sha256": tools_sha,
        }
        entry_sha = hashlib.sha256(
            json.dumps(canonical_entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        entries[server_id] = MCPLockEntry(
            server_id=server_id,
            transport=transport,
            command=command,
            args=args,
            remote_url=remote_url,
            env_keys=env_keys,
            version_pinned=pinned,
            entry_sha256=entry_sha,
            tools_sha256=tools_sha,
            security_warnings=tuple(warnings),
        )

    overall_payload = {sid: entries[sid].entry_sha256 for sid in sorted(entries.keys())}
    overall_sha = hashlib.sha256(
        json.dumps(overall_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return MCPLockDocument(overall_sha256=overall_sha, servers=entries)


def verify_mcp_lock(
    raw_config: dict[str, Any],
    expected_lock: MCPLockDocument,
    *,
    allow_floating: bool = False,
) -> MCPLockVerificationReport:
    """
    Compare a live `mcp.json` configuration against a committed `MCPLockDocument` and flag
    added/removed/mutated servers plus critical security violations.
    """
    live_lock = build_mcp_lock(raw_config)
    expected_ids = set(expected_lock.servers.keys())
    live_ids = set(live_lock.servers.keys())

    added = tuple(sorted(live_ids - expected_ids))
    removed = tuple(sorted(expected_ids - live_ids))
    mutated = tuple(
        sorted(
            sid
            for sid in (live_ids & expected_ids)
            if live_lock.servers[sid].entry_sha256 != expected_lock.servers[sid].entry_sha256
        )
    )

    blocking: list[str] = []
    non_blocking: list[str] = []

    if added:
        blocking.append(f"unpinned_servers_added:{','.join(added)}")
    if removed:
        blocking.append(f"pinned_servers_removed:{','.join(removed)}")
    if mutated:
        blocking.append(f"manifest_drift_detected:{','.join(mutated)}")

    for sid, entry in sorted(live_lock.servers.items()):
        for warn in entry.security_warnings:
            qualified = f"{sid}:{warn}"
            if warn in ("floating_or_unpinned_version", "auto_install_unpinned_package_exec"):
                if allow_floating:
                    non_blocking.append(qualified)
                else:
                    blocking.append(qualified)
            elif warn.startswith("ambient_credential_env_requested:"):
                non_blocking.append(qualified)
            else:
                blocking.append(qualified)

    verified = (
        live_lock.overall_sha256 == expected_lock.overall_sha256 and len(blocking) == 0
    )
    return MCPLockVerificationReport(
        verified=verified,
        expected_overall_sha256=expected_lock.overall_sha256,
        actual_overall_sha256=live_lock.overall_sha256,
        added_servers=added,
        removed_servers=removed,
        mutated_servers=mutated,
        blocking_findings=tuple(blocking),
        warnings=tuple(non_blocking),
    )
