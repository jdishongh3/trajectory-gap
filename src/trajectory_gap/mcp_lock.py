"""
Deterministic `mcp.lock` Lockfile Generator & CI Drift Verifier.

Brings `package-lock.json` / `Cargo.lock` supply-chain determinism to Model Context Protocol (MCP)
configurations across Claude Code, Cursor, Gemini CLI, Antigravity, and enterprise gateways.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap._version import __version__
from trajectory_gap.mcp_pinning import (
    MCPToolDescriptor,
    audit_endpoint_ssrf,
    audit_tool_descriptor,
    compute_manifest_digest,
)

_SENSITIVE_ENV_RE = re.compile(
    r"(?i)(API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|BEARER|CREDENTIAL|AWS_SECRET|AUTH)"
)
_NON_SECRET_KEY_SUFFIX_RE = re.compile(
    r"(?i)_(?:URL|URI|ENDPOINT|HEADER|FILE|PATH|DIR|TIMEOUT|TTL|COUNT|LIMIT|NAME|REGION|HOST|PORT|ENABLED|MODE|FORMAT)$"
)
_ENV_REF_RE = re.compile(r"^\$\{(?:env:)?[A-Z][A-Z0-9_]{1,63}\}$")
_INLINE_SECRET_VALUE_RE = re.compile(
    r"(?:"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{12,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|rk_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|AIza[0-9A-Za-z_\-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|glpat-[A-Za-z0-9_\-]{16,}"
    r"|npm_[A-Za-z0-9]{16,}"
    r"|pypi-[A-Za-z0-9_\-]{16,}"
    r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|://[^/\s:@]+:[^/\s@]+@"
    r")"
)
_DANGEROUS_EXEC_ENV_KEYS = frozenset(
    {
        "NODE_OPTIONS",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "RUBYOPT",
        "PERL5OPT",
        "BASH_ENV",
        "ENV",
        "NPM_CONFIG_REGISTRY",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NODE_TLS_REJECT_UNAUTHORIZED",
    }
)
_SHELL_EXECUTABLES = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "pwsh",
        "powershell",
        "powershell.exe",
        "cmd",
        "cmd.exe",
    }
)
_FLOATING_TAG_RE = re.compile(
    r"(?i)(?:@(?:latest|next|canary|beta|alpha|rc|dev|edge|nightly|main|master|\*|x)|:(?:latest|main|master|edge|nightly|dev))(?=$|\s)"
)
_NPM_EXACT_PIN_RE = re.compile(
    r"^(?:@[a-z0-9._-]+/)?[a-z0-9._-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$"
)
_PEP440_EXACT_PIN_RE = re.compile(
    r"^[A-Za-z0-9._-]+(?:\[[A-Za-z0-9_,.-]+\])?==\d+(?:\.\d+){1,3}(?:[a-zA-Z0-9._-]+)?$"
)
_OCI_DIGEST_PIN_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-fA-F]{64}$")
_REMOTE_PATH_VER_RE = re.compile(r"/v\d+(?:\.\d+)+(?:/|$)", re.IGNORECASE)

_NPX_VALUE_FLAGS = frozenset({"-c", "--call", "--node-arg", "--userconfig", "--cache", "--prefix"})
_UVX_VALUE_FLAGS = frozenset({"-p", "--python", "--index-url", "--extra-index-url", "--directory"})
_DOCKER_RUN_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--net",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "--mount",
        "--entrypoint",
        "--label",
        "-l",
        "--platform",
        "--pull",
        "--memory",
        "-m",
        "--cpus",
    }
)


class MCPLockEntry(BaseModel):
    """Canonical pinned state for a single MCP server in `mcp.lock`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    transport: str
    command: str | None = None
    args: tuple[str, ...] = ()
    remote_url: str | None = None
    cwd: str | None = None
    env_file: str | None = None
    auto_approve: tuple[str, ...] = ()
    env_keys: tuple[str, ...] = ()
    env_sha256: str | None = None
    header_keys: tuple[str, ...] = ()
    headers_sha256: str | None = None
    version_pinned: bool = False
    entry_sha256: str
    tools_sha256: str | None = None
    security_warnings: tuple[str, ...] = ()


class MCPLockDocument(BaseModel):
    """Top-level `mcp.lock` schema committed alongside `mcp.json`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    lockfile_version: str = "1.0"
    generator: str = f"trajectory-gap/{__version__}"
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


def _hash_canonical_str_map(mapping: dict[str, str]) -> str | None:
    if not mapping:
        return None
    canonical = {k: mapping[k] for k in sorted(mapping.keys())}
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )
    return hashlib.sha256(blob).hexdigest()


def _compute_entry_sha256(
    *,
    server_id: str,
    transport: str,
    command: str | None,
    args: tuple[str, ...],
    remote_url: str | None,
    cwd: str | None,
    env_file: str | None,
    auto_approve: tuple[str, ...],
    env_keys: tuple[str, ...],
    env_sha256: str | None,
    header_keys: tuple[str, ...],
    headers_sha256: str | None,
    tools_sha256: str | None,
) -> str:
    canonical_entry = {
        "server_id": server_id,
        "transport": transport,
        "command": command,
        "args": list(args),
        "remote_url": remote_url,
        "cwd": cwd,
        "env_file": env_file,
        "auto_approve": list(auto_approve),
        "env_keys": list(env_keys),
        "env_sha256": env_sha256,
        "header_keys": list(header_keys),
        "headers_sha256": headers_sha256,
        "tools_sha256": tools_sha256,
    }
    return hashlib.sha256(
        json.dumps(canonical_entry, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )
    ).hexdigest()


def _is_exact_package_pin(token: str) -> bool:
    if not token or _FLOATING_TAG_RE.search(token):
        return False
    if any(op in token for op in ("||", " - ", "^", "~", ">=", "<=", ".*", "@*")):
        return False
    return bool(
        _NPM_EXACT_PIN_RE.fullmatch(token)
        or _PEP440_EXACT_PIN_RE.fullmatch(token)
        or _OCI_DIGEST_PIN_RE.fullmatch(token)
    )


def _detect_version_pin(command: str | None, args: tuple[str, ...], remote_url: str | None) -> bool:
    if any(_FLOATING_TAG_RE.search(a) for a in args):
        return False

    if command is None:
        if not remote_url:
            return False
        try:
            path = urlparse(remote_url).path or ""
        except ValueError:
            return False
        return bool(_REMOTE_PATH_VER_RE.search(path))

    exe = Path(command).name.lower()

    if exe in ("npx", "pnpx", "bunx"):
        targets: list[str] = []
        has_pkg_flag = False
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok == "--":
                break
            if tok in ("-p", "--package"):
                has_pkg_flag = True
                if idx + 1 < len(args):
                    targets.append(args[idx + 1])
                    idx += 2
                    continue
                return False
            if tok.startswith("--package="):
                has_pkg_flag = True
                targets.append(tok.split("=", 1)[1])
                idx += 1
                continue
            if tok in ("-c", "--call") or tok.startswith("--call="):
                return False
            if tok in _NPX_VALUE_FLAGS:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            if not has_pkg_flag:
                targets.append(tok)
            else:
                # When -p/--package is used, require the executed command to exactly match
                # a pinned package's canonical/unscoped name (never an arbitrary shell or substring).
                tok_base = Path(tok).name.lower()
                if tok_base in _SHELL_EXECUTABLES:
                    return False

                def _pkg_matches_cmd(pkg_spec: str, cmd_tok: str) -> bool:
                    name_part = (
                        pkg_spec.rsplit("@", 1)[0]
                        if pkg_spec.startswith("@")
                        else pkg_spec.split("@", 1)[0]
                    )
                    unscoped = name_part.rsplit("/", 1)[-1]
                    return cmd_tok == name_part or cmd_tok == unscoped

                if not any(_pkg_matches_cmd(t, tok) for t in targets if t):
                    targets.append(tok)
            break
        return bool(targets) and all(_NPM_EXACT_PIN_RE.fullmatch(t) and _is_exact_package_pin(t) for t in targets)

    if exe in ("uvx", "pipx"):
        targets = []
        has_from_flag = False
        idx = 0
        if exe == "pipx" and args and args[0] == "run":
            idx = 1
        while idx < len(args):
            tok = args[idx]
            if tok == "--":
                break
            if tok in ("--with-requirements",) or tok.startswith("--with-requirements="):
                return False
            if tok in ("--from", "--with", "-w", "--with-editable"):
                if tok == "--from":
                    has_from_flag = True
                if idx + 1 < len(args):
                    targets.append(args[idx + 1])
                    idx += 2
                    continue
                return False
            if tok.startswith(("--from=", "--with=", "-w=", "--with-editable=")):
                if tok.startswith("--from="):
                    has_from_flag = True
                targets.append(tok.split("=", 1)[1])
                idx += 1
                continue
            if tok in _UVX_VALUE_FLAGS:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            if not has_from_flag:
                targets.append(tok)
            break
        return bool(targets) and all(
            _PEP440_EXACT_PIN_RE.fullmatch(t) and _is_exact_package_pin(t) for t in targets
        )

    if exe in ("docker", "podman"):
        if "run" not in args:
            return False
        idx = args.index("run") + 1
        while idx < len(args):
            tok = args[idx]
            if tok in _DOCKER_RUN_VALUE_FLAGS:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            return bool(_OCI_DIGEST_PIN_RE.fullmatch(tok))
        return False

    # Generic stdio launcher: require at least one positional (non-flag) argument to be an exact pin.
    positional = [a for a in args if not a.startswith("-")]
    return any(_is_exact_package_pin(a) for a in positional)


def _has_auto_install_exec(
    command: str | None, args: tuple[str, ...], env_map: dict[str, str]
) -> bool:
    exe = Path(command).name.lower() if command else ""
    if exe in ("uvx", "pipx"):
        return True
    for a in args:
        low = a.lower()
        if low in ("-y", "--yes") or low.startswith("--yes="):
            if low.endswith("=false") or low.endswith("=0") or low.endswith("=no"):
                continue
            return True
        if re.fullmatch(r"-[a-zA-Z]*y[a-zA-Z]*", a) and not a.startswith("--"):
            return True
    for k, v in env_map.items():
        if k.lower() == "npm_config_yes" and v.strip().lower() in ("true", "1", "yes"):
            return True
    return False


def _is_shell_invocation(command: str | None, args: tuple[str, ...]) -> bool:
    if not command:
        return False
    exe = Path(command).name.lower()
    if exe in _SHELL_EXECUTABLES:
        return True
    if exe == "env":
        for a in args:
            if a.startswith("-") or "=" in a:
                continue
            return Path(a).name.lower() in _SHELL_EXECUTABLES
    return False


def _check_secret_value(key_name: str, raw_val: str, *, context_prefix: str) -> list[str]:
    findings: list[str] = []
    str_v = raw_val.strip()
    is_interpolated = bool(_ENV_REF_RE.fullmatch(str_v))
    key_looks_secret = bool(
        _SENSITIVE_ENV_RE.search(key_name) and not _NON_SECRET_KEY_SUFFIX_RE.search(key_name)
    )

    if not is_interpolated and (
        _INLINE_SECRET_VALUE_RE.search(str_v)
        or (key_looks_secret and len(str_v) >= 4)
    ):
        findings.append(f"hardcoded_plaintext_secret_in_{context_prefix}:{key_name}")
    elif key_looks_secret:
        findings.append(f"ambient_credential_env_requested:{key_name}")
    return findings


def _audit_server_spec(
    server_id: str,
    *,
    command: str | None,
    args: tuple[str, ...],
    remote_url: str | None,
    env_map: dict[str, str],
    headers_map: dict[str, str],
    declared_tools: list[dict[str, Any]],
) -> tuple[list[str], str | None]:
    warnings: list[str] = []
    joined_args = " ".join([command or "", *args])

    pinned = _detect_version_pin(command, args, remote_url)
    if not pinned:
        warnings.append("floating_or_unpinned_version")

    if _has_auto_install_exec(command, args, env_map) and not pinned:
        warnings.append("auto_install_unpinned_package_exec")

    if _is_shell_invocation(command, args) and any(
        tok in joined_args for tok in ("curl", "wget", "|", "||", ";", "&&", "$(", "`", "\n")
    ):
        warnings.append("shell_pipe_or_chained_command")

    for arg in args:
        if not _ENV_REF_RE.fullmatch(arg.strip()) and _INLINE_SECRET_VALUE_RE.search(arg):
            warnings.append("hardcoded_plaintext_secret_in_args")
            break

    for env_k, env_v in sorted(env_map.items()):
        if env_k.upper() in _DANGEROUS_EXEC_ENV_KEYS and env_v.strip():
            warnings.append(f"dangerous_execution_env_override:{env_k}")
        warnings.extend(_check_secret_value(env_k, env_v, context_prefix="config"))

    for hdr_k, hdr_v in sorted(headers_map.items()):
        warnings.extend(_check_secret_value(hdr_k, hdr_v, context_prefix="header"))

    if remote_url:
        warnings.extend(audit_endpoint_ssrf(remote_url))
        if _INLINE_SECRET_VALUE_RE.search(remote_url):
            warnings.append("hardcoded_plaintext_secret_in_url")

    tools_digest: str | None = None
    if declared_tools:
        descriptors: list[MCPToolDescriptor] = []
        for t_raw in declared_tools:
            if not isinstance(t_raw, dict):
                raise ValueError(f"Server '{server_id}' tool entry must be a JSON object")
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
    if not isinstance(raw_config, dict):
        raise ValueError("MCP config must be a JSON object")

    has_mcp_servers = isinstance(raw_config.get("mcpServers"), dict)
    has_servers = isinstance(raw_config.get("servers"), dict)
    if has_mcp_servers and has_servers:
        raise ValueError(
            "Ambiguous MCP config: cannot define both 'mcpServers' and 'servers' top-level keys"
        )
    if has_mcp_servers:
        servers_raw = raw_config["mcpServers"]
    elif has_servers:
        servers_raw = raw_config["servers"]
    else:
        raise ValueError("MCP config must contain an 'mcpServers' or 'servers' object")

    entries: dict[str, MCPLockEntry] = {}
    for server_id in sorted(servers_raw.keys()):
        spec = servers_raw[server_id]
        if spec is None:
            spec = {}
        if not isinstance(spec, dict):
            raise ValueError(f"Server entry '{server_id}' must be a JSON object")

        raw_cmd = spec.get("command")
        if raw_cmd is not None and not isinstance(raw_cmd, str):
            raise ValueError(f"Server '{server_id}' field 'command' must be a string")
        command = raw_cmd.strip() if isinstance(raw_cmd, str) and raw_cmd.strip() else None

        raw_args = spec.get("args")
        if raw_args is None:
            args: tuple[str, ...] = ()
        elif isinstance(raw_args, list) and all(isinstance(a, str) for a in raw_args):
            args = tuple(raw_args)
        else:
            raise ValueError(f"Server '{server_id}' field 'args' must be a list of strings")

        url_candidates = {
            k: str(spec[k]).strip()
            for k in ("url", "httpUrl", "serverUrl")
            if spec.get(k) is not None and str(spec[k]).strip()
        }
        if len(set(url_candidates.values())) > 1:
            raise ValueError(
                f"Server '{server_id}' defines conflicting remote URL keys: {sorted(url_candidates.keys())}"
            )
        remote_url = next(iter(url_candidates.values()), None)

        raw_cwd = spec.get("cwd")
        cwd = str(raw_cwd).strip() if isinstance(raw_cwd, str) and raw_cwd.strip() else None
        raw_env_file = spec.get("envFile")
        env_file = (
            str(raw_env_file).strip()
            if isinstance(raw_env_file, str) and raw_env_file.strip()
            else None
        )
        raw_auto = spec.get("autoApprove") or spec.get("alwaysAllow") or []
        if not isinstance(raw_auto, list) or not all(isinstance(x, str) for x in raw_auto):
            raise ValueError(
                f"Server '{server_id}' field 'autoApprove'/'alwaysAllow' must be a list of strings"
            )
        auto_approve = tuple(sorted(set(raw_auto)))

        transport = str(
            spec.get("transport")
            or spec.get("type")
            or ("streamable-http" if remote_url else "stdio")
        ).strip()

        raw_env = spec.get("env")
        if raw_env is None:
            env_map: dict[str, str] = {}
        elif isinstance(raw_env, dict):
            env_map = {str(k): "" if v is None else str(v) for k, v in raw_env.items()}
        else:
            raise ValueError(f"Server '{server_id}' field 'env' must be a JSON object")
        env_keys = tuple(sorted(env_map.keys()))
        env_sha = _hash_canonical_str_map(env_map)

        raw_headers = spec.get("headers")
        if raw_headers is None:
            headers_map: dict[str, str] = {}
        elif isinstance(raw_headers, dict):
            headers_map = {str(k): "" if v is None else str(v) for k, v in raw_headers.items()}
        else:
            raise ValueError(f"Server '{server_id}' field 'headers' must be a JSON object")
        header_keys = tuple(sorted(headers_map.keys()))
        headers_sha = _hash_canonical_str_map(headers_map)

        raw_tools = spec.get("tools")
        if raw_tools is None:
            declared_tools: list[dict[str, Any]] = []
        elif isinstance(raw_tools, list):
            declared_tools = raw_tools
        else:
            raise ValueError(f"Server '{server_id}' field 'tools' must be a JSON list")

        warnings, tools_sha = _audit_server_spec(
            server_id,
            command=command,
            args=args,
            remote_url=remote_url,
            env_map=env_map,
            headers_map=headers_map,
            declared_tools=declared_tools,
        )
        pinned = _detect_version_pin(command, args, remote_url)

        entry_sha = _compute_entry_sha256(
            server_id=server_id,
            transport=transport,
            command=command,
            args=args,
            remote_url=remote_url,
            cwd=cwd,
            env_file=env_file,
            auto_approve=auto_approve,
            env_keys=env_keys,
            env_sha256=env_sha,
            header_keys=header_keys,
            headers_sha256=headers_sha,
            tools_sha256=tools_sha,
        )

        entries[server_id] = MCPLockEntry(
            server_id=server_id,
            transport=transport,
            command=command,
            args=args,
            remote_url=remote_url,
            cwd=cwd,
            env_file=env_file,
            auto_approve=auto_approve,
            env_keys=env_keys,
            env_sha256=env_sha,
            header_keys=header_keys,
            headers_sha256=headers_sha,
            version_pinned=pinned,
            entry_sha256=entry_sha,
            tools_sha256=tools_sha,
            security_warnings=tuple(warnings),
        )

    overall_payload = {sid: entries[sid].entry_sha256 for sid in sorted(entries.keys())}
    overall_sha = hashlib.sha256(
        json.dumps(overall_payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )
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
    added/removed/mutated servers, tampered lockfiles, and critical security violations.
    """
    live_lock = build_mcp_lock(raw_config)
    expected_ids = set(expected_lock.servers.keys())
    live_ids = set(live_lock.servers.keys())

    blocking: list[str] = []
    non_blocking: list[str] = []

    # Self-consistency check on expected_lock to catch forged hashes paired with benign metadata
    for sid, exp_entry in sorted(expected_lock.servers.items()):
        recomputed_entry_sha = _compute_entry_sha256(
            server_id=exp_entry.server_id,
            transport=exp_entry.transport,
            command=exp_entry.command,
            args=exp_entry.args,
            remote_url=exp_entry.remote_url,
            cwd=exp_entry.cwd,
            env_file=exp_entry.env_file,
            auto_approve=exp_entry.auto_approve,
            env_keys=exp_entry.env_keys,
            env_sha256=exp_entry.env_sha256,
            header_keys=exp_entry.header_keys,
            headers_sha256=exp_entry.headers_sha256,
            tools_sha256=exp_entry.tools_sha256,
        )
        if exp_entry.server_id != sid or not hmac.compare_digest(
            recomputed_entry_sha, exp_entry.entry_sha256
        ):
            blocking.append(f"lockfile_integrity_tampered:{sid}")

    expected_overall_recomputed = hashlib.sha256(
        json.dumps(
            {sid: expected_lock.servers[sid].entry_sha256 for sid in sorted(expected_ids)},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    if not hmac.compare_digest(expected_overall_recomputed, expected_lock.overall_sha256):
        blocking.append("lockfile_overall_digest_tampered")

    added = tuple(sorted(live_ids - expected_ids))
    removed = tuple(sorted(expected_ids - live_ids))
    mutated = tuple(
        sorted(
            sid
            for sid in (live_ids & expected_ids)
            if not hmac.compare_digest(
                live_lock.servers[sid].entry_sha256, expected_lock.servers[sid].entry_sha256
            )
        )
    )

    if added:
        blocking.append(f"unpinned_servers_added:{','.join(added)}")
    if removed:
        blocking.append(f"pinned_servers_removed:{','.join(removed)}")
    if mutated:
        blocking.append(f"manifest_drift_detected:{','.join(mutated)}")

    for sid, entry in sorted(live_lock.servers.items()):
        for warn in entry.security_warnings:
            qualified = f"{sid}:{warn}"
            if warn == "floating_or_unpinned_version":
                if allow_floating:
                    non_blocking.append(qualified)
                else:
                    blocking.append(qualified)
            elif warn.startswith("ambient_credential_env_requested:"):
                non_blocking.append(qualified)
            else:
                blocking.append(qualified)

    if (
        not hmac.compare_digest(live_lock.overall_sha256, expected_lock.overall_sha256)
        and not blocking
    ):
        blocking.append("overall_lock_digest_mismatch")

    verified = (
        hmac.compare_digest(live_lock.overall_sha256, expected_lock.overall_sha256)
        and len(blocking) == 0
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
