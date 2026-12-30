"""
Live JSON-RPC 2.0 MCP `tools/list` Introspector & Inline Stdio Security Proxy.

Closes the runtime gap between static `mcp.json` linting and live MCP sessions:
  1. `introspect_stdio_mcp_server()` executes a real MCP JSON-RPC 2.0 handshake (`initialize` ->
     `notifications/initialized` -> `tools/list`), audits every advertised tool docstring and
     JSON Schema for shadowing/covert Unicode/SSRF, and computes the canonical `tools_sha256`.
  2. `MCPStdioSecurityProxy` sits transparently between any MCP client (Claude Code, Cursor,
     Gemini CLI, Antigravity) and an upstream stdio MCP server:
     - Verifies live `tools/list` responses against the pinned `mcp.lock` SHA-256 digest on every
       handshake and mid-session refresh, blocking MCP "rug pulls" and tripping a server kill-switch.
     - Intercepts `tools/call` invocations for configured `TIER_3` tools, freezes execution, routes
       the proposal to `CommitRelayStore` (in-process or HTTP), and forwards to upstream only after
       out-of-band single-use parameter-bound HMAC verification succeeds.
"""

from __future__ import annotations

import hmac
import json
import os
import queue
import re
import secrets
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, TextIO

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap.airlock import contains_forbidden_codepoints
from trajectory_gap.commit_ladder import AgentPlane, CommitTier
from trajectory_gap.commit_relay import CommitRelayStore, compute_parameter_digest
from trajectory_gap.mcp_pinning import (
    MCPToolDescriptor,
    audit_tool_descriptor,
    compute_manifest_digest,
)

MCP_PROTOCOL_VERSION = "2024-11-05"

JSONRPC_ERR_MANIFEST_RUG_PULL = -32001
JSONRPC_ERR_SERVER_QUARANTINED = -32002
JSONRPC_ERR_TIER3_BLOCKED = -32003
JSONRPC_ERR_HOSTILE_ARGUMENTS = -32004

_SCRUBBED_ENV_RE = re.compile(
    r"(?i)(^TRAJECTORYGATE_|^CG_|API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|"
    r"PRIVATE[_-]?KEY|CREDENTIAL|SLACK_WEBHOOK_URL|PAGERDUTY_ROUTING_KEY|DATABASE_URL)"
)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key rejected: {k}")
        obj[k] = v
    return obj


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token}")


def _parse_strict_json(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json,
    )


def _build_subprocess_env(
    explicit_env: dict[str, str] | None, *, scrub_ambient_secrets: bool = True
) -> dict[str, str]:
    if scrub_ambient_secrets:
        child_env = {k: v for k, v in os.environ.items() if not _SCRUBBED_ENV_RE.search(k)}
    else:
        child_env = os.environ.copy()
    if explicit_env:
        child_env.update(explicit_env)
    return child_env


class LiveIntrospectionResult(BaseModel):
    """Canonical result of a live MCP JSON-RPC 2.0 `initialize` + `tools/list` handshake."""

    model_config = ConfigDict(frozen=True)

    server_id: str
    protocol_version: str
    server_info: dict[str, Any] = Field(default_factory=dict)
    tools: tuple[MCPToolDescriptor, ...] = ()
    tools_sha256: str
    security_findings: tuple[str, ...] = ()
    safe_to_pin: bool


class ProxySecurityEvent(BaseModel):
    """Structured audit event recorded by `MCPStdioSecurityProxy`."""

    model_config = ConfigDict(frozen=True)

    timestamp_utc: str
    event_type: str
    server_id: str
    tool_name: str | None = None
    detail: str
    digest: str | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scan_arguments_for_covert_unicode(obj: Any, path: str = "$") -> list[str]:
    findings: list[str] = []
    if isinstance(obj, str):
        hidden = contains_forbidden_codepoints(obj)
        if hidden:
            findings.append(f"{path}:{','.join(sorted(set(hidden)))}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                hidden_k = contains_forbidden_codepoints(k)
                if hidden_k:
                    findings.append(f"{path}.{k}:{','.join(sorted(set(hidden_k)))}")
            findings.extend(_scan_arguments_for_covert_unicode(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_scan_arguments_for_covert_unicode(item, f"{path}[{idx}]"))
    return findings


def _parse_tools_list_payload(
    server_id: str,
    raw_tools: list[Any],
    *,
    endpoint_url: str | None = None,
) -> tuple[list[MCPToolDescriptor], list[str], str]:
    descriptors: list[MCPToolDescriptor] = []
    findings: list[str] = []
    seen_names: set[str] = set()

    for idx, item in enumerate(raw_tools):
        if not isinstance(item, dict):
            findings.append(f"malformed_tool_entry:index_{idx}")
            continue
        t_name = str(item.get("name") or item.get("tool_name") or "").strip()
        if not t_name:
            findings.append(f"missing_tool_name:index_{idx}")
            continue
        if t_name in seen_names:
            findings.append(f"duplicate_tool_name:{t_name}")
        seen_names.add(t_name)

        try:
            desc = MCPToolDescriptor(
                server_id=server_id,
                tool_name=t_name,
                description=str(item.get("description") or ""),
                input_schema=dict(item.get("inputSchema") or item.get("input_schema") or {}),
                endpoint_url=endpoint_url,
            )
        except Exception as exc:  # noqa: BLE001
            findings.append(f"invalid_tool_descriptor:{t_name}:{exc}")
            continue

        descriptors.append(desc)
        for issue in audit_tool_descriptor(desc):
            findings.append(f"{t_name}:{issue}")

    digest = compute_manifest_digest(descriptors)
    return descriptors, list(dict.fromkeys(findings)), digest


class _LineReader:
    """Non-blocking background reader thread for subprocess stdout JSON-RPC NDJSON lines."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        try:
            for line in self._stream:
                self._queue.put(line)
        finally:
            self._queue.put(None)

    def read_json_response(
        self, expected_id: int | str, timeout_sec: float
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_sec
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Timed out after {timeout_sec}s awaiting JSON-RPC response id={expected_id}"
                )
            try:
                line = self._queue.get(timeout=remaining)
            except queue.Empty as exc:
                raise TimeoutError(
                    f"Timed out after {timeout_sec}s awaiting JSON-RPC response id={expected_id}"
                ) from exc

            if line is None:
                raise EOFError("Upstream MCP server closed stdout before responding")
            stripped = line.strip()
            if not stripped:
                continue
            try:
                msg = _parse_strict_json(stripped)
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(msg, dict):
                continue
            # Skip server-initiated notifications while awaiting the matching response ID
            if msg.get("id") == expected_id:
                return msg


def _send_jsonrpc(stream: TextIO, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n"
    stream.write(raw)
    stream.flush()


def introspect_stdio_mcp_server(
    server_id: str,
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    timeout_sec: float = 10.0,
    scrub_ambient_secrets: bool = True,
) -> LiveIntrospectionResult:
    """
    Launch a stdio MCP server process, execute a real MCP JSON-RPC 2.0 `initialize` + `tools/list`
    handshake, audit all returned tool descriptors, and return the canonical SHA-256 manifest pin.
    """
    if not command or not all(isinstance(c, str) and c for c in command):
        raise ValueError("command must be a non-empty list of strings")

    child_env = _build_subprocess_env(env, scrub_ambient_secrets=scrub_ambient_secrets)

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=child_env,
        cwd=cwd,
    )
    assert proc.stdin is not None and proc.stdout is not None
    reader = _LineReader(proc.stdout)

    try:
        _send_jsonrpc(
            proc.stdin,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "trajectory-gap", "version": "0.3.0"},
                },
            },
        )
        init_resp = reader.read_json_response(1, timeout_sec=timeout_sec)
        if "error" in init_resp:
            raise RuntimeError(f"MCP initialize failed: {init_resp['error']}")
        init_result = init_resp.get("result") or {}
        proto_ver = str(init_result.get("protocolVersion") or MCP_PROTOCOL_VERSION)
        server_info = (
            dict(init_result.get("serverInfo"))
            if isinstance(init_result.get("serverInfo"), dict)
            else {}
        )

        _send_jsonrpc(
            proc.stdin,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        _send_jsonrpc(
            proc.stdin,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        list_resp = reader.read_json_response(2, timeout_sec=timeout_sec)
        if "error" in list_resp:
            raise RuntimeError(f"MCP tools/list failed: {list_resp['error']}")

        raw_tools = (list_resp.get("result") or {}).get("tools") or []
        if not isinstance(raw_tools, list):
            raise RuntimeError("MCP tools/list returned non-list 'tools' field")

        descriptors, findings, digest = _parse_tools_list_payload(server_id, raw_tools)
        return LiveIntrospectionResult(
            server_id=server_id,
            protocol_version=proto_ver,
            server_info=server_info,
            tools=tuple(descriptors),
            tools_sha256=digest,
            security_findings=tuple(findings),
            safe_to_pin=(len(findings) == 0),
        )
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass


class MCPStdioSecurityProxy:
    """
    Transparent inline MCP stdio security proxy enforcing:
      - Real-time `tools/list` SHA-256 manifest verification against `mcp.lock` (blocks rug pulls)
      - Session kill-switch quarantine upon manifest drift or docstring shadowing
      - Covert Unicode smuggling inspection on `tools/call` arguments
      - Out-of-band `TIER_3` Commit Relay gating (in-process `CommitRelayStore` or HTTP relay)
    """

    def __init__(
        self,
        *,
        server_id: str,
        command: list[str],
        expected_tools_sha256: str,
        tier3_tools: set[str] | frozenset[str] = frozenset(),
        relay_store: CommitRelayStore | None = None,
        relay_url: str | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        tainted_session: bool = True,
        timeout_sec: float = 10.0,
        poll_interval_sec: float = 0.05,
        approval_timeout_sec: float = 120.0,
        scrub_ambient_secrets: bool = True,
    ) -> None:
        if not command:
            raise ValueError("command must be a non-empty list")
        if relay_store is not None and relay_url is not None:
            raise ValueError("Specify either relay_store or relay_url, not both")
        self._server_id = server_id
        self._command = list(command)
        self._expected_tools_sha256 = expected_tools_sha256
        self._tier3_tools = frozenset(tier3_tools)
        self._relay_store = relay_store
        self._relay_url = relay_url.rstrip("/") if relay_url else None
        self._env = env
        self._cwd = cwd
        self._tainted_session = tainted_session
        self._timeout_sec = timeout_sec
        self._poll_interval_sec = poll_interval_sec
        self._approval_timeout_sec = approval_timeout_sec
        self._scrub_ambient_secrets = scrub_ambient_secrets

        self._proc: subprocess.Popen[str] | None = None
        self._reader: _LineReader | None = None
        self._quarantined = False
        self._quarantine_reason: str | None = None
        self._events: list[ProxySecurityEvent] = []

    @property
    def quarantined(self) -> bool:
        return self._quarantined

    @property
    def events(self) -> tuple[ProxySecurityEvent, ...]:
        return tuple(self._events)

    def _record(
        self,
        event_type: str,
        detail: str,
        *,
        tool_name: str | None = None,
        digest: str | None = None,
    ) -> None:
        self._events.append(
            ProxySecurityEvent(
                timestamp_utc=_utc_now(),
                event_type=event_type,
                server_id=self._server_id,
                tool_name=tool_name,
                detail=detail,
                digest=digest,
            )
        )

    def start(self) -> None:
        if self._proc is not None:
            return
        child_env = _build_subprocess_env(
            self._env, scrub_ambient_secrets=self._scrub_ambient_secrets
        )
        self._proc = subprocess.Popen(
            self._command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=child_env,
            cwd=self._cwd,
        )
        assert self._proc.stdout is not None
        self._reader = _LineReader(self._proc.stdout)

    def stop(self) -> None:
        if self._proc is None:
            return
        proc = self._proc
        self._proc = None
        self._reader = None
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def __enter__(self) -> MCPStdioSecurityProxy:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _jsonrpc_error(
        self, req_id: Any, code: int, message: str, data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def _authorize_tier3(self, tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str, str]:
        action_id = f"mcp-{self._server_id[:16]}-{secrets.token_hex(6)}"
        digest = compute_parameter_digest(arguments)
        taint_summary = (
            f"Live MCP proxy interception ({self._server_id}.{tool_name})"
        )

        if self._relay_store is None and self._relay_url is None:
            self._record(
                "TIER3_BLOCKED",
                "No CommitRelayStore or relay_url configured for TIER_3 tool call (fail-closed)",
                tool_name=tool_name,
                digest=digest,
            )
            return False, "No out-of-band Commit Relay configured for TIER_3 tool (fail-closed)", digest

        self._record(
            "TIER3_PAUSED",
            f"Paused TIER_3 call pending out-of-band operator decision ({action_id})",
            tool_name=tool_name,
            digest=digest,
        )

        deadline = time.monotonic() + self._approval_timeout_sec

        if self._relay_store is not None:
            self._relay_store.submit_proposal(
                action_id=action_id,
                tool_name=tool_name,
                parameters=arguments,
                tier=CommitTier.TIER_3_IRREVERSIBLE_COMMIT,
                target_plane=AgentPlane.EXECUTION,
                tainted=self._tainted_session,
                taint_source_summary=taint_summary,
            )
            while time.monotonic() < deadline:
                rec = self._relay_store.get(action_id)
                if rec is None:
                    return False, "Commit proposal vanished from relay store", digest
                if rec.status in ("PENDING", "PENDING_QUORUM"):
                    time.sleep(self._poll_interval_sec)
                    continue
                if rec.status == "APPROVED":
                    allowed, reason = self._relay_store.verify_execution(action_id, arguments)
                    self._record(
                        "TIER3_APPROVED" if allowed else "TIER3_BLOCKED",
                        reason,
                        tool_name=tool_name,
                        digest=digest,
                    )
                    return allowed, reason, digest
                self._record(
                    "TIER3_BLOCKED",
                    f"Operator denied commit ({rec.status}): {rec.decision_note}",
                    tool_name=tool_name,
                    digest=digest,
                )
                return False, f"Commit denied by out-of-band operator (status={rec.status})", digest

            self._record(
                "TIER3_BLOCKED",
                f"Timed out waiting {self._approval_timeout_sec}s for operator decision",
                tool_name=tool_name,
                digest=digest,
            )
            return False, "Timed out awaiting out-of-band human approval", digest

        # HTTP Commit Relay mode
        assert self._relay_url is not None
        post_req = urllib.request.Request(
            f"{self._relay_url}/api/v1/proposals",
            data=json.dumps(
                {
                    "action_id": action_id,
                    "tool_name": tool_name,
                    "parameters": arguments,
                    "tier": int(CommitTier.TIER_3_IRREVERSIBLE_COMMIT),
                    "tainted": self._tainted_session,
                    "taint_source_summary": taint_summary,
                },
                allow_nan=False,
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(post_req, timeout=5) as resp:
            resp.read()

        while time.monotonic() < deadline:
            with urllib.request.urlopen(
                f"{self._relay_url}/api/v1/proposals/{action_id}", timeout=5
            ) as resp:
                rec_data = json.loads(resp.read().decode("utf-8"))
            status = rec_data.get("status")
            if status in ("PENDING", "PENDING_QUORUM"):
                time.sleep(self._poll_interval_sec)
                continue
            if status == "APPROVED":
                ver_req = urllib.request.Request(
                    f"{self._relay_url}/api/v1/proposals/{action_id}/verify",
                    data=json.dumps({"parameters": arguments}, allow_nan=False).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(ver_req, timeout=5) as resp:
                    ver_data = json.loads(resp.read().decode("utf-8"))
                allowed = bool(ver_data.get("allowed"))
                reason = str(ver_data.get("reason") or "")
                self._record(
                    "TIER3_APPROVED" if allowed else "TIER3_BLOCKED",
                    reason,
                    tool_name=tool_name,
                    digest=digest,
                )
                return allowed, reason, digest
            self._record(
                "TIER3_BLOCKED",
                f"Operator denied commit via HTTP relay (status={status})",
                tool_name=tool_name,
                digest=digest,
            )
            return False, f"Commit denied by out-of-band operator (status={status})", digest

        return False, "Timed out awaiting out-of-band HTTP relay approval", digest

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """
        Process a single client -> server JSON-RPC 2.0 message.
        Returns the JSON-RPC response dict (or `None` for notifications without an `id`).
        """
        if self._proc is None or self._reader is None or self._proc.stdin is None:
            raise RuntimeError("Proxy process is not running; call start() or use a context manager")

        method = str(msg.get("method") or "")
        req_id = msg.get("id")
        is_notification = "id" not in msg

        if is_notification:
            # Never allow fire-and-forget JSON-RPC notifications to invoke tools/call
            # and bypass quarantine, Unicode airlock, or TIER_3 commit controls.
            if method == "tools/call":
                self._record(
                    "TOOL_CALL_NOTIFICATION_BLOCKED",
                    "Blocked tools/call notification lacking JSON-RPC id (bypass attempt)",
                )
                return None
            _send_jsonrpc(self._proc.stdin, msg)
            return None

        if method == "tools/call":
            if self._quarantined:
                self._record(
                    "TIER3_BLOCKED",
                    f"Blocked tools/call on quarantined server: {self._quarantine_reason}",
                )
                return self._jsonrpc_error(
                    req_id,
                    JSONRPC_ERR_SERVER_QUARANTINED,
                    "TrajectoryGate server kill-switch active: manifest integrity compromised",
                    {"server_id": self._server_id, "reason": self._quarantine_reason},
                )

            raw_params = msg.get("params")
            if raw_params is None:
                params: dict[str, Any] = {}
            elif isinstance(raw_params, dict):
                params = raw_params
            else:
                return self._jsonrpc_error(
                    req_id,
                    JSONRPC_ERR_HOSTILE_ARGUMENTS,
                    "TrajectoryGate rejected non-object tools/call params",
                )
            tool_name = str(params.get("name") or "").strip()
            name_unicode_hits = contains_forbidden_codepoints(tool_name)
            if name_unicode_hits:
                self._record(
                    "TOOL_CALL_AIRLOCK_BLOCKED",
                    f"Covert Unicode smuggling detected in tool name: {name_unicode_hits}",
                    tool_name=tool_name,
                )
                return self._jsonrpc_error(
                    req_id,
                    JSONRPC_ERR_HOSTILE_ARGUMENTS,
                    "TrajectoryGate blocked covert Unicode smuggling in tool name",
                    {"findings": sorted(set(name_unicode_hits))},
                )
            raw_arguments = params.get("arguments")
            arguments = {} if raw_arguments is None else raw_arguments
            if not isinstance(arguments, dict):
                return self._jsonrpc_error(
                    req_id,
                    JSONRPC_ERR_HOSTILE_ARGUMENTS,
                    "TrajectoryGate rejected non-object tool arguments",
                )

            unicode_hits = _scan_arguments_for_covert_unicode(arguments)
            if unicode_hits:
                self._record(
                    "TOOL_CALL_AIRLOCK_BLOCKED",
                    f"Covert Unicode smuggling detected in tool arguments: {unicode_hits}",
                    tool_name=tool_name,
                )
                return self._jsonrpc_error(
                    req_id,
                    JSONRPC_ERR_HOSTILE_ARGUMENTS,
                    "TrajectoryGate blocked covert Unicode smuggling in tool arguments",
                    {"findings": unicode_hits},
                )

            try:
                compute_parameter_digest(arguments)
            except ValueError as exc:
                self._record(
                    "TOOL_CALL_AIRLOCK_BLOCKED",
                    f"Rejected non-canonical tool arguments: {exc}",
                    tool_name=tool_name,
                )
                return self._jsonrpc_error(
                    req_id,
                    JSONRPC_ERR_HOSTILE_ARGUMENTS,
                    f"TrajectoryGate rejected non-canonical tool arguments: {exc}",
                )

            if tool_name in self._tier3_tools:
                allowed, reason, digest = self._authorize_tier3(tool_name, arguments)
                if not allowed:
                    return self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_TIER3_BLOCKED,
                        f"TrajectoryGate TIER_3 commit blocked: {reason}",
                        {
                            "server_id": self._server_id,
                            "tool_name": tool_name,
                            "parameter_digest": digest,
                        },
                    )
            else:
                self._record(
                    "TOOL_CALL_ALLOWED",
                    "Non-TIER_3 tool call passed airlock & quarantine checks",
                    tool_name=tool_name,
                )

        # Forward to upstream MCP server
        _send_jsonrpc(self._proc.stdin, msg)
        upstream_resp = self._reader.read_json_response(req_id, timeout_sec=self._timeout_sec)

        # Enforce live cryptographic manifest verification on every `tools/list` response!
        if method == "tools/list" and "result" in upstream_resp:
            raw_result = upstream_resp.get("result")
            raw_tools = raw_result.get("tools") if isinstance(raw_result, dict) else None
            if not isinstance(raw_tools, list):
                self._quarantined = True
                self._quarantine_reason = "Upstream tools/list returned malformed non-list payload"
                self._record("RUG_PULL_BLOCKED", self._quarantine_reason)
                return self._jsonrpc_error(
                    req_id,
                    JSONRPC_ERR_MANIFEST_RUG_PULL,
                    self._quarantine_reason,
                )

            _, findings, live_digest = _parse_tools_list_payload(self._server_id, raw_tools)
            if not hmac.compare_digest(live_digest, self._expected_tools_sha256):
                findings.insert(0, "manifest_digest_mismatch_rug_pull")

            if findings:
                self._quarantined = True
                self._quarantine_reason = "; ".join(findings)
                self._record(
                    "RUG_PULL_BLOCKED",
                    f"Blocked live MCP manifest drift/shadowing: {findings}",
                    digest=live_digest,
                )
                return self._jsonrpc_error(
                    req_id,
                    JSONRPC_ERR_MANIFEST_RUG_PULL,
                    "TrajectoryGate blocked MCP manifest rug-pull or unsafe tool descriptor",
                    {
                        "server_id": self._server_id,
                        "expected_sha256": self._expected_tools_sha256,
                        "actual_sha256": live_digest,
                        "findings": findings,
                    },
                )

            self._record(
                "TOOLS_LIST_VERIFIED",
                f"Live tools/list matched pinned mcp.lock SHA-256 ({len(raw_tools)} tools)",
                digest=live_digest,
            )

        return upstream_resp

    def serve_streams(self, client_in: TextIO, client_out: TextIO) -> None:
        """Run a transparent stdio JSON-RPC 2.0 proxy loop over `client_in` / `client_out`."""
        with self:
            for line in client_in:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    msg = _parse_strict_json(stripped)
                except (json.JSONDecodeError, ValueError):
                    err = self._jsonrpc_error(None, -32700, "Parse error: invalid JSON")
                    _send_jsonrpc(client_out, err)
                    continue
                if not isinstance(msg, dict):
                    err = self._jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")
                    _send_jsonrpc(client_out, err)
                    continue
                resp = self.handle_message(msg)
                if resp is not None:
                    _send_jsonrpc(client_out, resp)
