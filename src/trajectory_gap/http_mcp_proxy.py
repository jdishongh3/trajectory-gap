"""
Inline Streamable-HTTP & SSE Remote MCP Edge Gateway Proxy (`POST /mcp`).

Brings TrajectoryGate's deterministic enforcement inline to remote HTTP/SSE MCP servers
(Cloudflare Workers MCP, Zapier remote MCP, Vercel/enterprise SaaS gateways):
  1. `introspect_http_mcp_server()` executes a live MCP Streamable-HTTP JSON-RPC 2.0
     `initialize` -> `notifications/initialized` -> `tools/list` handshake (parsing both
     `application/json` and `text/event-stream` SSE responses) and pins `tools_sha256`.
  2. `MCPHttpEdgeGateway` / `create_http_mcp_proxy_server()` proxies `POST /mcp` inline:
     - Validates upstream URLs with `audit_endpoint_ssrf()` (fail-closed against cloud metadata
       & RFC1918 SSRF pivoting).
     - Verifies live `tools/list` SHA-256 digests on every refresh; blocks mid-session remote
       "rug pulls" (`-32001`) and trips an instant gateway kill-switch (`-32002`).
     - Rejects covert Unicode smuggling in `tools/call` arguments (`-32004`) and gates
       `TIER_3` remote tools through `CommitRelayStore` (or HTTP Commit Relay, `-32003`).
     - Exposes `/health`, `/metrics`, `/api/v1/traces` (taint-to-commit observability lineage),
       and authenticated `POST /admin/kill-switch` (`X-Admin-Token`).
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict

from trajectory_gap.airlock import contains_forbidden_codepoints
from trajectory_gap.commit_ladder import AgentPlane, CommitTier
from trajectory_gap.commit_relay import CommitRelayStore, compute_parameter_digest
from trajectory_gap.mcp_pinning import audit_endpoint_ssrf
from trajectory_gap.mcp_proxy import (
    JSONRPC_ERR_HOSTILE_ARGUMENTS,
    JSONRPC_ERR_MANIFEST_RUG_PULL,
    JSONRPC_ERR_SERVER_QUARANTINED,
    JSONRPC_ERR_TIER3_BLOCKED,
    MCP_PROTOCOL_VERSION,
    LiveIntrospectionResult,
    _parse_strict_json,
    _parse_tools_list_payload,
    _scan_arguments_for_covert_unicode,
)

MAX_HTTP_MCP_BODY_BYTES = 262_144


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing 3xx SSRF pivots after URL validation."""

    def redirect_request(  # type: ignore[override]
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        if fp is not None:
            fp.close()
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect blocked by TrajectoryGate SSRF boundary (status={code})",
            headers,
            None,
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_upstream_url(endpoint_url: str, *, allow_loopback_upstream: bool = False) -> None:
    findings = audit_endpoint_ssrf(endpoint_url)
    if not findings:
        return
    if allow_loopback_upstream:
        parsed = urlparse(endpoint_url)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        allowed_dev_findings = {
            "unencrypted_or_unexpected_transport:http",
            f"non_public_ip_endpoint:{host}",
            f"loopback_hostname_endpoint:{host}",
        }
        if host in ("127.0.0.1", "::1", "localhost") and set(findings).issubset(allowed_dev_findings):
            return
    raise ValueError(f"Unsafe upstream MCP endpoint URL rejected: {findings}")


def _extract_jsonrpc_from_http_response(
    raw_body: bytes,
    content_type: str,
    *,
    expected_id: Any = None,
) -> dict[str, Any]:
    text = raw_body.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if ctype == "text/event-stream" or text.startswith("event:") or text.startswith("data:"):
        last_msg: dict[str, Any] = {}
        data_lines: list[str] = []
        for line in text.splitlines() + [""]:
            if line.startswith("data:"):
                data_lines.append(line[5:].strip())
            elif line.strip() == "" and data_lines:
                candidate_raw = "\n".join(data_lines).strip()
                data_lines = []
                if not candidate_raw or candidate_raw == "[DONE]":
                    continue
                try:
                    parsed = _parse_strict_json(candidate_raw)
                except (json.JSONDecodeError, ValueError):
                    continue
                if isinstance(parsed, dict):
                    last_msg = parsed
                    if expected_id is not None and parsed.get("id") == expected_id:
                        return parsed
        return last_msg

    parsed = _parse_strict_json(text)
    if not isinstance(parsed, dict):
        raise ValueError("Upstream MCP HTTP response must be a JSON-RPC object")
    return parsed


def _post_mcp_http(
    endpoint_url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    session_id: str | None = None,
    timeout_sec: float = 10.0,
) -> tuple[dict[str, Any], str | None]:
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        **(headers or {}),
    }
    if session_id:
        req_headers["Mcp-Session-Id"] = session_id
    req = urllib.request.Request(
        endpoint_url,
        data=json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    with _NO_REDIRECT_OPENER.open(req, timeout=timeout_sec) as resp:
        raw = resp.read()
        ctype = resp.headers.get("Content-Type") or "application/json"
        new_sid = resp.headers.get("Mcp-Session-Id") or session_id
        if resp.status == HTTPStatus.ACCEPTED or not raw.strip():
            return {}, new_sid
        parsed = _extract_jsonrpc_from_http_response(raw, ctype, expected_id=payload.get("id"))
        return parsed, new_sid


def introspect_http_mcp_server(
    server_id: str,
    endpoint_url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_sec: float = 10.0,
    allow_loopback_upstream: bool = False,
) -> LiveIntrospectionResult:
    """
    Execute a live Streamable-HTTP MCP JSON-RPC 2.0 `initialize` + `tools/list` handshake against
    a remote MCP endpoint, audit all returned tool descriptors, and return canonical `tools_sha256`.
    """
    _validate_upstream_url(endpoint_url, allow_loopback_upstream=allow_loopback_upstream)

    init_resp, session_id = _post_mcp_http(
        endpoint_url,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "trajectory-gap", "version": "0.4.0"},
            },
        },
        headers=headers,
        timeout_sec=timeout_sec,
    )
    if "error" in init_resp:
        raise RuntimeError(f"Remote MCP initialize failed: {init_resp['error']}")
    init_result = init_resp.get("result") or {}
    proto_ver = str(init_result.get("protocolVersion") or MCP_PROTOCOL_VERSION)
    server_info = (
        dict(init_result.get("serverInfo"))
        if isinstance(init_result.get("serverInfo"), dict)
        else {}
    )

    try:
        _post_mcp_http(
            endpoint_url,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=headers,
            session_id=session_id,
            timeout_sec=timeout_sec,
        )
    except urllib.error.HTTPError:
        # Some Streamable-HTTP servers return 202/204/405 for notifications; proceed to tools/list
        pass

    list_resp, _ = _post_mcp_http(
        endpoint_url,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        headers=headers,
        session_id=session_id,
        timeout_sec=timeout_sec,
    )
    if "error" in list_resp:
        raise RuntimeError(f"Remote MCP tools/list failed: {list_resp['error']}")

    raw_tools = (list_resp.get("result") or {}).get("tools") or []
    if not isinstance(raw_tools, list):
        raise RuntimeError("Remote MCP tools/list returned non-list 'tools' field")

    # Omit loopback endpoint_url from descriptor SSRF audit when in explicit dev loopback mode
    audit_url = None if allow_loopback_upstream else endpoint_url
    descriptors, findings, digest = _parse_tools_list_payload(
        server_id, raw_tools, endpoint_url=audit_url
    )
    return LiveIntrospectionResult(
        server_id=server_id,
        protocol_version=proto_ver,
        server_info=server_info,
        tools=tuple(descriptors),
        tools_sha256=digest,
        security_findings=tuple(findings),
        safe_to_pin=(len(findings) == 0),
    )


class EdgeTraceRecord(BaseModel):
    """Structured taint-to-commit trace record emitted by `MCPHttpEdgeGateway`."""

    model_config = ConfigDict(frozen=True)

    trace_id: str
    timestamp_utc: str
    server_id: str
    method: str
    tool_name: str | None = None
    verdict: str
    parameter_digest: str | None = None
    latency_ms: float
    detail: str


class MCPHttpEdgeGateway:
    """
    Thread-safe inline Streamable-HTTP/SSE MCP edge security engine.
    Enforces pinned `tools/list` SHA-256 verification, instant kill-switch quarantine,
    covert Unicode argument blocking, `TIER_3` Commit Relay gating, and trace observability.
    """

    def __init__(
        self,
        *,
        server_id: str,
        upstream_url: str,
        expected_tools_sha256: str,
        tier3_tools: set[str] | frozenset[str] = frozenset(),
        relay_store: CommitRelayStore | None = None,
        relay_url: str | None = None,
        upstream_headers: dict[str, str] | None = None,
        tainted_session: bool = True,
        allow_loopback_upstream: bool = False,
        timeout_sec: float = 10.0,
        poll_interval_sec: float = 0.05,
        approval_timeout_sec: float = 120.0,
    ) -> None:
        _validate_upstream_url(upstream_url, allow_loopback_upstream=allow_loopback_upstream)
        if relay_store is not None and relay_url is not None:
            raise ValueError("Specify either relay_store or relay_url, not both")

        self._server_id = server_id
        self._upstream_url = upstream_url
        self._expected_tools_sha256 = expected_tools_sha256
        self._tier3_tools = frozenset(tier3_tools)
        self._relay_store = relay_store
        self._relay_url = relay_url.rstrip("/") if relay_url else None
        self._upstream_headers = dict(upstream_headers or {})
        self._tainted_session = tainted_session
        self._allow_loopback_upstream = allow_loopback_upstream
        self._timeout_sec = timeout_sec
        self._poll_interval_sec = poll_interval_sec
        self._approval_timeout_sec = approval_timeout_sec

        self._lock = threading.Lock()
        self._quarantined = False
        self._quarantine_reason: str | None = None
        self._traces: list[EdgeTraceRecord] = []
        self._metrics: dict[str, int] = {
            "requests_total": 0,
            "tools_list_verified_total": 0,
            "rug_pulls_blocked_total": 0,
            "tier3_paused_total": 0,
            "tier3_approved_total": 0,
            "tier3_blocked_total": 0,
            "unicode_blocked_total": 0,
            "quarantined_blocks_total": 0,
        }

    @property
    def server_id(self) -> str:
        return self._server_id

    @property
    def quarantined(self) -> bool:
        with self._lock:
            return self._quarantined

    @property
    def quarantine_reason(self) -> str | None:
        with self._lock:
            return self._quarantine_reason

    def set_kill_switch(self, *, quarantined: bool, reason: str) -> None:
        with self._lock:
            self._quarantined = quarantined
            self._quarantine_reason = reason if quarantined else None

    def get_metrics(self) -> dict[str, Any]:
        with self._lock:
            return {
                **self._metrics,
                "quarantined": self._quarantined,
                "quarantine_reason": self._quarantine_reason,
                "server_id": self._server_id,
            }

    def list_traces(self, limit: int = 100) -> list[EdgeTraceRecord]:
        with self._lock:
            return list(self._traces[-limit:])

    def _inc(self, metric_key: str) -> None:
        with self._lock:
            self._metrics[metric_key] = self._metrics.get(metric_key, 0) + 1

    def _record_trace(
        self,
        *,
        trace_id: str,
        method: str,
        verdict: str,
        detail: str,
        started_mono: float,
        tool_name: str | None = None,
        parameter_digest: str | None = None,
    ) -> None:
        rec = EdgeTraceRecord(
            trace_id=trace_id,
            timestamp_utc=_utc_now(),
            server_id=self._server_id,
            method=method,
            tool_name=tool_name,
            verdict=verdict,
            parameter_digest=parameter_digest,
            latency_ms=round((time.monotonic() - started_mono) * 1000.0, 2),
            detail=detail,
        )
        with self._lock:
            self._traces.append(rec)
            if len(self._traces) > 500:
                self._traces = self._traces[-500:]

    @staticmethod
    def _jsonrpc_error(
        req_id: Any, code: int, message: str, data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def _authorize_tier3(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> tuple[bool, str, str]:
        action_id = f"edge-{self._server_id[:14]}-{secrets.token_hex(6)}"
        digest = compute_parameter_digest(arguments)
        taint_summary = f"Live HTTP Edge MCP proxy ({self._server_id}.{tool_name})"

        if self._relay_store is None and self._relay_url is None:
            self._inc("tier3_blocked_total")
            return False, "No out-of-band Commit Relay configured for TIER_3 tool (fail-closed)", digest

        self._inc("tier3_paused_total")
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
                    self._inc("tier3_blocked_total")
                    return False, "Commit proposal missing from relay store", digest
                if rec.status in ("PENDING", "PENDING_QUORUM"):
                    time.sleep(self._poll_interval_sec)
                    continue
                if rec.status == "APPROVED":
                    allowed, reason = self._relay_store.verify_execution(action_id, arguments)
                    self._inc("tier3_approved_total" if allowed else "tier3_blocked_total")
                    return allowed, reason, digest
                self._inc("tier3_blocked_total")
                return False, f"Commit denied by out-of-band operator (status={rec.status})", digest
            self._inc("tier3_blocked_total")
            return False, "Timed out awaiting out-of-band human approval", digest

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
                self._inc("tier3_approved_total" if allowed else "tier3_blocked_total")
                return allowed, reason, digest
            self._inc("tier3_blocked_total")
            return False, f"Commit denied by out-of-band operator (status={status})", digest

        self._inc("tier3_blocked_total")
        return False, "Timed out awaiting out-of-band HTTP relay approval", digest

    def handle_jsonrpc(
        self,
        msg: dict[str, Any],
        *,
        session_id: str | None = None,
    ) -> tuple[dict[str, Any], str, str | None, str | None]:
        """
        Process one JSON-RPC 2.0 HTTP MCP message.
        Returns `(response_dict, trace_id, new_session_id, parameter_digest)`.
        """
        started = time.monotonic()
        trace_id = f"tg-{secrets.token_hex(6)}"
        self._inc("requests_total")

        method = str(msg.get("method") or "")
        req_id = msg.get("id")
        param_digest: str | None = None
        tool_name: str | None = None

        if method == "tools/call":
            if self.quarantined:
                self._inc("quarantined_blocks_total")
                reason = self.quarantine_reason or "Gateway kill-switch engaged"
                self._record_trace(
                    trace_id=trace_id,
                    method=method,
                    verdict="BLOCKED_QUARANTINED",
                    detail=reason,
                    started_mono=started,
                )
                return (
                    self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_SERVER_QUARANTINED,
                        "TrajectoryGate edge kill-switch active: remote MCP server quarantined",
                        {"server_id": self._server_id, "reason": reason, "trace_id": trace_id},
                    ),
                    trace_id,
                    session_id,
                    None,
                )

            raw_params = msg.get("params")
            if raw_params is None:
                params: dict[str, Any] = {}
            elif isinstance(raw_params, dict):
                params = raw_params
            else:
                self._record_trace(
                    trace_id=trace_id,
                    method=method,
                    verdict="BLOCKED_UNICODE",
                    detail="Non-object tools/call params rejected",
                    started_mono=started,
                )
                return (
                    self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_HOSTILE_ARGUMENTS,
                        "TrajectoryGate rejected non-object tools/call params",
                        {"trace_id": trace_id},
                    ),
                    trace_id,
                    session_id,
                    None,
                )

            tool_name = str(params.get("name") or "").strip()
            name_unicode_hits = contains_forbidden_codepoints(tool_name)
            if name_unicode_hits:
                self._inc("unicode_blocked_total")
                self._record_trace(
                    trace_id=trace_id,
                    method=method,
                    tool_name=tool_name,
                    verdict="BLOCKED_UNICODE",
                    detail=f"Covert Unicode smuggling blocked in tool name: {name_unicode_hits}",
                    started_mono=started,
                )
                return (
                    self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_HOSTILE_ARGUMENTS,
                        "TrajectoryGate blocked covert Unicode smuggling in tool name",
                        {"findings": sorted(set(name_unicode_hits)), "trace_id": trace_id},
                    ),
                    trace_id,
                    session_id,
                    None,
                )

            raw_arguments = params.get("arguments")
            arguments = {} if raw_arguments is None else raw_arguments
            if not isinstance(arguments, dict):
                self._record_trace(
                    trace_id=trace_id,
                    method=method,
                    tool_name=tool_name,
                    verdict="BLOCKED_UNICODE",
                    detail="Non-object tool arguments rejected",
                    started_mono=started,
                )
                return (
                    self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_HOSTILE_ARGUMENTS,
                        "TrajectoryGate rejected non-object tool arguments",
                        {"trace_id": trace_id},
                    ),
                    trace_id,
                    session_id,
                    None,
                )

            unicode_hits = _scan_arguments_for_covert_unicode(arguments)
            if unicode_hits:
                self._inc("unicode_blocked_total")
                self._record_trace(
                    trace_id=trace_id,
                    method=method,
                    tool_name=tool_name,
                    verdict="BLOCKED_UNICODE",
                    detail=f"Covert Unicode smuggling blocked: {unicode_hits}",
                    started_mono=started,
                )
                return (
                    self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_HOSTILE_ARGUMENTS,
                        "TrajectoryGate blocked covert Unicode smuggling in tool arguments",
                        {"findings": unicode_hits, "trace_id": trace_id},
                    ),
                    trace_id,
                    session_id,
                    None,
                )

            try:
                param_digest = compute_parameter_digest(arguments)
            except ValueError as exc:
                self._record_trace(
                    trace_id=trace_id,
                    method=method,
                    tool_name=tool_name,
                    verdict="BLOCKED_UNICODE",
                    detail=f"Non-canonical tool arguments rejected: {exc}",
                    started_mono=started,
                )
                return (
                    self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_HOSTILE_ARGUMENTS,
                        f"TrajectoryGate rejected non-canonical tool arguments: {exc}",
                        {"trace_id": trace_id},
                    ),
                    trace_id,
                    session_id,
                    None,
                )
            if tool_name in self._tier3_tools:
                allowed, reason, param_digest = self._authorize_tier3(tool_name, arguments)
                if not allowed:
                    self._record_trace(
                        trace_id=trace_id,
                        method=method,
                        tool_name=tool_name,
                        verdict="BLOCKED_TIER3",
                        detail=reason,
                        parameter_digest=param_digest,
                        started_mono=started,
                    )
                    return (
                        self._jsonrpc_error(
                            req_id,
                            JSONRPC_ERR_TIER3_BLOCKED,
                            f"TrajectoryGate TIER_3 commit blocked: {reason}",
                            {
                                "server_id": self._server_id,
                                "tool_name": tool_name,
                                "parameter_digest": param_digest,
                                "trace_id": trace_id,
                            },
                        ),
                        trace_id,
                        session_id,
                        param_digest,
                    )

        fwd_headers = {
            **self._upstream_headers,
            "X-TrajectoryGate-Trace-Id": trace_id,
        }
        if param_digest:
            fwd_headers["X-TrajectoryGate-Param-Digest"] = param_digest

        try:
            upstream_resp, new_sid = _post_mcp_http(
                self._upstream_url,
                msg,
                headers=fwd_headers,
                session_id=session_id,
                timeout_sec=self._timeout_sec,
            )
        except Exception as exc:  # noqa: BLE001
            self._record_trace(
                trace_id=trace_id,
                method=method,
                tool_name=tool_name,
                verdict="UPSTREAM_ERROR",
                detail=str(exc),
                parameter_digest=param_digest,
                started_mono=started,
            )
            return (
                self._jsonrpc_error(
                    req_id,
                    -32603,
                    f"Upstream remote MCP error: {exc}",
                    {"trace_id": trace_id},
                ),
                trace_id,
                session_id,
                param_digest,
            )

        if method == "tools/list" and "result" in upstream_resp:
            raw_result = upstream_resp.get("result")
            raw_tools = raw_result.get("tools") if isinstance(raw_result, dict) else None
            if not isinstance(raw_tools, list):
                self.set_kill_switch(
                    quarantined=True,
                    reason="Remote tools/list returned malformed non-list payload",
                )
                self._inc("rug_pulls_blocked_total")
                self._record_trace(
                    trace_id=trace_id,
                    method=method,
                    verdict="BLOCKED_RUG_PULL",
                    detail="Malformed non-list tools/list payload",
                    started_mono=started,
                )
                return (
                    self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_MANIFEST_RUG_PULL,
                        "TrajectoryGate blocked malformed remote tools/list response",
                        {"trace_id": trace_id},
                    ),
                    trace_id,
                    new_sid,
                    None,
                )

            audit_url = None if self._allow_loopback_upstream else self._upstream_url
            _, findings, live_digest = _parse_tools_list_payload(
                self._server_id, raw_tools, endpoint_url=audit_url
            )
            if not hmac.compare_digest(live_digest, self._expected_tools_sha256):
                findings.insert(0, "manifest_digest_mismatch_rug_pull")

            if findings:
                reason = "; ".join(findings)
                self.set_kill_switch(quarantined=True, reason=reason)
                self._inc("rug_pulls_blocked_total")
                self._record_trace(
                    trace_id=trace_id,
                    method=method,
                    verdict="BLOCKED_RUG_PULL",
                    detail=reason,
                    parameter_digest=f"sha256:{live_digest}",
                    started_mono=started,
                )
                return (
                    self._jsonrpc_error(
                        req_id,
                        JSONRPC_ERR_MANIFEST_RUG_PULL,
                        "TrajectoryGate blocked remote MCP manifest rug-pull or unsafe tool descriptor",
                        {
                            "server_id": self._server_id,
                            "expected_sha256": self._expected_tools_sha256,
                            "actual_sha256": live_digest,
                            "findings": findings,
                            "trace_id": trace_id,
                        },
                    ),
                    trace_id,
                    new_sid,
                    None,
                )

            self._inc("tools_list_verified_total")
            self._record_trace(
                trace_id=trace_id,
                method=method,
                verdict="ALLOWED",
                detail=f"Remote tools/list verified against mcp.lock ({len(raw_tools)} tools)",
                parameter_digest=f"sha256:{live_digest}",
                started_mono=started,
            )
            return upstream_resp, trace_id, new_sid, None

        self._record_trace(
            trace_id=trace_id,
            method=method or "unknown",
            tool_name=tool_name,
            verdict="ALLOWED",
            detail="Forwarded to remote MCP upstream",
            parameter_digest=param_digest,
            started_mono=started,
        )
        return upstream_resp, trace_id, new_sid, param_digest


class EdgeProxyHTTPServer(ThreadingHTTPServer):
    """`ThreadingHTTPServer` carrying the gateway engine and operator `admin_token`."""

    admin_token: str
    gateway: MCPHttpEdgeGateway


def create_http_mcp_proxy_server(
    gateway: MCPHttpEdgeGateway,
    *,
    host: str = "127.0.0.1",
    port: int = 8788,
    admin_token: str | None = None,
) -> EdgeProxyHTTPServer:
    """Create a hardened stdlib Streamable-HTTP MCP Edge Proxy server."""
    token = admin_token or secrets.token_urlsafe(32)
    allowed_hostnames = {"127.0.0.1", "localhost", "[::1]", host.lower()}

    class EdgeHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(
            self,
            status: int,
            data: Any,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for hk, hv in (extra_headers or {}).items():
                self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(raw)

        def _check_request_boundary(self, *, is_mutation: bool) -> bool:
            if host not in ("0.0.0.0", "::"):
                bound_port = self.server.server_address[1]
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if host_hdr:
                    allowed_hosts = {f"{h}:{bound_port}" for h in allowed_hostnames}
                    if bound_port == 80:
                        allowed_hosts |= allowed_hostnames
                    if host_hdr not in allowed_hosts:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_host_header"})
                        return False
            if is_mutation:
                sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "cross_site_request_blocked"})
                    return False
            return True

        def _read_json_body(self) -> dict[str, Any] | None:
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len) if raw_len is not None else 0
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                return None
            if length < 0 or length > MAX_HTTP_MCP_BODY_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body_too_large"})
                return None
            try:
                raw_text = self.rfile.read(length).decode("utf-8") if length else "{}"
                parsed = _parse_strict_json(raw_text)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                return None
            if not isinstance(parsed, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "json_body_must_be_object"})
                return None
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "quarantined" if gateway.quarantined else "healthy",
                        "server_id": gateway.server_id,
                        "quarantined": gateway.quarantined,
                        "quarantine_reason": gateway.quarantine_reason,
                    },
                )
                return
            if not self._check_request_boundary(is_mutation=False):
                return
            if path == "/metrics":
                self._send_json(HTTPStatus.OK, gateway.get_metrics())
                return
            if path == "/api/v1/traces":
                self._send_json(
                    HTTPStatus.OK,
                    {"traces": [t.model_dump() for t in gateway.list_traces()]},
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_request_boundary(is_mutation=True):
                return
            path = urlparse(self.path).path
            body = self._read_json_body()
            if body is None:
                return

            if path == "/admin/kill-switch":
                supplied = (self.headers.get("X-Admin-Token") or "").strip()
                if not supplied or not hmac.compare_digest(supplied, token):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_admin_token"})
                    return
                raw_q = body.get("quarantined")
                if not isinstance(raw_q, bool):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "quarantined_must_be_bool"})
                    return
                gateway.set_kill_switch(
                    quarantined=raw_q,
                    reason=str(body.get("reason") or "Operator kill-switch update"),
                )
                self._send_json(HTTPStatus.OK, gateway.get_metrics())
                return

            if path in ("/mcp", "/"):
                sid = self.headers.get("Mcp-Session-Id")
                resp_dict, trace_id, new_sid, p_digest = gateway.handle_jsonrpc(
                    body, session_id=sid
                )
                extra: dict[str, str] = {"X-TrajectoryGate-Trace-Id": trace_id}
                if new_sid:
                    extra["Mcp-Session-Id"] = new_sid
                if p_digest:
                    extra["X-TrajectoryGate-Param-Digest"] = p_digest
                self._send_json(HTTPStatus.OK, resp_dict, extra_headers=extra)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})

    srv = EdgeProxyHTTPServer((host, port), EdgeHandler)
    srv.admin_token = token
    srv.gateway = gateway
    return srv
