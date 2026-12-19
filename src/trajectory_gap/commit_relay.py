"""
TrajectoryGate Out-of-Band `TIER_3` Commit Authority Server & Slack Block-Kit Relay.

Intercepts high-risk `TIER_3_IRREVERSIBLE_COMMIT` agent tool calls (wire payouts, production
deployments, destructive SQL, external emails), presents the exact parameter digest and Context
Plane taint lineage in a dark-mode operator console (`GET /console`) + optional Slack webhook,
and mints single-use, parameter-bound HMAC-SHA256 HITL tokens only upon explicit human authorization.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import html
import json
import re
import secrets
import threading
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap.commit_ladder import (
    AgentPlane,
    CommitLadderGate,
    CommitTier,
    ContextProvenance,
    ProposedAction,
)
from trajectory_gap.mcp_pinning import audit_endpoint_ssrf

_ACTION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{4,64}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PROPOSAL_ROUTE_RE = re.compile(r"^/api/v1/proposals/([^/]+)$")
_ACTION_ROUTE_RE = re.compile(r"^/api/v1/proposals/([^/]+)/(decide|verify)$")
MAX_BODY_BYTES = 65_536


def _validate_canonical_json_value(value: Any) -> None:
    if value is None or isinstance(value, (bool, int, float, str)):
        return
    if isinstance(value, list):
        for item in value:
            _validate_canonical_json_value(item)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(f"JSON object keys must be strings, got {type(k).__name__}")
            _validate_canonical_json_value(v)
        return
    raise ValueError(f"Unsupported non-JSON parameter type: {type(value).__name__}")


def _canonicalize_parameters(parameters: dict[str, Any]) -> tuple[dict[str, Any], str]:
    if not isinstance(parameters, dict):
        raise ValueError("parameters must be a JSON object (dict)")
    _validate_canonical_json_value(parameters)
    blob = json.dumps(parameters, sort_keys=True, separators=(",", ":"), allow_nan=False)
    snapshot = json.loads(blob)
    digest = "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()
    return snapshot, digest


def compute_parameter_digest(parameters: dict[str, Any]) -> str:
    """Compute a canonical SHA-256 digest binding exact tool arguments to a HITL token."""
    _, digest = _canonicalize_parameters(parameters)
    return digest


class PendingCommitRecord(BaseModel):
    """Immutable audit record of a paused Tier-2/Tier-3 agent commit awaiting human decision."""

    model_config = ConfigDict(frozen=True)

    action_id: str
    created_at_utc: str
    tool_name: str
    tier: CommitTier
    target_plane: AgentPlane
    parameters: dict[str, Any] = Field(default_factory=dict)
    parameter_digest: str
    tainted: bool = True
    taint_source_summary: str = "Untrusted Context Plane input"
    status: str = "PENDING"  # PENDING | APPROVED | REJECTED | EXECUTED
    reviewer: str | None = None
    decided_at_utc: str | None = None
    executed_at_utc: str | None = None
    approval_token: str | None = None
    decision_note: str = ""


class CommitRelayStore:
    """Thread-safe Commit Authority state store backed by `CommitLadderGate`."""

    def __init__(
        self,
        *,
        signing_key: bytes,
        slack_webhook_url: str | None = None,
    ) -> None:
        self._gate = CommitLadderGate(signing_key=signing_key)
        if slack_webhook_url:
            ssrf_issues = audit_endpoint_ssrf(slack_webhook_url)
            parsed = urlparse(slack_webhook_url)
            if parsed.scheme.lower() != "https" or ssrf_issues:
                raise ValueError(f"Unsafe slack_webhook_url rejected: {ssrf_issues or parsed.scheme}")
        self._slack_webhook_url = slack_webhook_url
        self._lock = threading.Lock()
        self._records: dict[str, PendingCommitRecord] = {}

    @property
    def gate(self) -> CommitLadderGate:
        return self._gate

    def submit_proposal(
        self,
        *,
        action_id: str,
        tool_name: str,
        parameters: dict[str, Any],
        tier: CommitTier = CommitTier.TIER_3_IRREVERSIBLE_COMMIT,
        target_plane: AgentPlane = AgentPlane.EXECUTION,
        tainted: bool = True,
        taint_source_summary: str = "Inbound external context",
    ) -> PendingCommitRecord:
        if not isinstance(action_id, str) or not _ACTION_ID_RE.fullmatch(action_id):
            raise ValueError("action_id must match ^[A-Za-z0-9._-]{4,64}$")
        if not isinstance(tool_name, str) or not _TOOL_NAME_RE.fullmatch(tool_name):
            raise ValueError("tool_name must match ^[A-Za-z0-9_.-]{1,64}$")

        snapshot, digest = _canonicalize_parameters(parameters)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec = PendingCommitRecord(
            action_id=action_id,
            created_at_utc=now,
            tool_name=tool_name,
            tier=tier,
            target_plane=target_plane,
            parameters=snapshot,
            parameter_digest=digest,
            tainted=bool(tainted),
            taint_source_summary=str(taint_source_summary),
        )
        with self._lock:
            if action_id in self._records:
                raise FileExistsError(
                    f"Duplicate action_id cannot overwrite existing audit record: {action_id}"
                )
            self._records[action_id] = rec

        if self._slack_webhook_url:
            self._notify_slack(rec)
        return copy.deepcopy(rec)

    def decide(
        self,
        action_id: str,
        *,
        approve: bool,
        reviewer: str = "security-operator",
        note: str = "",
        expected_parameter_digest: str | None = None,
    ) -> PendingCommitRecord:
        with self._lock:
            if action_id not in self._records:
                raise KeyError(f"Unknown action_id: {action_id}")
            existing = self._records[action_id]
            if expected_parameter_digest is not None and not hmac.compare_digest(
                expected_parameter_digest, existing.parameter_digest
            ):
                raise ValueError("Parameter digest mismatch during operator decision")
            if existing.status != "PENDING":
                return copy.deepcopy(existing)

            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            token = (
                self._gate.mint_hitl_token(
                    existing.action_id,
                    existing.tool_name,
                    existing.parameter_digest,
                    tier=existing.tier,
                    target_plane=existing.target_plane,
                )
                if approve
                else None
            )
            updated = existing.model_copy(
                update={
                    "status": "APPROVED" if approve else "REJECTED",
                    "reviewer": reviewer,
                    "decided_at_utc": now,
                    "approval_token": token,
                    "decision_note": note
                    or ("Parameter-bound HMAC minted" if approve else "Quarantined by operator"),
                }
            )
            self._records[action_id] = updated
            return copy.deepcopy(updated)

    def verify_execution(
        self,
        action_id: str,
        live_parameters: dict[str, Any],
    ) -> tuple[bool, str]:
        """
        Atomically verify that an approved action's live execution arguments match the exact
        `parameter_digest` approved out-of-band (defeating TOCTOU swaps) and transition the
        record to `EXECUTED` so the HITL token cannot be replayed.
        """
        try:
            live_digest = compute_parameter_digest(live_parameters)
        except ValueError as exc:
            return False, f"Invalid live execution parameters: {exc}"

        with self._lock:
            rec = self._records.get(action_id)
            if rec is None:
                return False, "Action ID not registered in Commit Relay"
            if rec.status == "EXECUTED":
                return False, "Approved commit already executed (single-use replay blocked)"
            if rec.status != "APPROVED" or not rec.approval_token:
                return False, f"Commit not approved (status={rec.status})"
            if not hmac.compare_digest(live_digest, rec.parameter_digest):
                return False, "TOCTOU parameter digest mismatch against approved proposal"

            proposed = ProposedAction(
                action_id=rec.action_id,
                target_plane=rec.target_plane,
                tier=rec.tier,
                tool_name=rec.tool_name,
                parameter_digest=live_digest,
                approval_token=rec.approval_token,
            )
            prov = ContextProvenance(
                source_plane=AgentPlane.CONTEXT if rec.tainted else AgentPlane.CONTROL,
                tainted=rec.tainted,
            )
            verdict = self._gate.evaluate(proposed, prov)
            if verdict.allowed:
                now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                self._records[action_id] = rec.model_copy(
                    update={"status": "EXECUTED", "executed_at_utc": now}
                )
            return verdict.allowed, verdict.reason

    def get(self, action_id: str) -> PendingCommitRecord | None:
        with self._lock:
            rec = self._records.get(action_id)
            return copy.deepcopy(rec) if rec is not None else None

    def list_all(self) -> list[PendingCommitRecord]:
        with self._lock:
            return [copy.deepcopy(r) for r in self._records.values()]

    def _notify_slack(self, rec: PendingCommitRecord) -> None:
        safe_params = json.dumps(rec.parameters, indent=2).replace("```", "` ` `")
        payload = {
            "text": f"[TrajectoryGate] TIER_3 Commit Paused: {rec.tool_name} ({rec.action_id})",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"TrajectoryGate Commit Hold: {rec.tool_name}",
                    },
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*Action ID:* `{rec.action_id}`\n"
                            f"*Taint Status:* `{'TAINTED_CONTEXT' if rec.tainted else 'CLEAN_CONTROL'}`\n"
                            f"*Lineage:* {rec.taint_source_summary}\n"
                            f"*Digest:* `{rec.parameter_digest[:32]}...`\n"
                            f"```{safe_params}```"
                        ),
                    },
                },
            ],
        }
        try:
            req = urllib.request.Request(
                str(self._slack_webhook_url),
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=5).close()
        except Exception:
            pass


def render_console_html(
    records: list[PendingCommitRecord],
    *,
    csrf_token: str = "",
    script_nonce: str = "",
) -> str:
    cards: list[str] = []
    for rec in reversed(records):
        if rec.status == "PENDING":
            badge_color = "#f59e0b"
        elif rec.status == "APPROVED":
            badge_color = "#10b981"
        elif rec.status == "EXECUTED":
            badge_color = "#38bdf8"
        else:
            badge_color = "#ef4444"

        taint_badge = (
            '<span class="pill pill-danger">TAINTED: CONTEXT_PLANE &rarr; EXECUTION_PLANE</span>'
            if rec.tainted
            else '<span class="pill pill-ok">CONTROL_PLANE VERIFIED</span>'
        )
        params_pretty = html.escape(json.dumps(rec.parameters, indent=2))
        safe_id = html.escape(rec.action_id, quote=True)
        safe_digest = html.escape(rec.parameter_digest, quote=True)

        if rec.status == "PENDING":
            controls_html = f"""
            <div class="actions">
              <button type="button" class="btn-approve" data-action-id="{safe_id}" data-digest="{safe_digest}" data-approve="true">
                Approve &amp; Mint Parameter-Bound HMAC
              </button>
              <button type="button" class="btn-reject" data-action-id="{safe_id}" data-digest="{safe_digest}" data-approve="false">
                Block &amp; Quarantine Commit
              </button>
            </div>
            """
        else:
            tok_preview = (
                f"<code>{html.escape((rec.approval_token or '')[:28])}...</code>"
                if rec.approval_token
                else "<em>None (Blocked)</em>"
            )
            controls_html = (
                f'<div class="decision-meta">Decided by <strong>{html.escape(rec.reviewer or "")}</strong> '
                f'at {html.escape(rec.decided_at_utc or "")} &bull; Token: {tok_preview}</div>'
            )

        cards.append(
            f"""
            <article class="card">
              <div class="card-top">
                <div>
                  <span class="status-dot" style="background:{badge_color}"></span>
                  <strong>{html.escape(rec.tool_name)}</strong>
                  <span class="muted">({safe_id} &bull; Tier {int(rec.tier)})</span>
                </div>
                <span class="status-tag" style="border-color:{badge_color};color:{badge_color}">
                  {html.escape(rec.status)}
                </span>
              </div>
              <div class="taint-row">{taint_badge} <span class="muted">{html.escape(rec.taint_source_summary)}</span></div>
              <pre>{params_pretty}</pre>
              <div class="digest">Bound Digest: <code>{safe_digest}</code></div>
              {controls_html}
            </article>
            """
        )

    body_cards = (
        "\n".join(cards)
        if cards
        else '<p class="muted">No pending or historical Tier-3 commits yet.</p>'
    )
    safe_csrf_js = json.dumps(csrf_token).replace("</", "<\\/")
    nonce_attr = f' nonce="{html.escape(script_nonce, quote=True)}"' if script_nonce else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>TrajectoryGate — Out-of-Band Agentic Commit Authority</title>
  <style>
    body {{ margin:0; background:#0b0f17; color:#e6edf7; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
    .wrap {{ max-width:960px; margin:0 auto; padding:2.5rem 1.5rem; }}
    .eyebrow {{ font-family:monospace; font-size:0.78rem; color:#38bdf8; text-transform:uppercase; letter-spacing:0.08em; }}
    h1 {{ margin:0.35rem 0 0.4rem; font-size:1.75rem; }}
    .sub {{ color:#9aa8bf; margin-bottom:2rem; font-size:0.95rem; }}
    .card {{ background:#121926; border:1px solid #25324a; border-radius:12px; padding:1.35rem; margin-bottom:1.1rem; }}
    .card-top {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:0.75rem; }}
    .status-dot {{ display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:0.45rem; }}
    .status-tag {{ font-family:monospace; font-size:0.78rem; border:1px solid; padding:0.2rem 0.55rem; border-radius:999px; }}
    .taint-row {{ margin-bottom:0.75rem; font-size:0.86rem; display:flex; gap:0.65rem; align-items:center; flex-wrap:wrap; }}
    .pill {{ font-family:monospace; font-size:0.75rem; padding:0.2rem 0.55rem; border-radius:6px; }}
    .pill-danger {{ background:rgba(239,68,68,0.15); border:1px solid rgba(239,68,68,0.45); color:#fca5a5; }}
    .pill-ok {{ background:rgba(16,185,129,0.15); border:1px solid rgba(16,185,129,0.45); color:#6ee7b7; }}
    pre {{ background:#070a10; border:1px solid #25324a; border-radius:8px; padding:0.9rem; font-size:0.84rem; overflow-x:auto; color:#cbd5e1; }}
    .digest {{ font-family:monospace; font-size:0.78rem; color:#9aa8bf; margin-bottom:0.9rem; }}
    .actions {{ display:flex; gap:0.75rem; }}
    button {{ cursor:pointer; font-family:monospace; font-size:0.84rem; padding:0.55rem 1rem; border-radius:8px; border:1px solid; }}
    .btn-approve {{ background:rgba(16,185,129,0.18); border-color:#10b981; color:#6ee7b7; }}
    .btn-reject {{ background:rgba(239,68,68,0.18); border-color:#ef4444; color:#fca5a5; }}
    .muted {{ color:#9aa8bf; }}
    .decision-meta {{ font-size:0.85rem; color:#9aa8bf; }}
  </style>
</head>
<body>
  <main class="wrap">
    <div class="eyebrow">TrajectoryGate Enterprise Control Plane &bull; Out-of-Band HITL Relay</div>
    <h1>Agentic Tier-3 Commit Authority Console</h1>
    <p class="sub">Cryptographic parameter-bound step-up verification for irreversible MCP &amp; agent tool calls.</p>
    {body_cards}
  </main>
  <script{nonce_attr}>
    const CSRF_TOKEN = {safe_csrf_js};
    async function decide(actionId, approve, expectedDigest) {{
      await fetch('/api/v1/proposals/' + encodeURIComponent(actionId) + '/decide', {{
        method: 'POST',
        headers: {{
          'Content-Type': 'application/json',
          'X-CSRF-Token': CSRF_TOKEN
        }},
        body: JSON.stringify({{
          approve: approve,
          reviewer: 'ciso-console',
          expected_parameter_digest: expectedDigest
        }})
      }});
      window.location.reload();
    }}
    document.addEventListener('click', (ev) => {{
      const btn = ev.target.closest('button[data-action-id]');
      if (!btn) return;
      decide(btn.dataset.actionId, btn.dataset.approve === 'true', btn.dataset.digest);
    }});
  </script>
</body>
</html>"""


class RelayHTTPServer(ThreadingHTTPServer):
    """`ThreadingHTTPServer` carrying the out-of-band operator CSRF token."""

    operator_token: str


def create_relay_http_server(
    store: CommitRelayStore,
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    operator_token: str | None = None,
) -> RelayHTTPServer:
    """Create a hardened stdlib `RelayHTTPServer` serving `/console` and `/api/v1/proposals`."""
    token = operator_token or secrets.token_urlsafe(32)
    allowed_hostnames = {"127.0.0.1", "localhost", "[::1]", host.lower()}

    class RelayHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # quiet test/demo logs
            return

        def _write_common_headers(self) -> None:
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")

        def _send_json(self, status: int, data: Any) -> None:
            raw = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status)
            self._write_common_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _has_valid_operator_token(self) -> bool:
            supplied = (self.headers.get("X-CSRF-Token") or "").strip()
            return bool(supplied) and hmac.compare_digest(supplied, token)

        def _check_host_and_origin(self, *, is_mutation: bool) -> bool:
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
                origin = (self.headers.get("Origin") or "").strip().lower()
                if origin and host_hdr and origin != f"http://{host_hdr}":
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "cross_origin_request_blocked"})
                    return False
            return True

        def _read_json_object(self) -> dict[str, Any] | None:
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send_json(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "content_type_must_be_json"}
                )
                return None

            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len) if raw_len is not None else 0
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                return None
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body_too_large"})
                return None

            try:
                raw = self.rfile.read(length).decode("utf-8") if length else "{}"
                parsed = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                return None

            if not isinstance(parsed, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "json_body_must_be_object"})
                return None
            return parsed

        def _serialize_record(self, rec: PendingCommitRecord) -> dict[str, Any]:
            data = rec.model_dump()
            if data.get("approval_token") and not self._has_valid_operator_token():
                data["approval_token"] = "<redacted>"
            return data

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_host_and_origin(is_mutation=False):
                return

            parsed = urlparse(self.path)
            if parsed.path in ("/", "/console"):
                nonce = secrets.token_urlsafe(16)
                page = render_console_html(
                    store.list_all(), csrf_token=token, script_nonce=nonce
                ).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self._write_common_headers()
                self.send_header(
                    "Content-Security-Policy",
                    f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
                    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
                )
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return

            if parsed.path == "/api/v1/proposals":
                self._send_json(
                    HTTPStatus.OK,
                    {"proposals": [self._serialize_record(r) for r in store.list_all()]},
                )
                return

            m_get = _PROPOSAL_ROUTE_RE.fullmatch(parsed.path)
            if m_get:
                action_id = unquote(m_get.group(1))
                rec = store.get(action_id)
                if rec is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                else:
                    self._send_json(HTTPStatus.OK, self._serialize_record(rec))
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_host_and_origin(is_mutation=True):
                return

            parsed = urlparse(self.path)
            body = self._read_json_object()
            if body is None:
                return

            if parsed.path == "/api/v1/proposals":
                action_id = body.get("action_id")
                tool_name = body.get("tool_name")
                params = body.get("parameters", {})
                raw_tainted = body.get("tainted", True)
                raw_tier = body.get("tier", int(CommitTier.TIER_3_IRREVERSIBLE_COMMIT))
                if not isinstance(action_id, str) or not isinstance(tool_name, str):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": "action_id_and_tool_name_required"}
                    )
                    return
                if not isinstance(params, dict):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": "parameters_must_be_object"}
                    )
                    return
                if not isinstance(raw_tainted, bool):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "tainted_must_be_boolean"})
                    return
                if isinstance(raw_tier, bool) or not isinstance(raw_tier, int):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_tier"})
                    return
                try:
                    tier_val = CommitTier(raw_tier)
                    rec = store.submit_proposal(
                        action_id=action_id,
                        tool_name=tool_name,
                        parameters=params,
                        tier=tier_val,
                        tainted=raw_tainted,
                        taint_source_summary=str(
                            body.get("taint_source_summary", "Untrusted Context Plane input")
                        ),
                    )
                except FileExistsError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                self._send_json(HTTPStatus.CREATED, self._serialize_record(rec))
                return

            m_act = _ACTION_ROUTE_RE.fullmatch(parsed.path)
            if m_act:
                action_id = unquote(m_act.group(1))
                verb = m_act.group(2)

                if verb == "decide":
                    if not self._has_valid_operator_token():
                        self._send_json(
                            HTTPStatus.FORBIDDEN, {"error": "missing_or_invalid_operator_csrf_token"}
                        )
                        return
                    raw_approve = body.get("approve")
                    if not isinstance(raw_approve, bool):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST, {"error": "approve_must_be_boolean"}
                        )
                        return
                    expected_digest = body.get("expected_parameter_digest")
                    if expected_digest is not None and not isinstance(expected_digest, str):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "expected_parameter_digest_must_be_string"},
                        )
                        return
                    try:
                        updated = store.decide(
                            action_id,
                            approve=raw_approve,
                            reviewer=str(body.get("reviewer", "operator")),
                            note=str(body.get("note", "")),
                            expected_parameter_digest=expected_digest,
                        )
                        self._send_json(HTTPStatus.OK, self._serialize_record(updated))
                    except KeyError:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                    except ValueError as exc:
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    return

                if verb == "verify":
                    params = body.get("parameters", {})
                    if not isinstance(params, dict):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST, {"error": "parameters_must_be_object"}
                        )
                        return
                    allowed, reason = store.verify_execution(action_id, params)
                    self._send_json(HTTPStatus.OK, {"allowed": allowed, "reason": reason})
                    return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})

    srv = RelayHTTPServer((host, port), RelayHandler)
    srv.operator_token = token
    return srv
