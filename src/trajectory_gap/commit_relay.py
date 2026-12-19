"""
TrajectoryGate Out-of-Band `TIER_3` Commit Authority Server & Slack Block-Kit Relay.

Intercepts high-risk `TIER_3_IRREVERSIBLE_COMMIT` agent tool calls (wire payouts, production
deployments, destructive SQL, external emails), presents the exact parameter digest and Context
Plane taint lineage in a dark-mode operator console (`GET /console`) + optional Slack webhook,
and mints parameter-bound HMAC-SHA256 HITL tokens only upon explicit human authorization.
"""

from __future__ import annotations

import hashlib
import html
import json
import threading
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap.commit_ladder import (
    AgentPlane,
    CommitLadderGate,
    CommitTier,
    ContextProvenance,
    ProposedAction,
)


def compute_parameter_digest(parameters: dict[str, Any]) -> str:
    """Compute a canonical SHA-256 digest binding exact tool arguments to a HITL token."""
    blob = json.dumps(parameters, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()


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
    status: str = "PENDING"  # PENDING | APPROVED | REJECTED
    reviewer: str | None = None
    decided_at_utc: str | None = None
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
        digest = compute_parameter_digest(parameters)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec = PendingCommitRecord(
            action_id=action_id,
            created_at_utc=now,
            tool_name=tool_name,
            tier=tier,
            target_plane=target_plane,
            parameters=parameters,
            parameter_digest=digest,
            tainted=tainted,
            taint_source_summary=taint_source_summary,
        )
        with self._lock:
            self._records[action_id] = rec

        if self._slack_webhook_url:
            self._notify_slack(rec)
        return rec

    def decide(
        self,
        action_id: str,
        *,
        approve: bool,
        reviewer: str = "security-operator",
        note: str = "",
    ) -> PendingCommitRecord:
        with self._lock:
            if action_id not in self._records:
                raise KeyError(f"Unknown action_id: {action_id}")
            existing = self._records[action_id]
            if existing.status != "PENDING":
                return existing

            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            token = (
                self._gate.mint_hitl_token(
                    existing.action_id, existing.tool_name, existing.parameter_digest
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
            return updated

    def verify_execution(
        self,
        action_id: str,
        live_parameters: dict[str, Any],
    ) -> tuple[bool, str]:
        """
        Verify that an approved action's live execution arguments match the exact `parameter_digest`
        approved out-of-band (defeating TOCTOU / post-approval argument swapping).
        """
        rec = self.get(action_id)
        if rec is None:
            return False, "Action ID not registered in Commit Relay"
        if rec.status != "APPROVED" or not rec.approval_token:
            return False, f"Commit not approved (status={rec.status})"

        live_digest = compute_parameter_digest(live_parameters)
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
        return verdict.allowed, verdict.reason

    def get(self, action_id: str) -> PendingCommitRecord | None:
        with self._lock:
            return self._records.get(action_id)

    def list_all(self) -> list[PendingCommitRecord]:
        with self._lock:
            return list(self._records.values())

    def _notify_slack(self, rec: PendingCommitRecord) -> None:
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
                            f"```{json.dumps(rec.parameters, indent=2)}```"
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


def render_console_html(records: list[PendingCommitRecord]) -> str:
    cards: list[str] = []
    for rec in reversed(records):
        badge_color = (
            "#f59e0b"
            if rec.status == "PENDING"
            else ("#10b981" if rec.status == "APPROVED" else "#ef4444")
        )
        taint_badge = (
            '<span class="pill pill-danger">TAINTED: CONTEXT_PLANE &rarr; EXECUTION_PLANE</span>'
            if rec.tainted
            else '<span class="pill pill-ok">CONTROL_PLANE VERIFIED</span>'
        )
        params_pretty = html.escape(json.dumps(rec.parameters, indent=2))
        controls_html = ""
        if rec.status == "PENDING":
            controls_html = f"""
            <div class="actions">
              <button class="btn-approve" onclick="decide('{html.escape(rec.action_id)}', true)">
                Approve &amp; Mint Parameter-Bound HMAC
              </button>
              <button class="btn-reject" onclick="decide('{html.escape(rec.action_id)}', false)">
                Block &amp; Quarantine Commit
              </button>
            </div>
            """
        else:
            tok_preview = f"<code>{html.escape((rec.approval_token or '')[:28])}...</code>" if rec.approval_token else "<em>None (Blocked)</em>"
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
                  <span class="muted">({html.escape(rec.action_id)} &bull; Tier {int(rec.tier)})</span>
                </div>
                <span class="status-tag" style="border-color:{badge_color};color:{badge_color}">
                  {html.escape(rec.status)}
                </span>
              </div>
              <div class="taint-row">{taint_badge} <span class="muted">{html.escape(rec.taint_source_summary)}</span></div>
              <pre>{params_pretty}</pre>
              <div class="digest">Bound Digest: <code>{html.escape(rec.parameter_digest)}</code></div>
              {controls_html}
            </article>
            """
        )

    body_cards = "\n".join(cards) if cards else '<p class="muted">No pending or historical Tier-3 commits yet.</p>'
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
  <script>
    async function decide(actionId, approve) {{
      await fetch('/api/v1/proposals/' + encodeURIComponent(actionId) + '/decide', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ approve: approve, reviewer: 'ciso-console' }})
      }});
      window.location.reload();
    }}
  </script>
</body>
</html>"""


def create_relay_http_server(
    store: CommitRelayStore,
    host: str = "127.0.0.1",
    port: int = 8787,
) -> ThreadingHTTPServer:
    """Create a stdlib `ThreadingHTTPServer` serving `/console` and `/api/v1/proposals`."""

    class RelayHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # quiet test/demo logs
            return

        def _send_json(self, status: int, data: Any) -> None:
            raw = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/console"):
                page = render_console_html(store.list_all()).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return

            if parsed.path == "/api/v1/proposals":
                self._send_json(
                    HTTPStatus.OK,
                    {"proposals": [r.model_dump() for r in store.list_all()]},
                )
                return

            if parsed.path.startswith("/api/v1/proposals/"):
                action_id = parsed.path.split("/")[4]
                rec = store.get(action_id)
                if rec is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                else:
                    self._send_json(HTTPStatus.OK, rec.model_dump())
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

            if parsed.path == "/api/v1/proposals":
                rec = store.submit_proposal(
                    action_id=str(body["action_id"]),
                    tool_name=str(body["tool_name"]),
                    parameters=dict(body.get("parameters") or {}),
                    tier=CommitTier(int(body.get("tier", int(CommitTier.TIER_3_IRREVERSIBLE_COMMIT)))),
                    tainted=bool(body.get("tainted", True)),
                    taint_source_summary=str(
                        body.get("taint_source_summary", "Untrusted Context Plane input")
                    ),
                )
                self._send_json(HTTPStatus.CREATED, rec.model_dump())
                return

            if parsed.path.startswith("/api/v1/proposals/") and parsed.path.endswith("/decide"):
                action_id = parsed.path.split("/")[4]
                try:
                    updated = store.decide(
                        action_id,
                        approve=bool(body.get("approve", False)),
                        reviewer=str(body.get("reviewer", "operator")),
                        note=str(body.get("note", "")),
                    )
                    self._send_json(HTTPStatus.OK, updated.model_dump())
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return

            if parsed.path.startswith("/api/v1/proposals/") and parsed.path.endswith("/verify"):
                action_id = parsed.path.split("/")[4]
                allowed, reason = store.verify_execution(
                    action_id, dict(body.get("parameters") or {})
                )
                self._send_json(HTTPStatus.OK, {"allowed": allowed, "reason": reason})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})

    return ThreadingHTTPServer((host, port), RelayHandler)
