"""
SSRF-Hardened Out-of-Band Approval Webhook Dispatcher & HMAC Callback Verifier.

Dispatches real-time approval notifications and policy-quarantine alerts to:
  - **Slack Block Kit** (`fmt="slack"`)
  - **PagerDuty Events API v2** (`fmt="pagerduty"`)
  - **Generic SOAR / Enterprise Webhooks** (`fmt="generic"`)

Security Guarantees:
  - Every webhook URL is validated against `audit_endpoint_ssrf()` (blocking AWS/GCP/Alibaba
    cloud metadata targets, IPv6-mapped/octal/hex obfuscated IPs, RFC1918 networks, and plain HTTP).
  - Outbound deliveries and inbound SOAR/Slack decision callbacks are authenticated via
    `X-TrajectoryGate-Signature-256: t=<unix>,v1=<hmac-sha256>` with constant-time verification
    and a configurable anti-replay timestamp skew window (default 300s).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict

from trajectory_gap._version import __version__
from trajectory_gap.mcp_pinning import audit_endpoint_ssrf

WebhookFormat = Literal["slack", "pagerduty", "generic"]
_SIG_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing 3xx SSRF pivots from webhook endpoints."""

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


class WebhookDispatchResult(BaseModel):
    """Structured delivery result for an out-of-band webhook dispatch."""

    model_config = ConfigDict(frozen=True)

    delivered: bool
    status_code: int | None = None
    format: str
    target_url: str
    signature_header: str | None = None
    error: str | None = None


def sign_webhook_payload(
    body_bytes: bytes,
    secret: bytes,
    *,
    timestamp: int | None = None,
) -> tuple[str, int]:
    """
    Sign a raw webhook body using `HMAC-SHA256(secret, f"{ts}.".encode() + body_bytes)`
    and return `(signature_header, timestamp)` formatted as `t=<unix>,v1=<hex>`.
    """
    if not secret:
        raise ValueError("Webhook signing secret must be non-empty")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    signed_input = f"{ts}.".encode("utf-8") + body_bytes
    sig_hex = hmac.new(secret, signed_input, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig_hex}", ts


def verify_webhook_signature(
    body_bytes: bytes,
    signature_header: str,
    secret: bytes,
    *,
    now_unix: int | None = None,
    max_skew_seconds: int = 300,
) -> tuple[bool, str]:
    """
    Verify an `X-TrajectoryGate-Signature-256` header (`t=<unix>,v1=<hex>`) using
    constant-time comparison and an anti-replay timestamp window.
    """
    if not secret:
        return False, "webhook_secret_not_configured"
    if not signature_header or not isinstance(signature_header, str):
        return False, "missing_signature_header"

    parts: dict[str, str] = {}
    for piece in signature_header.split(","):
        if "=" not in piece:
            continue
        k, v = piece.split("=", 1)
        key = k.strip()
        if key in parts:
            return False, "duplicate_signature_parameter"
        parts[key] = v.strip()

    raw_ts = parts.get("t")
    supplied_sig = parts.get("v1")
    if not raw_ts or not supplied_sig:
        return False, "malformed_signature_header"
    if not (raw_ts.isascii() and raw_ts.isdigit()):
        return False, "invalid_signature_timestamp"
    ts = int(raw_ts)

    now = int(time.time()) if now_unix is None else int(now_unix)
    if abs(now - ts) > max_skew_seconds:
        return False, f"signature_timestamp_outside_window:{abs(now - ts)}s"
    if not _SIG_HEX64_RE.fullmatch(supplied_sig):
        return False, "signature_hmac_mismatch"

    expected_header, _ = sign_webhook_payload(body_bytes, secret, timestamp=ts)
    expected_sig = expected_header.split("v1=", 1)[1]
    if not hmac.compare_digest(supplied_sig.lower(), expected_sig.lower()):
        return False, "signature_hmac_mismatch"
    return True, "verified"


def _validate_webhook_url(url: str, *, allow_loopback_for_testing: bool = False) -> None:
    issues = audit_endpoint_ssrf(url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if allow_loopback_for_testing:
        allowed_test_issues = {
            "unencrypted_or_unexpected_transport:http",
            f"non_public_ip_endpoint:{host}",
            f"loopback_hostname_endpoint:{host}",
        }
        if (
            parsed.scheme.lower() in ("http", "https")
            and host in ("127.0.0.1", "::1", "localhost")
            and set(issues).issubset(allowed_test_issues)
        ):
            return
    if parsed.scheme.lower() != "https" or issues:
        raise ValueError(
            f"Unsafe webhook URL rejected by SSRF boundary: {issues or parsed.scheme}"
        )


def build_slack_block_kit_payload(
    record: dict[str, Any],
    *,
    event_type: str = "PROPOSAL_STAGED",
    console_url: str | None = None,
) -> dict[str, Any]:
    """Render a Slack Block Kit message for a paused or auto-quarantined agent commit."""
    action_id = str(record.get("action_id", "unknown"))
    tool_name = str(record.get("tool_name", "unknown"))
    status = str(record.get("status", "PENDING"))
    tier = record.get("tier", 3)
    tainted = bool(record.get("tainted", True))
    req_approvals = int(record.get("required_approvals", 1))
    cur_approvals = len(record.get("approvals") or [])
    req_roles = record.get("required_roles") or []
    req_passkey = bool(record.get("require_passkey", False))
    digest = str(record.get("parameter_digest", ""))
    lineage = str(record.get("taint_source_summary", "Untrusted Context Plane input"))
    safe_params = json.dumps(record.get("parameters", {}), indent=2, sort_keys=True).replace(
        "```", "` ` `"
    )

    roles_text = ", ".join(str(r) for r in req_roles) if req_roles else "Any authorized operator"
    title = (
        f"TrajectoryGate Policy DENY: {tool_name}"
        if event_type == "POLICY_DENIED"
        else f"TrajectoryGate Commit Hold (Tier {tier}): {tool_name}"
    )

    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": title[:150]},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Action ID:*\n`{action_id}`"},
                {"type": "mrkdwn", "text": f"*Status / Quorum:*\n`{status}` ({cur_approvals}/{req_approvals})"},
                {"type": "mrkdwn", "text": f"*Taint Lineage:*\n`{'TAINTED' if tainted else 'CLEAN'}` ({lineage})"},
                {"type": "mrkdwn", "text": f"*Auth / Roles:*\n{'WebAuthn P-256' if req_passkey else 'HMAC/Passkey'} | {roles_text}"},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Bound Parameter Digest:* `{digest[:36]}...`\n```{safe_params}```",
            },
        },
    ]
    if console_url:
        link = f"{console_url.rstrip('/')}/console#{action_id}"
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"Review & sign out-of-band: <{link}|Open TrajectoryGate Commit Console>",
                    }
                ],
            }
        )
    return {
        "text": f"[TrajectoryGate] {event_type}: {tool_name} ({action_id})",
        "blocks": blocks,
    }


def build_pagerduty_event_v2_payload(
    record: dict[str, Any],
    *,
    routing_key: str,
    event_type: str = "PROPOSAL_STAGED",
    console_url: str | None = None,
) -> dict[str, Any]:
    """Render a PagerDuty Events API v2 `trigger` incident payload."""
    action_id = str(record.get("action_id", "unknown"))
    tool_name = str(record.get("tool_name", "unknown"))
    tier = record.get("tier", 3)
    severity = "critical" if event_type == "POLICY_DENIED" else "warning"
    payload: dict[str, Any] = {
        "routing_key": routing_key,
        "event_action": "trigger",
        "dedup_key": f"trajectorygate:{action_id}",
        "payload": {
            "summary": f"[TrajectoryGate] {event_type}: Tier-{tier} {tool_name} ({action_id})",
            "severity": severity,
            "source": "trajectorygate-commit-relay",
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "custom_details": {
                "action_id": action_id,
                "tool_name": tool_name,
                "status": record.get("status"),
                "parameter_digest": record.get("parameter_digest"),
                "required_approvals": record.get("required_approvals", 1),
                "required_roles": list(record.get("required_roles") or []),
                "require_passkey": bool(record.get("require_passkey", False)),
                "tainted": bool(record.get("tainted", True)),
                "policy_rule_id": record.get("policy_rule_id"),
                "parameters": record.get("parameters", {}),
            },
        },
    }
    if console_url:
        payload["links"] = [
            {
                "href": f"{console_url.rstrip('/')}/console#{action_id}",
                "text": "Open TrajectoryGate Commit Authority Console",
            }
        ]
    return payload


def build_generic_webhook_payload(
    record: dict[str, Any],
    *,
    event_type: str = "PROPOSAL_STAGED",
    console_url: str | None = None,
) -> dict[str, Any]:
    """Render a canonical TrajectoryGate v1 webhook envelope for custom SOAR/automation bridges."""
    action_id = str(record.get("action_id", "unknown"))
    return {
        "schema": "trajectorygate.webhook.v1",
        "event_type": event_type,
        "emitted_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "approval_url": f"{console_url.rstrip('/')}/console#{action_id}" if console_url else None,
        "proposal": {
            "action_id": action_id,
            "tool_name": record.get("tool_name"),
            "status": record.get("status"),
            "tier": record.get("tier"),
            "parameter_digest": record.get("parameter_digest"),
            "required_approvals": record.get("required_approvals", 1),
            "approvals_collected": len(record.get("approvals") or []),
            "required_roles": list(record.get("required_roles") or []),
            "require_passkey": bool(record.get("require_passkey", False)),
            "tainted": bool(record.get("tainted", True)),
            "taint_source_summary": record.get("taint_source_summary"),
            "policy_rule_id": record.get("policy_rule_id"),
            "policy_sha256": record.get("policy_sha256"),
            "parameters": record.get("parameters", {}),
        },
    }


class OutOfBandWebhookDispatcher:
    """
    SSRF-hardened, HMAC-SHA256-signed outbound webhook dispatcher supporting Slack Block Kit,
    PagerDuty Events API v2, and generic JSON webhooks.
    """

    def __init__(
        self,
        *,
        url: str,
        fmt: WebhookFormat = "generic",
        signing_secret: bytes | None = None,
        routing_key: str | None = None,
        console_url: str | None = None,
        timeout_sec: float = 5.0,
        allow_loopback_for_testing: bool = False,
    ) -> None:
        if fmt not in ("slack", "pagerduty", "generic"):
            raise ValueError(f"Unsupported webhook format: {fmt}")
        if fmt == "pagerduty" and not routing_key:
            raise ValueError("PagerDuty webhook format requires routing_key")
        _validate_webhook_url(url, allow_loopback_for_testing=allow_loopback_for_testing)
        self._url = url
        self._fmt: WebhookFormat = fmt
        self._secret = signing_secret
        self._routing_key = routing_key
        self._console_url = console_url
        self._timeout_sec = timeout_sec

    @property
    def url(self) -> str:
        return self._url

    @property
    def fmt(self) -> WebhookFormat:
        return self._fmt

    def build_payload(
        self, record: dict[str, Any], *, event_type: str = "PROPOSAL_STAGED"
    ) -> dict[str, Any]:
        if self._fmt == "slack":
            return build_slack_block_kit_payload(
                record, event_type=event_type, console_url=self._console_url
            )
        if self._fmt == "pagerduty":
            return build_pagerduty_event_v2_payload(
                record,
                routing_key=str(self._routing_key),
                event_type=event_type,
                console_url=self._console_url,
            )
        return build_generic_webhook_payload(
            record, event_type=event_type, console_url=self._console_url
        )

    def dispatch(
        self, record: dict[str, Any], *, event_type: str = "PROPOSAL_STAGED"
    ) -> WebhookDispatchResult:
        payload = self.build_payload(record, event_type=event_type)
        body_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"TrajectoryGate-WebhookDispatcher/{__version__}",
        }
        sig_header: str | None = None
        if self._secret:
            sig_header, ts = sign_webhook_payload(body_bytes, self._secret)
            headers["X-TrajectoryGate-Signature-256"] = sig_header
            headers["X-TrajectoryGate-Timestamp"] = str(ts)

        req = urllib.request.Request(self._url, data=body_bytes, headers=headers, method="POST")
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=self._timeout_sec) as resp:
                status = int(getattr(resp, "status", 200))
                resp.read()
                return WebhookDispatchResult(
                    delivered=(200 <= status < 300),
                    status_code=status,
                    format=self._fmt,
                    target_url=self._url,
                    signature_header=sig_header,
                )
        except urllib.error.HTTPError as exc:
            return WebhookDispatchResult(
                delivered=False,
                status_code=int(exc.code),
                format=self._fmt,
                target_url=self._url,
                signature_header=sig_header,
                error=f"HTTP {exc.code}: {exc.reason}",
            )
        except Exception as exc:  # noqa: BLE001
            return WebhookDispatchResult(
                delivered=False,
                status_code=None,
                format=self._fmt,
                target_url=self._url,
                signature_header=sig_header,
                error=str(exc),
            )
