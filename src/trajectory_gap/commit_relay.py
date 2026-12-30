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
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from pydantic import BaseModel, ConfigDict, Field

from trajectory_gap._version import __version__
from trajectory_gap.audit_ledger import SQLiteAuditLedger
from trajectory_gap.commit_ladder import (
    AgentPlane,
    CommitLadderGate,
    CommitTier,
    ContextProvenance,
    ProposedAction,
)
from trajectory_gap.mcp_pinning import audit_endpoint_ssrf
from trajectory_gap.passkey_auth import (
    PasskeyRegistry,
    WebAuthnAssertionPayload,
    compute_commit_challenge,
)
from trajectory_gap.policy_engine import PolicyEngine
from trajectory_gap.siem_exporter import (
    build_otlp_trace_payload,
    export_events_cef,
    export_events_jsonl,
)
from trajectory_gap.tenant_rbac import (
    TenantPrincipal,
    TenantRBACRegistry,
    extract_bearer_token,
)
from trajectory_gap.webhook_dispatcher import (
    OutOfBandWebhookDispatcher,
    verify_webhook_signature,
)

_ACTION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{4,64}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")
_PROPOSAL_ROUTE_RE = re.compile(r"^/api/v1/proposals/([^/]+)$")
_ACTION_ROUTE_RE = re.compile(r"^/api/v1/proposals/([^/]+)/(decide|verify)$")
MAX_BODY_BYTES = 65_536


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing 3xx SSRF pivots from Slack webhook URLs."""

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


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key rejected: {k}")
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


class ApprovalSignature(BaseModel):
    """Single distinct operator approval inside a `1-of-1` or `k-of-n` Quorum decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    reviewer: str
    role: str | None = None
    decided_at_utc: str
    auth_method: str  # hmac | webauthn_p256
    passkey_credential_id: str | None = None
    note: str = ""


class PendingCommitRecord(BaseModel):
    """Immutable audit record of a paused Tier-2/Tier-3 agent commit awaiting human decision."""

    model_config = ConfigDict(frozen=True)

    action_id: str
    tenant_id: str = "default"
    created_at_utc: str
    tool_name: str
    tier: CommitTier
    target_plane: AgentPlane
    parameters: dict[str, Any] = Field(default_factory=dict)
    parameter_digest: str
    challenge_b64url: str = ""
    tainted: bool = True
    taint_source_summary: str = "Untrusted Context Plane input"
    required_approvals: int = 1
    require_passkey: bool = False
    required_roles: tuple[str, ...] = ()
    approvals: tuple[ApprovalSignature, ...] = ()
    policy_rule_id: str | None = None
    policy_sha256: str | None = None
    status: str = "PENDING"  # PENDING | PENDING_QUORUM | APPROVED | REJECTED | EXECUTED
    reviewer: str | None = None
    decided_at_utc: str | None = None
    executed_at_utc: str | None = None
    approval_token: str | None = None
    passkey_credential_id: str | None = None
    auth_method: str = "pending"  # pending | hmac | webauthn_p256 | quarantined | policy_deny
    decision_note: str = ""


class CommitRelayStore:
    """
    Thread-safe Commit Authority state store backed by `CommitLadderGate`, `PasskeyRegistry`,
    optional `PolicyEngine` (`k-of-n` Quorum & SoD), and a hash-chained `SQLiteAuditLedger`.
    """

    def __init__(
        self,
        *,
        signing_key: bytes,
        slack_webhook_url: str | None = None,
        webhook_dispatcher: OutOfBandWebhookDispatcher | None = None,
        webhook_callback_secret: bytes | None = None,
        passkey_registry: PasskeyRegistry | None = None,
        passkey_rp_id: str = "127.0.0.1",
        require_passkey_for_approve: bool = False,
        policy_engine: PolicyEngine | None = None,
        storage_path: str | Path | None = None,
        ledger: SQLiteAuditLedger | None = None,
    ) -> None:
        self._gate = CommitLadderGate(signing_key=signing_key)
        self._ledger = ledger or SQLiteAuditLedger(
            storage_path if storage_path is not None else ":memory:",
            signing_key=signing_key,
        )
        self._passkey_registry = passkey_registry or PasskeyRegistry(
            rp_id=passkey_rp_id, ledger=self._ledger
        )
        self._require_passkey_for_approve = require_passkey_for_approve
        self._policy_engine = policy_engine
        self._webhook_dispatcher = webhook_dispatcher
        self._webhook_callback_secret = webhook_callback_secret
        if slack_webhook_url:
            ssrf_issues = audit_endpoint_ssrf(slack_webhook_url)
            parsed = urlparse(slack_webhook_url)
            if parsed.scheme.lower() != "https" or ssrf_issues:
                raise ValueError(f"Unsafe slack_webhook_url rejected: {ssrf_issues or parsed.scheme}")
        self._slack_webhook_url = slack_webhook_url
        self._lock = threading.Lock()
        self._records: dict[str, PendingCommitRecord] = {}
        for raw_json in self._ledger.load_all_proposals():
            rec = PendingCommitRecord.model_validate_json(raw_json)
            self._records[rec.action_id] = rec

    @property
    def gate(self) -> CommitLadderGate:
        return self._gate

    @property
    def ledger(self) -> SQLiteAuditLedger:
        return self._ledger

    @property
    def passkey_registry(self) -> PasskeyRegistry:
        return self._passkey_registry

    @property
    def require_passkey_for_approve(self) -> bool:
        return self._require_passkey_for_approve

    @property
    def webhook_callback_secret(self) -> bytes | None:
        return self._webhook_callback_secret

    def close(self) -> None:
        self._ledger.close()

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
        required_approvals: int | None = None,
        require_passkey: bool | None = None,
        required_roles: tuple[str, ...] = (),
        tenant_id: str = "default",
    ) -> PendingCommitRecord:
        if not isinstance(action_id, str) or not _ACTION_ID_RE.fullmatch(action_id):
            raise ValueError("action_id must match ^[A-Za-z0-9._-]{4,64}$")
        if not isinstance(tool_name, str) or not _TOOL_NAME_RE.fullmatch(tool_name):
            raise ValueError("tool_name must match ^[A-Za-z0-9_.-]{1,64}$")
        if not isinstance(tenant_id, str) or not _TENANT_ID_RE.fullmatch(tenant_id):
            raise ValueError("tenant_id must match ^[A-Za-z0-9._-]{2,64}$")

        snapshot, digest = _canonicalize_parameters(parameters)
        eff_tier = tier
        eff_req_approvals = required_approvals if required_approvals is not None else 1
        eff_req_passkey = bool(require_passkey) if require_passkey is not None else False
        eff_req_roles = tuple(required_roles)
        policy_rule_id: str | None = None
        policy_sha256: str | None = None
        auto_denied_reason: str | None = None

        if self._policy_engine is not None:
            pol = self._policy_engine.evaluate(
                tool_name=tool_name, parameters=snapshot, tainted=bool(tainted)
            )
            policy_rule_id = pol.matched_rule_id
            policy_sha256 = pol.policy_sha256
            eff_tier = pol.tier
            eff_req_approvals = max(eff_req_approvals, pol.required_approvals)
            eff_req_passkey = eff_req_passkey or pol.require_passkey
            if pol.required_roles:
                eff_req_roles = tuple(dict.fromkeys((*eff_req_roles, *pol.required_roles)))
            if pol.effect == "DENY":
                auto_denied_reason = (
                    f"Auto-blocked by Policy-as-Code ({pol.matched_rule_id or 'default'}): {pol.reason}"
                )

        if eff_req_approvals < 1:
            raise ValueError("required_approvals must be >= 1")

        challenge = compute_commit_challenge(
            action_id=action_id,
            tool_name=tool_name,
            parameter_digest=digest,
            tier=eff_tier,
            target_plane=target_plane,
        )
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec = PendingCommitRecord(
            action_id=action_id,
            tenant_id=tenant_id,
            created_at_utc=now,
            tool_name=tool_name,
            tier=eff_tier,
            target_plane=target_plane,
            parameters=snapshot,
            parameter_digest=digest,
            challenge_b64url=challenge,
            tainted=bool(tainted),
            taint_source_summary=str(taint_source_summary),
            required_approvals=eff_req_approvals,
            require_passkey=eff_req_passkey,
            required_roles=eff_req_roles,
            policy_rule_id=policy_rule_id,
            policy_sha256=policy_sha256,
            status="REJECTED" if auto_denied_reason else "PENDING",
            reviewer="policy-engine" if auto_denied_reason else None,
            decided_at_utc=now if auto_denied_reason else None,
            auth_method="policy_deny" if auto_denied_reason else "pending",
            decision_note=auto_denied_reason or "",
        )
        with self._lock:
            if action_id in self._records:
                raise FileExistsError(
                    f"Duplicate action_id cannot overwrite existing audit record: {action_id}"
                )
            self._ledger.insert_proposal(
                action_id, rec.model_dump_json(), rec.created_at_utc, rec.status
            )
            self._records[action_id] = rec
            self._ledger.append_event(
                event_type="POLICY_DENIED" if auto_denied_reason else "PROPOSAL_SUBMITTED",
                severity="CRITICAL" if auto_denied_reason else ("MEDIUM" if rec.tainted else "INFO"),
                actor="policy-engine" if auto_denied_reason else "agent-runtime",
                action_id=rec.action_id,
                tool_name=rec.tool_name,
                atlas_technique="AML.T0051" if auto_denied_reason else "AML.T0048",
                detail=auto_denied_reason
                or f"Tier {int(rec.tier)} proposal staged (quorum={rec.required_approvals}, {rec.taint_source_summary})",
                metadata={
                    "tenant_id": rec.tenant_id,
                    "parameter_digest": rec.parameter_digest,
                    "tainted": rec.tainted,
                    "required_approvals": rec.required_approvals,
                    "policy_rule_id": rec.policy_rule_id,
                    "policy_sha256": rec.policy_sha256,
                },
            )

        if self._webhook_dispatcher is not None:
            self._webhook_dispatcher.dispatch(
                rec.model_dump(mode="json"),
                event_type="POLICY_DENIED" if auto_denied_reason else "PROPOSAL_STAGED",
            )
        if self._slack_webhook_url:
            self._notify_slack(rec)
        return copy.deepcopy(rec)

    def decide(
        self,
        action_id: str,
        *,
        approve: bool,
        reviewer: str = "security-operator",
        role: str | None = None,
        note: str = "",
        expected_parameter_digest: str | None = None,
        webauthn_assertion: WebAuthnAssertionPayload | None = None,
        expected_origin: str | None = None,
        tenant_id: str | None = None,
    ) -> PendingCommitRecord:
        with self._lock:
            if action_id not in self._records:
                raise KeyError(f"Unknown action_id: {action_id}")
            existing = self._records[action_id]
            if tenant_id is not None and existing.tenant_id != tenant_id:
                self._ledger.append_event(
                    event_type="CROSS_TENANT_BLOCKED",
                    severity="CRITICAL",
                    actor=reviewer,
                    action_id=action_id,
                    tool_name=existing.tool_name,
                    atlas_technique="AML.T0048",
                    detail=f"Blocked cross-tenant decision attempt ({tenant_id} != {existing.tenant_id})",
                    metadata={"tenant_id": existing.tenant_id, "caller_tenant_id": tenant_id},
                )
                raise PermissionError("Cross-tenant decision denied")
            if expected_parameter_digest is not None and not hmac.compare_digest(
                expected_parameter_digest, existing.parameter_digest
            ):
                raise ValueError("Parameter digest mismatch during operator decision")
            if existing.status not in ("PENDING", "PENDING_QUORUM"):
                return copy.deepcopy(existing)

            effective_reviewer = reviewer
            effective_note = note
            cred_id: str | None = None
            auth_method = "quarantined"
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

            if not approve:
                updated = existing.model_copy(
                    update={
                        "status": "REJECTED",
                        "reviewer": effective_reviewer,
                        "decided_at_utc": now,
                        "approval_token": None,
                        "auth_method": "quarantined",
                        "decision_note": effective_note or "Quarantined by operator",
                    }
                )
                self._ledger.update_proposal(action_id, updated.model_dump_json(), updated.status)
                self._records[action_id] = updated
                self._ledger.append_event(
                    event_type="COMMIT_REJECTED",
                    severity="HIGH",
                    actor=effective_reviewer,
                    action_id=updated.action_id,
                    tool_name=updated.tool_name,
                    atlas_technique="AML.T0051",
                    detail=updated.decision_note,
                    metadata={"parameter_digest": updated.parameter_digest},
                )
                return copy.deepcopy(updated)

            # Approve path: enforce mandatory Passkey (store-level or policy/proposal-level)
            passkey_required = self._require_passkey_for_approve or existing.require_passkey
            if passkey_required and webauthn_assertion is None:
                self._ledger.append_event(
                    event_type="PASSKEY_FAILED",
                    severity="HIGH",
                    actor=reviewer,
                    action_id=action_id,
                    tool_name=existing.tool_name,
                    detail="Rejected TIER_3 approval missing mandatory WebAuthn P-256 Passkey",
                )
                raise PermissionError(
                    "WebAuthn P-256 Passkey assertion is required to approve this commit"
                )
            if webauthn_assertion is not None:
                res = self._passkey_registry.verify_assertion(
                    webauthn_assertion,
                    expected_challenge_b64url=existing.challenge_b64url,
                    expected_origin=expected_origin,
                )
                if not res.verified:
                    self._ledger.append_event(
                        event_type="PASSKEY_FAILED",
                        severity="HIGH",
                        actor=reviewer,
                        action_id=action_id,
                        tool_name=existing.tool_name,
                        detail=res.reason,
                    )
                    raise PermissionError(res.reason)
                effective_reviewer = res.operator_name or reviewer
                cred_id = res.credential_id
                auth_method = "webauthn_p256"
                effective_note = note or res.reason
            else:
                auth_method = "hmac"

            # Strict Segregation of Duties (SoD): disallow duplicate reviewer or duplicate Passkey
            prior_reviewers = {a.reviewer.strip().lower() for a in existing.approvals}
            prior_creds = {
                a.passkey_credential_id for a in existing.approvals if a.passkey_credential_id
            }
            if effective_reviewer.strip().lower() in prior_reviewers or (
                cred_id is not None and cred_id in prior_creds
            ):
                self._ledger.append_event(
                    event_type="SOD_VIOLATION_BLOCKED",
                    severity="HIGH",
                    actor=effective_reviewer,
                    action_id=action_id,
                    tool_name=existing.tool_name,
                    atlas_technique="AML.T0048",
                    detail="Segregation of Duties violation: duplicate reviewer or Passkey cannot satisfy k-of-n quorum",
                    metadata={"credential_id": cred_id},
                )
                raise PermissionError(
                    "Segregation of Duties violation: duplicate reviewer or Passkey cannot satisfy quorum"
                )

            sig = ApprovalSignature(
                reviewer=effective_reviewer,
                role=role,
                decided_at_utc=now,
                auth_method=auth_method,
                passkey_credential_id=cred_id,
                note=effective_note,
            )
            new_approvals = (*existing.approvals, sig)
            roles_present = {a.role.strip().lower() for a in new_approvals if a.role}
            missing_roles = [r for r in existing.required_roles if r.strip().lower() not in roles_present]
            quorum_met = (len(new_approvals) >= existing.required_approvals) and (
                len(missing_roles) == 0
            )

            token = (
                self._gate.mint_hitl_token(
                    existing.action_id,
                    existing.tool_name,
                    existing.parameter_digest,
                    tier=existing.tier,
                    target_plane=existing.target_plane,
                )
                if quorum_met
                else None
            )
            new_status = "APPROVED" if quorum_met else "PENDING_QUORUM"
            quorum_note = (
                effective_note or "Parameter-bound HMAC minted"
                if quorum_met
                else f"Quorum {len(new_approvals)}/{existing.required_approvals} collected"
                + (f" (awaiting roles: {', '.join(missing_roles)})" if missing_roles else "")
            )
            updated = existing.model_copy(
                update={
                    "status": new_status,
                    "approvals": new_approvals,
                    "reviewer": effective_reviewer,
                    "decided_at_utc": now,
                    "approval_token": token,
                    "passkey_credential_id": cred_id,
                    "auth_method": auth_method,
                    "decision_note": quorum_note,
                }
            )
            self._ledger.update_proposal(action_id, updated.model_dump_json(), updated.status)
            self._records[action_id] = updated
            self._ledger.append_event(
                event_type="COMMIT_APPROVED" if quorum_met else "QUORUM_APPROVAL_RECORDED",
                severity="INFO",
                actor=effective_reviewer,
                action_id=updated.action_id,
                tool_name=updated.tool_name,
                atlas_technique="AML.T0048",
                detail=quorum_note,
                metadata={
                    "auth_method": auth_method,
                    "role": role,
                    "passkey_credential_id": cred_id,
                    "approvals_count": len(new_approvals),
                    "required_approvals": existing.required_approvals,
                    "parameter_digest": updated.parameter_digest,
                },
            )
            return copy.deepcopy(updated)

    def verify_execution(
        self,
        action_id: str,
        live_parameters: dict[str, Any],
        *,
        tenant_id: str | None = None,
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
            if tenant_id is not None and rec.tenant_id != tenant_id:
                self._ledger.append_event(
                    event_type="CROSS_TENANT_BLOCKED",
                    severity="CRITICAL",
                    actor="agent-runtime",
                    action_id=rec.action_id,
                    tool_name=rec.tool_name,
                    detail=f"Blocked cross-tenant execution verification ({tenant_id} != {rec.tenant_id})",
                    metadata={"tenant_id": rec.tenant_id, "caller_tenant_id": tenant_id},
                )
                return False, "Cross-tenant execution verification denied"
            if rec.status == "EXECUTED" or (
                rec.approval_token and self._ledger.is_token_consumed(rec.approval_token)
            ):
                self._ledger.append_event(
                    event_type="REPLAY_BLOCKED",
                    severity="CRITICAL",
                    actor="agent-runtime",
                    action_id=rec.action_id,
                    tool_name=rec.tool_name,
                    detail="Approved commit already executed (durable single-use replay blocked)",
                )
                return False, "Approved commit already executed (single-use replay blocked)"
            if rec.status != "APPROVED" or not rec.approval_token:
                return False, f"Commit not approved (status={rec.status})"
            if not hmac.compare_digest(live_digest, rec.parameter_digest):
                self._ledger.append_event(
                    event_type="TOCTOU_BLOCKED",
                    severity="CRITICAL",
                    actor="agent-runtime",
                    action_id=rec.action_id,
                    tool_name=rec.tool_name,
                    atlas_technique="AML.T0051.001",
                    detail="TOCTOU parameter digest mismatch against approved proposal",
                    metadata={
                        "expected_digest": rec.parameter_digest,
                        "live_digest": live_digest,
                    },
                )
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
                executed_rec = rec.model_copy(
                    update={"status": "EXECUTED", "executed_at_utc": now}
                )
                self._ledger.mark_token_consumed(rec.approval_token)
                self._ledger.update_proposal(
                    action_id, executed_rec.model_dump_json(), executed_rec.status
                )
                self._records[action_id] = executed_rec
                self._ledger.append_event(
                    event_type="COMMIT_EXECUTED",
                    severity="INFO",
                    actor=rec.reviewer or "security-operator",
                    action_id=rec.action_id,
                    tool_name=rec.tool_name,
                    detail=verdict.reason,
                    metadata={"parameter_digest": live_digest, "auth_method": rec.auth_method},
                )
            return verdict.allowed, verdict.reason

    def get(self, action_id: str, *, tenant_id: str | None = None) -> PendingCommitRecord | None:
        with self._lock:
            rec = self._records.get(action_id)
            if rec is None:
                return None
            if tenant_id is not None and rec.tenant_id != tenant_id:
                return None
            return copy.deepcopy(rec)

    def list_all(self, *, tenant_id: str | None = None) -> list[PendingCommitRecord]:
        with self._lock:
            if tenant_id is None:
                return [copy.deepcopy(r) for r in self._records.values()]
            return [copy.deepcopy(r) for r in self._records.values() if r.tenant_id == tenant_id]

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
            _NO_REDIRECT_OPENER.open(req, timeout=5).close()
        except Exception:
            pass


def render_console_html(
    records: list[PendingCommitRecord],
    *,
    csrf_token: str = "",
    script_nonce: str = "",
    rp_id: str = "127.0.0.1",
    require_passkey: bool = False,
    registered_passkeys: int = 0,
) -> str:
    cards: list[str] = []
    for rec in reversed(records):
        if rec.status == "PENDING":
            badge_color = "#f59e0b"
        elif rec.status == "PENDING_QUORUM":
            badge_color = "#a78bfa"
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
        quorum_badge = (
            f' <span class="pill pill-passkey">QUORUM {len(rec.approvals)}/{rec.required_approvals}</span>'
            if rec.required_approvals > 1
            else ""
        )
        params_pretty = html.escape(json.dumps(rec.parameters, indent=2))
        safe_id = html.escape(rec.action_id, quote=True)
        safe_digest = html.escape(rec.parameter_digest, quote=True)
        safe_challenge = html.escape(rec.challenge_b64url, quote=True)

        if rec.status in ("PENDING", "PENDING_QUORUM"):
            controls_html = f"""
            <div class="actions">
              <button type="button" class="btn-approve" data-action-id="{safe_id}" data-digest="{safe_digest}" data-challenge="{safe_challenge}" data-approve="true">
                Approve &amp; Sign Parameter-Bound Commit
              </button>
              <button type="button" class="btn-reject" data-action-id="{safe_id}" data-digest="{safe_digest}" data-challenge="{safe_challenge}" data-approve="false">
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
            auth_pill = (
                f' <span class="pill pill-passkey">WebAuthn P-256 ({html.escape(rec.passkey_credential_id or "")})</span>'
                if rec.auth_method == "webauthn_p256"
                else ""
            )
            controls_html = (
                f'<div class="decision-meta">Decided by <strong>{html.escape(rec.reviewer or "")}</strong> '
                f'at {html.escape(rec.decided_at_utc or "")} &bull; Token: {tok_preview}{auth_pill}</div>'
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
              <div class="taint-row">{taint_badge}{quorum_badge} <span class="muted">{html.escape(rec.taint_source_summary)}</span></div>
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
    safe_rpid_js = json.dumps(rp_id).replace("</", "<\\/")
    req_pk_label = "MANDATORY" if require_passkey else "OPTIONAL (Web Crypto ES256 Ready)"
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
    .sub {{ color:#9aa8bf; margin-bottom:1.35rem; font-size:0.95rem; }}
    .passkey-bar {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.75rem; background:#10192b; border:1px solid #2b3f63; border-radius:10px; padding:0.85rem 1.1rem; margin-bottom:1.5rem; font-size:0.84rem; }}
    .btn-passkey {{ background:rgba(56,189,248,0.16); border:1px solid #38bdf8; color:#bae6fd; cursor:pointer; font-family:monospace; font-size:0.8rem; padding:0.45rem 0.85rem; border-radius:7px; }}
    .card {{ background:#121926; border:1px solid #25324a; border-radius:12px; padding:1.35rem; margin-bottom:1.1rem; }}
    .card-top {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:0.75rem; }}
    .status-dot {{ display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:0.45rem; }}
    .status-tag {{ font-family:monospace; font-size:0.78rem; border:1px solid; padding:0.2rem 0.55rem; border-radius:999px; }}
    .taint-row {{ margin-bottom:0.75rem; font-size:0.86rem; display:flex; gap:0.65rem; align-items:center; flex-wrap:wrap; }}
    .pill {{ font-family:monospace; font-size:0.75rem; padding:0.2rem 0.55rem; border-radius:6px; }}
    .pill-danger {{ background:rgba(239,68,68,0.15); border:1px solid rgba(239,68,68,0.45); color:#fca5a5; }}
    .pill-ok {{ background:rgba(16,185,129,0.15); border:1px solid rgba(16,185,129,0.45); color:#6ee7b7; }}
    .pill-passkey {{ display:inline-block; white-space:nowrap; background:rgba(56,189,248,0.15); border:1px solid rgba(56,189,248,0.45); color:#7dd3fc; margin-left:0.4rem; }}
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
    <div class="eyebrow">TrajectoryGate Enterprise Control Plane &bull; Out-of-Band HITL &amp; WebAuthn P-256 Relay</div>
    <h1>Agentic Tier-3 Commit Authority Console</h1>
    <p class="sub">Cryptographic parameter-bound step-up verification for irreversible MCP &amp; agent tool calls.</p>
    <section class="passkey-bar">
      <div>
        <strong>Asymmetric Passkey Step-Up (ES256 / P-256):</strong>
        <span id="passkey-status" class="muted">Policy: {html.escape(req_pk_label)} &bull; Enrolled keys: {registered_passkeys}</span>
      </div>
      <button type="button" class="btn-passkey" id="btn-enroll-passkey">Enroll Operator P-256 Passkey</button>
    </section>
    {body_cards}
  </main>
  <script{nonce_attr}>
    const CSRF_TOKEN = {safe_csrf_js};
    const RP_ID = {safe_rpid_js};
    let activePasskey = null;

    function b64url(buf) {{
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
    }}

    async function enrollPasskey() {{
      const kp = await crypto.subtle.generateKey(
        {{ name: 'ECDSA', namedCurve: 'P-256' }},
        true,
        ['sign', 'verify']
      );
      const rawPub = await crypto.subtle.exportKey('raw', kp.publicKey);
      const credId = 'pk-ciso-' + b64url(crypto.getRandomValues(new Uint8Array(6)));
      const resp = await fetch('/api/v1/passkeys/register', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF_TOKEN }},
        body: JSON.stringify({{
          credential_id: credId,
          operator_name: 'ciso-passkey-console',
          public_key_sec1_b64url: b64url(rawPub)
        }})
      }});
      if (resp.ok) {{
        activePasskey = {{ credId, privateKey: kp.privateKey, signCount: 0 }};
        document.getElementById('passkey-status').textContent = 'Enrolled active ES256 Passkey: ' + credId;
        document.getElementById('btn-enroll-passkey').textContent = 'Passkey Ready (' + credId + ')';
      }}
    }}

    async function buildAssertion(challengeB64) {{
      const enc = new TextEncoder();
      const clientDataBytes = enc.encode(JSON.stringify({{
        type: 'webauthn.get',
        challenge: challengeB64,
        origin: window.location.origin,
        crossOrigin: false
      }}));
      const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(RP_ID)));
      const cdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
      activePasskey.signCount += 1;
      const authData = new Uint8Array(37);
      authData.set(rpHash, 0);
      authData[32] = 0x05; // UP | UV
      new DataView(authData.buffer).setUint32(33, activePasskey.signCount, false);
      const signedInput = new Uint8Array(authData.length + cdHash.length);
      signedInput.set(authData, 0);
      signedInput.set(cdHash, authData.length);
      const sig = await crypto.subtle.sign(
        {{ name: 'ECDSA', hash: 'SHA-256' }},
        activePasskey.privateKey,
        signedInput
      );
      return {{
        credential_id: activePasskey.credId,
        authenticator_data_b64url: b64url(authData),
        client_data_json_b64url: b64url(clientDataBytes),
        signature_b64url: b64url(sig)
      }};
    }}

    async function decide(actionId, approve, expectedDigest, challengeB64) {{
      const payload = {{
        approve: approve,
        reviewer: activePasskey ? 'ciso-passkey-console' : 'ciso-console',
        expected_parameter_digest: expectedDigest
      }};
      if (approve && activePasskey && challengeB64) {{
        payload.webauthn_assertion = await buildAssertion(challengeB64);
      }}
      await fetch('/api/v1/proposals/' + encodeURIComponent(actionId) + '/decide', {{
        method: 'POST',
        headers: {{
          'Content-Type': 'application/json',
          'X-CSRF-Token': CSRF_TOKEN
        }},
        body: JSON.stringify(payload)
      }});
      window.location.reload();
    }}

    document.getElementById('btn-enroll-passkey').addEventListener('click', enrollPasskey);
    document.addEventListener('click', (ev) => {{
      const btn = ev.target.closest('button[data-action-id]');
      if (!btn) return;
      decide(btn.dataset.actionId, btn.dataset.approve === 'true', btn.dataset.digest, btn.dataset.challenge);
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
    rbac_registry: TenantRBACRegistry | None = None,
) -> RelayHTTPServer:
    """Create a hardened stdlib `RelayHTTPServer` serving `/console`, `/api/v1/proposals`, and optional multi-tenant RBAC."""
    token = operator_token or secrets.token_urlsafe(32)
    allowed_hostnames = {"127.0.0.1", "localhost", "[::1]", host.lower()}
    started_monotonic = time.monotonic()
    webhook_replay_lock = threading.Lock()
    consumed_webhook_sigs: dict[str, float] = {}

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

        def _authorize_rbac(
            self,
            required_scope: str,
            *,
            target_tenant_id: str | None = None,
            claimed_role: str | None = None,
        ) -> tuple[bool, TenantPrincipal | None]:
            """
            When `rbac_registry` is attached, enforce `Authorization: Bearer tgk_...` scope,
            tenant isolation, and role validation (while allowing the local console CSRF token
            for interactive operator console admin sessions).
            """
            if rbac_registry is None:
                return True, None
            bearer = extract_bearer_token(self.headers.get("Authorization"))
            if bearer is None and self._has_valid_operator_token():
                return True, None
            decision = rbac_registry.authorize(
                bearer,
                required_scope=required_scope,
                target_tenant_id=target_tenant_id,
                claimed_role=claimed_role,
            )
            if not decision.authorized:
                store.ledger.append_event(
                    event_type="RBAC_ACCESS_DENIED",
                    severity="HIGH",
                    actor=decision.principal.actor_name if decision.principal else "anonymous",
                    detail=f"RBAC denied ({required_scope}): {decision.reason}",
                    metadata={
                        "tenant_id": target_tenant_id or (decision.principal.tenant_id if decision.principal else None),
                        "required_scope": required_scope,
                        "reason": decision.reason,
                    },
                )
                status = (
                    HTTPStatus.UNAUTHORIZED
                    if decision.reason == "invalid_or_revoked_api_key"
                    else HTTPStatus.FORBIDDEN
                )
                self._send_json(status, {"error": decision.reason})
                return False, None
            return True, decision.principal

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

        def _read_json_bytes_and_object(self) -> tuple[bytes, dict[str, Any]] | None:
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
                raw_bytes = self.rfile.read(length) if length else b"{}"
                parsed = _parse_strict_json(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                return None

            if not isinstance(parsed, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "json_body_must_be_object"})
                return None
            return raw_bytes, parsed

        def _serialize_record(self, rec: PendingCommitRecord) -> dict[str, Any]:
            data = rec.model_dump()
            if data.get("approval_token") and not self._has_valid_operator_token():
                data["approval_token"] = "<redacted>"
            return data

        def _render_prometheus_metrics(self) -> bytes:
            proposals = store.list_all()
            status_counts = Counter(r.status for r in proposals)
            event_counts = store.ledger.count_events_by_type()
            passkeys_count = len(store.passkey_registry.list_credentials())
            active_rbac = (
                sum(1 for p in rbac_registry.list_principals() if not p.revoked)
                if rbac_registry is not None
                else 0
            )
            uptime_sec = round(max(0.0, time.monotonic() - started_monotonic), 3)
            lines = [
                "# HELP trajectorygate_relay_uptime_seconds Seconds since the Commit Relay started.",
                "# TYPE trajectorygate_relay_uptime_seconds gauge",
                f"trajectorygate_relay_uptime_seconds {uptime_sec}",
                "# HELP trajectorygate_relay_passkeys_enrolled Number of enrolled WebAuthn NIST P-256 Passkeys.",
                "# TYPE trajectorygate_relay_passkeys_enrolled gauge",
                f"trajectorygate_relay_passkeys_enrolled {passkeys_count}",
                "# HELP trajectorygate_relay_rbac_keys_active Number of active non-revoked multi-tenant RBAC API keys.",
                "# TYPE trajectorygate_relay_rbac_keys_active gauge",
                f"trajectorygate_relay_rbac_keys_active {active_rbac}",
                "# HELP trajectorygate_relay_proposals_total Total Commit Relay proposals grouped by status.",
                "# TYPE trajectorygate_relay_proposals_total gauge",
            ]
            for st in ("PENDING", "PENDING_QUORUM", "APPROVED", "REJECTED", "EXECUTED"):
                lines.append(f'trajectorygate_relay_proposals_total{{status="{st}"}} {status_counts.get(st, 0)}')
            lines.extend(
                [
                    "# HELP trajectorygate_relay_audit_events_total Total hash-chained audit ledger events grouped by event_type.",
                    "# TYPE trajectorygate_relay_audit_events_total counter",
                ]
            )
            for ev_type, cnt in sorted(event_counts.items()):
                safe_type = ev_type.replace("\\", "\\\\").replace('"', '\\"')
                lines.append(f'trajectorygate_relay_audit_events_total{{event_type="{safe_type}"}} {cnt}')
            return ("\n".join(lines) + "\n").encode("utf-8")

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path in ("/healthz", "/readyz"):
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "service": "trajectorygate-commit-relay",
                        "version": __version__,
                        "rbac_enabled": rbac_registry is not None,
                        "passkeys_enrolled": len(store.passkey_registry.list_credentials()),
                        "uptime_seconds": round(max(0.0, time.monotonic() - started_monotonic), 3),
                    },
                )
                return

            if parsed.path == "/metrics":
                if host not in ("0.0.0.0", "::") and not self._check_host_and_origin(is_mutation=False):
                    return
                raw_metrics = self._render_prometheus_metrics()
                self.send_response(HTTPStatus.OK)
                self._write_common_headers()
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(raw_metrics)))
                self.end_headers()
                self.wfile.write(raw_metrics)
                return

            if not self._check_host_and_origin(is_mutation=False):
                return

            if parsed.path in ("/", "/console"):
                nonce = secrets.token_urlsafe(16)
                page = render_console_html(
                    store.list_all(),
                    csrf_token=token,
                    script_nonce=nonce,
                    rp_id=store.passkey_registry.rp_id,
                    require_passkey=store.require_passkey_for_approve,
                    registered_passkeys=len(store.passkey_registry.list_credentials()),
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

            if parsed.path == "/api/v1/audit/export":
                principal: TenantPrincipal | None = None
                if rbac_registry is not None:
                    ok_auth, principal = self._authorize_rbac("audit:export")
                    if not ok_auth:
                        return
                elif not self._has_valid_operator_token():
                    self._send_json(
                        HTTPStatus.FORBIDDEN, {"error": "missing_or_invalid_operator_csrf_token"}
                    )
                    return
                qs = parse_qs(parsed.query)
                fmt = (qs.get("format", ["jsonl"])[0] or "jsonl").strip().lower()
                events = store.ledger.list_events(limit=None)
                if principal is not None:
                    tenant_actions = {r.action_id for r in store.list_all(tenant_id=principal.tenant_id)}
                    events = [
                        ev
                        for ev in events
                        if ev.metadata.get("tenant_id") == principal.tenant_id
                        or (ev.action_id is not None and ev.action_id in tenant_actions)
                    ]
                if fmt == "otlp":
                    self._send_json(HTTPStatus.OK, build_otlp_trace_payload(events))
                    return
                if fmt == "cef":
                    raw = export_events_cef(events).encode("utf-8")
                    ctype = "text/plain; charset=utf-8"
                elif fmt == "jsonl":
                    raw = export_events_jsonl(events).encode("utf-8")
                    ctype = "application/x-ndjson; charset=utf-8"
                else:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": "format_must_be_jsonl_cef_or_otlp"}
                    )
                    return
                self.send_response(HTTPStatus.OK)
                self._write_common_headers()
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if parsed.path == "/api/v1/proposals":
                ok_auth, principal = self._authorize_rbac("proposals:read")
                if not ok_auth:
                    return
                tid = principal.tenant_id if principal is not None else None
                self._send_json(
                    HTTPStatus.OK,
                    {"proposals": [self._serialize_record(r) for r in store.list_all(tenant_id=tid)]},
                )
                return

            m_get = _PROPOSAL_ROUTE_RE.fullmatch(parsed.path)
            if m_get:
                ok_auth, principal = self._authorize_rbac("proposals:read")
                if not ok_auth:
                    return
                tid = principal.tenant_id if principal is not None else None
                action_id = unquote(m_get.group(1))
                rec = store.get(action_id, tenant_id=tid)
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
            loaded = self._read_json_bytes_and_object()
            if loaded is None:
                return
            raw_body_bytes, body = loaded

            if parsed.path == "/api/v1/passkeys/register":
                if rbac_registry is not None:
                    ok_auth, _ = self._authorize_rbac("passkeys:register")
                    if not ok_auth:
                        return
                elif not self._has_valid_operator_token():
                    self._send_json(
                        HTTPStatus.FORBIDDEN, {"error": "missing_or_invalid_operator_csrf_token"}
                    )
                    return
                op_name = body.get("operator_name")
                att_b64 = body.get("attestation_object_b64url")
                cred_id = body.get("credential_id")
                pub_b64 = body.get("public_key_sec1_b64url")
                try:
                    if isinstance(att_b64, str) and att_b64 and isinstance(op_name, str) and op_name:
                        cred = store.passkey_registry.register_attestation(
                            operator_name=op_name,
                            attestation_object_b64url=att_b64,
                        )
                    elif all(isinstance(v, str) and v for v in (cred_id, op_name, pub_b64)):
                        cred = store.passkey_registry.register_credential(
                            credential_id=str(cred_id),
                            operator_name=str(op_name),
                            public_key_sec1_b64url=str(pub_b64),
                        )
                    else:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "provide_attestation_object_or_credential_id_and_public_key"},
                        )
                        return
                except FileExistsError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                store.ledger.append_event(
                    event_type="PASSKEY_REGISTERED",
                    severity="INFO",
                    actor=cred.operator_name,
                    detail=f"Registered NIST P-256 Passkey ({cred.credential_id})",
                    metadata={"credential_id": cred.credential_id},
                )
                self._send_json(HTTPStatus.CREATED, cred.model_dump())
                return

            if parsed.path == "/api/v1/webhooks/decision":
                cb_secret = store.webhook_callback_secret
                if not cb_secret:
                    self._send_json(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"error": "webhook_callback_not_configured"},
                    )
                    return
                sig_hdr = self.headers.get("X-TrajectoryGate-Signature-256") or ""
                ok, sig_reason = verify_webhook_signature(raw_body_bytes, sig_hdr, cb_secret)
                if not ok:
                    store.ledger.append_event(
                        event_type="WEBHOOK_SIGNATURE_FAILED",
                        severity="HIGH",
                        actor="webhook-callback",
                        detail=f"Rejected signed webhook callback: {sig_reason}",
                    )
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": sig_reason})
                    return

                replay_key = hashlib.sha256(
                    sig_hdr.encode("utf-8") + b"|" + raw_body_bytes
                ).hexdigest()
                now_mono = time.monotonic()
                with webhook_replay_lock:
                    expired = [k for k, exp in consumed_webhook_sigs.items() if now_mono > exp]
                    for k in expired:
                        del consumed_webhook_sigs[k]
                    if replay_key in consumed_webhook_sigs:
                        store.ledger.append_event(
                            event_type="WEBHOOK_REPLAY_BLOCKED",
                            severity="HIGH",
                            actor="webhook-callback",
                            detail="Blocked replayed signed webhook decision callback",
                        )
                        self._send_json(
                            HTTPStatus.FORBIDDEN, {"error": "webhook_callback_replay_blocked"}
                        )
                        return
                    consumed_webhook_sigs[replay_key] = now_mono + 600.0

                cb_action_id = body.get("action_id")
                cb_approve = body.get("approve")
                if not isinstance(cb_action_id, str) or not isinstance(cb_approve, bool):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "action_id_string_and_approve_boolean_required"},
                    )
                    return
                cb_expected_digest = body.get("expected_parameter_digest")
                if cb_expected_digest is not None and not isinstance(cb_expected_digest, str):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "expected_parameter_digest_must_be_string"},
                    )
                    return
                try:
                    updated = store.decide(
                        cb_action_id,
                        approve=cb_approve,
                        reviewer=str(body.get("reviewer", "webhook-operator")),
                        role=str(body["role"]) if body.get("role") else None,
                        note=str(body.get("note", "Decided via signed webhook callback")),
                        expected_parameter_digest=cb_expected_digest,
                    )
                    self._send_json(HTTPStatus.OK, self._serialize_record(updated))
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return

            if parsed.path == "/api/v1/proposals":
                ok_auth, principal = self._authorize_rbac("proposals:submit")
                if not ok_auth:
                    return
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
                    eff_tenant = (
                        principal.tenant_id
                        if principal is not None
                        else str(body.get("tenant_id") or "default")
                    )
                    rec = store.submit_proposal(
                        action_id=action_id,
                        tool_name=tool_name,
                        parameters=params,
                        tier=tier_val,
                        tainted=raw_tainted,
                        taint_source_summary=str(
                            body.get("taint_source_summary", "Untrusted Context Plane input")
                        ),
                        tenant_id=eff_tenant,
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
                    claimed_role = str(body["role"]) if body.get("role") else None
                    principal = None
                    if rbac_registry is not None:
                        target_rec = store.get(action_id)
                        ok_auth, principal = self._authorize_rbac(
                            "proposals:decide",
                            target_tenant_id=target_rec.tenant_id if target_rec else None,
                            claimed_role=claimed_role,
                        )
                        if not ok_auth:
                            return
                    elif not self._has_valid_operator_token():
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
                    raw_assertion = body.get("webauthn_assertion")
                    assertion_obj: WebAuthnAssertionPayload | None = None
                    if raw_assertion is not None:
                        try:
                            assertion_obj = WebAuthnAssertionPayload.model_validate(raw_assertion)
                        except Exception as exc:  # noqa: BLE001
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"error": f"invalid_webauthn_assertion:{exc}"},
                            )
                            return
                    host_hdr = (self.headers.get("Host") or "").strip().lower()
                    origin_hdr = (self.headers.get("Origin") or "").strip().lower()
                    expected_origin = origin_hdr or (f"http://{host_hdr}" if host_hdr else None)
                    eff_reviewer = (
                        principal.actor_name
                        if principal is not None
                        else str(body.get("reviewer", "operator"))
                    )
                    eff_role = claimed_role
                    if eff_role is None and principal is not None and len(principal.roles) == 1:
                        eff_role = principal.roles[0]
                    try:
                        updated = store.decide(
                            action_id,
                            approve=raw_approve,
                            reviewer=eff_reviewer,
                            role=eff_role,
                            note=str(body.get("note", "")),
                            expected_parameter_digest=expected_digest,
                            webauthn_assertion=assertion_obj,
                            expected_origin=expected_origin,
                            tenant_id=principal.tenant_id if principal is not None else None,
                        )
                        self._send_json(HTTPStatus.OK, self._serialize_record(updated))
                    except KeyError:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                    except PermissionError as exc:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    except ValueError as exc:
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    return

                if verb == "verify":
                    ok_auth, principal = self._authorize_rbac("proposals:verify")
                    if not ok_auth:
                        return
                    params = body.get("parameters", {})
                    if not isinstance(params, dict):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST, {"error": "parameters_must_be_object"}
                        )
                        return
                    allowed, reason = store.verify_execution(
                        action_id,
                        params,
                        tenant_id=principal.tenant_id if principal is not None else None,
                    )
                    self._send_json(HTTPStatus.OK, {"allowed": allowed, "reason": reason})
                    return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})

    srv = RelayHTTPServer((host, port), RelayHandler)
    srv.operator_token = token
    return srv
